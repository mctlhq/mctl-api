// Copyright 2025 MCTL Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package api

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/auth/cimd"
	"github.com/mctlhq/mctl-api/internal/operations"
)

// OAuthMeta is returned by /.well-known/oauth-authorization-server (RFC 8414).
type OAuthMeta struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	RegistrationEndpoint              string   `json:"registration_endpoint"`
	RevocationEndpoint                string   `json:"revocation_endpoint,omitempty"`
	ScopesSupported                   []string `json:"scopes_supported"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	// TokenEndpointAuthSigningAlgValuesSupported is present only while a
	// private_key_jwt client can be served (RFC 8414 section 2).
	TokenEndpointAuthSigningAlgValuesSupported []string `json:"token_endpoint_auth_signing_alg_values_supported,omitempty"`
	// ClientIDMetadataDocumentSupported is advertised only while CIMD is
	// accepted and OAUTH_CIMD_ADVERTISE is on.
	ClientIDMetadataDocumentSupported bool `json:"client_id_metadata_document_supported,omitempty"`
	// JWKSURI is advertised only while an asymmetric signing key is configured.
	JWKSURI string `json:"jwks_uri,omitempty"`
}

// oauthScope is the legacy scope advertised for the general API and existing clients.
const oauthScope = "mctl"

// maxOAuthFormBytes caps the request body size for OAuth form-encoded endpoints
// (token, revoke). Real OAuth bodies are well under 1 KB; 16 KB leaves headroom
// for unusually long client_id / refresh_token values without enabling abuse.
const maxOAuthFormBytes = 1 << 14 // 16 KiB

// handleOAuthMeta serves the RFC 8414 OAuth server metadata document.
func (h *Handlers) handleOAuthMeta(w http.ResponseWriter, r *http.Request) {
	if h.opts.OAuthServer == nil {
		http.NotFound(w, r)
		return
	}
	base := h.opts.OAuthServer.BaseURL
	meta := OAuthMeta{
		Issuer:                            base,
		AuthorizationEndpoint:             base + "/oauth/authorize",
		TokenEndpoint:                     base + "/oauth/token",
		RegistrationEndpoint:              base + "/oauth/register",
		RevocationEndpoint:                base + "/oauth/revoke",
		ScopesSupported:                   []string{oauthScope},
		ResponseTypesSupported:            []string{"code"},
		GrantTypesSupported:               []string{"authorization_code", "refresh_token"},
		CodeChallengeMethodsSupported:     []string{"S256"},
		TokenEndpointAuthMethodsSupported: h.opts.OAuthServer.TokenEndpointAuthMethods(),
		ClientIDMetadataDocumentSupported: h.opts.OAuthServer.CIMDAdvertised(),

		TokenEndpointAuthSigningAlgValuesSupported: h.opts.OAuthServer.TokenEndpointAuthSigningAlgs(),
	}
	if _, ok := h.opts.OAuthServer.PublicJWKS(); ok {
		meta.JWKSURI = base + "/.well-known/jwks.json"
	}
	if h.opts.OAuthServer.BridgeReadEnabled() {
		meta.ScopesSupported = append(meta.ScopesSupported, auth.BridgeReadScope)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(meta)
}

// handleJWKS serves the public access-token verification keys (RFC 7517).
// 404 while no asymmetric key is configured.
func (h *Handlers) handleJWKS(w http.ResponseWriter, r *http.Request) {
	if h.opts.OAuthServer == nil {
		http.NotFound(w, r)
		return
	}
	set, ok := h.opts.OAuthServer.PublicJWKS()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/jwk-set+json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_ = json.NewEncoder(w).Encode(set)
}

// ProtectedResourceMeta is returned by /.well-known/oauth-protected-resource
// and its /mcp-suffixed alias (RFC 9728). The two describe DIFFERENT
// resources sharing one authorization server: the /mcp-suffixed document
// describes the MCP endpoint, the root document describes the REST API as a
// whole. Advertising `resource: <base>/mcp` from the root document would
// mismatch RFC 9728 clients validating resource identity when they were
// challenged on a non-MCP route (e.g. /api/v1/whoami) — a client that
// checks its own resource matches the returned metadata's `resource` field
// may reject it, breaking discovery for everything except /mcp.
type ProtectedResourceMeta struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
	ScopesSupported      []string `json:"scopes_supported"`
}

// handleProtectedResourceMeta serves the RFC 9728 OAuth Protected Resource
// Metadata document. Registered at both /.well-known/oauth-protected-resource
// and its /mcp-suffixed alias; the resource identity in the response reflects
// which one was requested, matching the same path-based split used for the
// WWW-Authenticate resource_metadata hint (see writeUnauthorizedOAuth).
func (h *Handlers) handleProtectedResourceMeta(w http.ResponseWriter, r *http.Request) {
	if h.opts.OAuthServer == nil {
		http.NotFound(w, r)
		return
	}
	base := h.opts.OAuthServer.BaseURL
	resource := base
	if strings.HasSuffix(r.URL.Path, "/mcp") {
		resource = base + "/mcp"
	}
	meta := ProtectedResourceMeta{
		Resource:             resource,
		AuthorizationServers: []string{base},
		ScopesSupported:      []string{oauthScope},
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_ = json.NewEncoder(w).Encode(meta)
}

// handleOAuthAuthorize initiates the OAuth Authorization Code flow.
// It validates the request parameters, stores pending state, and redirects to
// the upstream OAUTH_UPSTREAM selects (GitHub, ZITADEL, or a chooser).
//
// Required query params: client_id, redirect_uri, response_type=code, state,
//
//	code_challenge, code_challenge_method=S256
func (h *Handlers) handleOAuthAuthorize(w http.ResponseWriter, r *http.Request) {
	o := h.opts.OAuthServer
	if o == nil {
		http.Error(w, "OAuth not configured", http.StatusNotFound)
		return
	}

	q := r.URL.Query()
	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")
	responseType := q.Get("response_type")
	state := q.Get("state")
	codeChallenge := q.Get("code_challenge")
	codeChallengeMethod := q.Get("code_challenge_method")

	// client_id and redirect_uri are both settled before anything else, and both
	// answer directly rather than through the URI. oauthError replies with a 302
	// to whatever redirect_uri it is handed, so any check that runs ahead of the
	// allowlist turns this endpoint into an open redirect off api.mctl.ai — RFC
	// 6749 §4.1.2.1 is explicit that an invalid redirect URI must be reported to
	// the user agent instead. client_id has to come first of the two because the
	// allowlist decision is now scoped to the client, and it cannot report
	// through the URI either, for the same reason.
	if clientID == "" {
		http.Error(w, "client_id is required", http.StatusBadRequest)
		return
	}
	if redirectURI == "" || !o.IsRedirectURIAllowedCtx(r.Context(), clientID, redirectURI) {
		http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
		return
	}
	if responseType != "code" {
		oauthError(w, redirectURI, state, "unsupported_response_type", "only response_type=code is supported")
		return
	}
	if state == "" {
		oauthError(w, redirectURI, state, "invalid_request", "state is required")
		return
	}
	if codeChallenge == "" {
		oauthError(w, redirectURI, state, "invalid_request", "code_challenge is required")
		return
	}
	if codeChallengeMethod != "S256" {
		oauthError(w, redirectURI, state, "invalid_request", "only code_challenge_method=S256 is supported")
		return
	}

	// RFC 8707. Checked after client_id and redirect_uri, so it reports
	// through the now-trusted redirect.
	resource, err := o.FlowResource(q["resource"])
	if err != nil {
		oauthInvalidTarget.WithLabelValues("authorize").Inc()
		slog.Info("oauth: invalid_target", "endpoint", "authorize", "client_id", truncateEchoedValue(clientID))
		oauthError(w, redirectURI, state, "invalid_target", "the resource is not one this server issues tokens for")
		return
	}
	if err := o.CheckBridgeReadRequest(resource, clientID, q["scope"]); err != nil {
		if errors.Is(err, auth.ErrInvalidScope) {
			oauthError(w, redirectURI, state, "invalid_scope", "scope is not valid for this resource")
		} else {
			oauthError(w, redirectURI, state, "unauthorized_client", "client is not authorized for this resource")
		}
		return
	}

	// The link flow forces a fresh sign-in, which prompt=none forbids; and
	// only ZITADEL can be told to force one, so no other upstream serves it.
	linkFlow := o.IsGlovoLinkFlow(resource)
	if linkFlow && hasPrompt(q, "none") {
		oauthError(w, redirectURI, state, "invalid_request", "prompt=none is not allowed for this resource")
		return
	}

	// The team of a Glovo flow is chosen by the human at consent and nowhere
	// else: no authorize parameter may carry one.
	if o.IsGlovoFlow(resource) && (q.Has("tenant") || q.Has("selected_tenant")) {
		oauthError(w, redirectURI, state, "invalid_request", "a team is chosen at consent, not in the request")
		return
	}

	var (
		upstream, customerIdP string
		ok                    bool
	)
	if h.glovoGoogleOnlyEnforced(resource) != "" {
		upstream = auth.UpstreamZitadel
		customerIdP, ok = h.startGlovoGoogleOnly(w, redirectURI, state)
	} else {
		upstream, customerIdP, ok = h.pickOAuthUpstream(w, r)
	}
	if !ok {
		return
	}
	if linkFlow && upstream != auth.UpstreamZitadel {
		oauthError(w, redirectURI, state, "invalid_request", "this resource requires a ZITADEL sign-in")
		return
	}
	if upstream == auth.UpstreamZitadel {
		h.startZitadelAuthorize(w, r, clientID, redirectURI, state, codeChallenge, resource, customerIdP)
		return
	}

	// Generate a random state for the GitHub OAuth leg (different from client state).
	ghState, err := auth.GenerateState()
	if err != nil {
		slog.Error("failed to generate state", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	// Prefix the GitHub state with client state so we can recover it in the callback.
	// Format: "<ghState>:<clientState>" (clientState can't contain ":" because it's
	// base64url-encoded, but we use a separator prefix to be explicit).
	combinedState := ghState + "|" + state

	// Persist all pending auth details keyed by combined state.
	if err := o.StorePendingAuth(r.Context(), combinedState, clientID, redirectURI, codeChallenge, resource); err != nil {
		// redirect_uri is allowlisted by now, so the client hears about it
		// as an OAuth error instead of waiting on a callback.
		oauthError(w, redirectURI, state, "server_error", "the authorization could not be started; try again")
		return
	}

	// Build GitHub OAuth authorization URL.
	ghAuthURL := url.URL{
		Scheme: "https",
		Host:   "github.com",
		Path:   "/login/oauth/authorize",
	}
	ghQ := ghAuthURL.Query()
	ghQ.Set("client_id", o.GitHubClientID)
	ghQ.Set("redirect_uri", o.BaseURL+"/oauth/github/callback")
	ghQ.Set("scope", "read:user user:email")
	ghQ.Set("state", combinedState)
	ghAuthURL.RawQuery = ghQ.Encode()

	http.Redirect(w, r, ghAuthURL.String(), http.StatusFound)
}

// handleOAuthGitHubCallback handles the GitHub OAuth callback.
// It exchanges the GitHub code for a GitHub token, resolves the user identity,
// issues a mctl authorization code, and redirects back to the client.
func (h *Handlers) handleOAuthGitHubCallback(w http.ResponseWriter, r *http.Request) {
	// The identity link flow shares this registered callback; its states
	// carry their own prefix and never reach the OAuth server's pending map.
	if isIdentityLinkState(r.URL.Query().Get("state")) {
		h.handleIdentityLinkGitHubCallback(w, r)
		return
	}
	o := h.opts.OAuthServer
	if o == nil {
		http.Error(w, "OAuth not configured", http.StatusNotFound)
		return
	}

	q := r.URL.Query()
	code := q.Get("code")
	combinedState := q.Get("state")
	errParam := q.Get("error")
	errDesc := q.Get("error_description")

	if errParam != "" {
		slog.Warn("GitHub OAuth returned error", "error", errParam, "description", errDesc)
		http.Error(w, fmt.Sprintf("GitHub auth error: %s", errParam), http.StatusBadRequest)
		return
	}
	if code == "" || combinedState == "" {
		http.Error(w, "missing code or state", http.StatusBadRequest)
		return
	}

	// Recover pending auth from state. Only an authorization started for
	// GitHub, while GitHub is an allowed upstream, completes here.
	pending, ok, err := o.LoadPendingAuth(r.Context(), combinedState)
	if err != nil {
		// The pending entry holds the redirect URI, so there is nowhere
		// to send an OAuth error: answer here, and count it.
		oauthUpstreamSignins.WithLabelValues(auth.UpstreamGitHub, "flow_store_unavailable").Inc()
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !ok || pending.Upstream != auth.UpstreamGitHub || !h.opts.OAuthUpstream.allows(auth.UpstreamGitHub) {
		http.Error(w, "invalid or expired state", http.StatusBadRequest)
		return
	}

	// Extract client state (everything after the first "|").
	idx := strings.Index(combinedState, "|")
	var clientState string
	if idx >= 0 {
		clientState = combinedState[idx+1:]
	}

	// This upstream is never Google. Under enforce no Glovo authorization is
	// started here, but one started before the switch can still come back.
	if h.refuseGlovoNonGoogle(w, pending.Resource, glovoSigninGitHubLegacy, pending.RedirectURI, clientState) {
		oauthUpstreamSignins.WithLabelValues(auth.UpstreamGitHub, glovoGoogleRequired).Inc()
		return
	}

	// Exchange GitHub code for access token.
	ghToken, err := exchangeGitHubCode(r.Context(), o.GitHubClientID, o.GitHubClientSecret, code, o.BaseURL+"/oauth/github/callback")
	if err != nil {
		slog.Error("failed to exchange GitHub code", "error", err)
		http.Error(w, "failed to exchange GitHub code", http.StatusBadGateway)
		return
	}

	// Validate the GitHub token and get the login.
	login, githubID, err := o.GitHubValidator.ValidateIdentity(r.Context(), ghToken)
	if err != nil {
		slog.Error("failed to validate GitHub token", "error", err)
		http.Error(w, "GitHub token validation failed", http.StatusBadGateway)
		return
	}
	principalID, stopped := h.signinPrincipal(w, r, githubSigninIdentity(login, githubID))
	if stopped != "" {
		oauthUpstreamSignins.WithLabelValues(auth.UpstreamGitHub, stopped).Inc()
		return
	}

	// Resolve tenant groups (same as regular GitHub auth path). In
	// principal mode they are decided per request by principal instead.
	var groups []string
	if h.opts.TenantAuthzMode != TenantAuthzPrincipal {
		var gerr error
		if groups, gerr = o.ResolveGroups(r.Context(), login); gerr != nil {
			// Fail closed: a token minted from a failed lookup would carry an
			// incomplete group set for its whole lifetime (mctl-api#158).
			slog.Error("failed to resolve tenant groups at login", "error", gerr)
			oauthUpstreamSignins.WithLabelValues(auth.UpstreamGitHub, "server_error").Inc()
			oauthError(w, pending.RedirectURI, clientState, "server_error", "sign-in could not be completed; try again")
			return
		}
	}

	// Issue a mctl authorization code (or, for a CIMD client, ask the human
	// first).
	h.observeGlovoGoogleOnly(pending.Resource, glovoSigninGitHubLegacy, principalID)
	res := h.finishAuthorization(w, r, authzCompletion{
		Login: login, PrincipalID: principalID, Groups: groups,
		ClientID: pending.ClientID, RedirectURI: pending.RedirectURI,
		CodeChallenge: pending.CodeChallenge, ClientState: clientState,
		Upstream: auth.UpstreamGitHub, Resource: pending.Resource,
	})
	oauthUpstreamSignins.WithLabelValues(auth.UpstreamGitHub, res).Inc()
}

// oauthClientAuthFailures counts token requests refused as invalid_client,
// by grant and by whether a client assertion was sent: "sent" is a
// private_key_jwt client whose assertion failed, "absent" one that sent none
// (or a CIMD client_id while CIMD is off). The reason is in the WARN log.
var oauthClientAuthFailures = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "oauth_client_auth_failures_total",
	Help: "Token requests refused as invalid_client (mctl-api#694).",
}, []string{"grant_type", "assertion"})

func init() { prometheus.MustRegister(oauthClientAuthFailures) }

// oauthInvalidTarget counts RFC 8707 resource refusals by endpoint
// (mctl-api#849), so a client whose today-ignored resource now answers
// invalid_target shows up during the rollout.
var oauthInvalidTarget = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "oauth_invalid_target_total",
	Help: "OAuth requests refused with invalid_target, by endpoint (mctl-api#849).",
}, []string{"endpoint"})

func init() { prometheus.MustRegister(oauthInvalidTarget) }

// oauthClientRegistrations counts POST /oauth/register outcomes
// (mctl-api#200). The result label is a closed set, never caller input:
// registered, unauthorized, invalid_metadata, redirect_rejected,
// rate_limited, error. Requests dropped by the process-local rate limiter
// never reach the handler and are counted by the HTTP middleware's 429s
// instead. The shared daily cap does reach the handler, so those refusals
// are counted here as rate_limited.
var oauthClientRegistrations = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "oauth_client_registrations_total",
	Help: "Dynamic client registration outcomes on POST /oauth/register (mctl-api#200).",
}, []string{"result"})

func init() { prometheus.MustRegister(oauthClientRegistrations) }

// handleOAuthToken exchanges an authorization code or refresh token for an access token.
//
// POST /oauth/token
// Content-Type: application/x-www-form-urlencoded
// grant_type=authorization_code&code=...&code_verifier=...&client_id=...&redirect_uri=...
// grant_type=refresh_token&refresh_token=...&client_id=...
//
// A private_key_jwt CIMD client adds client_assertion_type and
// client_assertion (RFC 7523) to both grants, and may then omit client_id.
func (h *Handlers) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	o := h.opts.OAuthServer
	if o == nil {
		http.Error(w, "OAuth not configured", http.StatusNotFound)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxOAuthFormBytes)
	if err := r.ParseForm(); err != nil {
		tokenError(w, "invalid_request", "failed to parse request body")
		return
	}

	grantType := r.FormValue("grant_type")
	clientID := r.FormValue("client_id")
	ca := auth.ClientAssertion{
		Type:      r.FormValue("client_assertion_type"),
		Assertion: r.FormValue("client_assertion"),
	}
	if clientID == "" && ca.Assertion != "" {
		// RFC 7521 section 4.2: the assertion names the client. This only
		// picks the document; verification requires iss == sub == client_id.
		clientID = cimd.UnverifiedClientID(ca.Assertion)
	}
	var (
		grant auth.TokenGrant
		err   error
	)
	// A Glovo session's team never changes at the token endpoint; switching
	// takes a new authorization and consent.
	if o.GlovoReady() && (r.Form.Has("tenant") || r.Form.Has("selected_tenant") || r.Form.Has("team")) {
		tokenError(w, "invalid_request", "a team cannot be chosen at the token endpoint")
		return
	}

	switch grantType {
	case "authorization_code":
		code := r.FormValue("code")
		codeVerifier := r.FormValue("code_verifier")
		redirectURI := r.FormValue("redirect_uri")
		if code == "" || codeVerifier == "" || clientID == "" || redirectURI == "" {
			tokenError(w, "invalid_request", "code, code_verifier, client_id and redirect_uri are required")
			return
		}
		grant, err = o.ExchangeCodeGrant(r.Context(), code, codeVerifier, clientID, redirectURI, ca, r.Form["resource"], r.Form["scope"]...)
	case "refresh_token":
		refreshGrant := r.FormValue("refresh_token")
		if refreshGrant == "" || clientID == "" {
			tokenError(w, "invalid_request", "refresh_token and client_id are required")
			return
		}
		grant, err = o.RefreshGrant(r.Context(), refreshGrant, clientID, ca, r.Form["resource"], r.Form["scope"]...)
	default:
		tokenError(w, "unsupported_grant_type", "supported grant_type values are authorization_code and refresh_token")
		return
	}
	if err != nil {
		// client_id and client_name are the two fields that make a failed
		// exchange actionable, and neither was logged: the refresh-store WARN
		// that precedes a reuse revocation carries the client_id but no name,
		// and every other failure arm carried nothing at all, so a burst of
		// `invalid_grant` said only that SOMEBODY's refresh had died. The name
		// comes from the registry. The in-memory registry holds dynamic
		// registrations for ClientRegistrationTTL (24h by default) — a client
		// whose registration has since aged out is indistinguishable from one
		// that never registered, and that is itself the signal for the case
		// rather than a gap in it. The persistent registry (OAUTH_DB_URL) is
		// NOT consulted here: this is the failure branch of an
		// unauthenticated endpoint with a caller-chosen client_id, and a
		// database round-trip for a log field would add load exactly when the
		// database may be what is failing (mctl-api#400). A derived dcr_ id is
		// then logged with client_registry=persistent and no
		// client_registered field; the dcr_ prefix already says it came from
		// a persisted registration. Neither field is a
		// secret: this server is public-client only, PKCE is the proof, and
		// the client_id travels in the clear on every authorize request.
		// Three distinct states, kept distinct: no registry entry at all
		// (including a dynamic registration that has aged out), a
		// registration that carries no name (RFC 7591 §2 makes client_name
		// optional and RegisterClient stores the empty string as given), and
		// a named client. They are encoded OUT OF BAND, in client_registered,
		// rather than as sentinel strings inside client_name: /oauth/register
		// is unauthenticated and stores name verbatim, so a client may
		// register itself AS "unregistered" or "unnamed" and forge exactly the
		// state the sentinel was meant to denote. client_registered is
		// derived here from the registry lookup and cannot be chosen by the
		// caller, so the three states stay:
		//   client_registered=false                  → no registry entry
		//   client_registered=true,  client_name=""  → registered, anonymous
		//   client_registered=true,  client_name=X   → registered as X
		c, clientRegistered, consulted := o.ClientForLog(clientID)
		var clientName string
		if clientRegistered {
			clientName = c.ClientName
		}
		registryAttr := slog.Bool("client_registered", clientRegistered)
		if !consulted {
			registryAttr = slog.String("client_registry", "persistent")
		}
		// Both values are caller-controlled and length-bounded by nothing but
		// the 16 KiB body cap: clientID is a raw form value that never has to
		// match the registry to reach this line, and client_name is not
		// length-validated at registration either (see handleOAuthRegister).
		// This endpoint is unauthenticated at 60 req/min/IP, so an unbounded
		// echo would let one IP write ~1 MB/min of WARN lines. Hence
		// truncateEchoedValue, which is what maxEchoedValueLen exists for and
		// what both registration paths already use.
		slog.Warn("token exchange failed",
			"grant_type", grantType,
			"client_id", truncateEchoedValue(clientID),
			registryAttr,
			"client_name", truncateEchoedValue(clientName),
			"error", err)
		if errors.Is(err, auth.ErrServerError) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error":             "server_error",
				"error_description": "internal server error",
			})
			return
		}
		if errors.Is(err, auth.ErrInvalidClient) {
			assertion := "absent"
			if ca.Assertion != "" {
				assertion = "sent"
			}
			oauthClientAuthFailures.WithLabelValues(grantType, assertion).Inc()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error":             "invalid_client",
				"error_description": "client authentication failed",
			})
			return
		}
		if errors.Is(err, auth.ErrInvalidTarget) {
			oauthInvalidTarget.WithLabelValues("token").Inc()
			slog.Info("oauth: invalid_target", "endpoint", "token", "client_id", truncateEchoedValue(clientID))
			tokenError(w, "invalid_target", "the resource is not valid for this grant")
			return
		}
		if errors.Is(err, auth.ErrInvalidScope) {
			tokenError(w, "invalid_scope", "scope is not valid for this grant")
			return
		}
		tokenError(w, "invalid_grant", "invalid or expired token")
		return
	}

	ttl := o.AccessTokenTTL
	if ttl == 0 {
		ttl = time.Hour
	}

	// The scope the issuer bound to the grant, as it reports it: the token
	// itself is not read back.
	scope := oauthScope
	switch grant.Scope {
	case "":
	case auth.BridgeReadScope:
		scope = grant.Scope
	default:
		slog.Error("OAuth issuer reported an unexpected grant scope", "scope", grant.Scope)
		writeError(w, http.StatusInternalServerError, "could not determine issued token scope")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	resp := map[string]any{
		"access_token": grant.AccessToken,
		"token_type":   "Bearer",
		"expires_in":   int(ttl.Seconds()),
		"scope":        scope,
	}
	// The Glovo link resource has no refresh token: omit the member rather
	// than send an empty one.
	if grant.RefreshToken != "" {
		resp["refresh_token"] = grant.RefreshToken
	}
	_ = json.NewEncoder(w).Encode(resp)
}

// handleOAuthRevoke accepts a token revocation request.
// Access tokens remain stateless JWTs, but refresh tokens are actively revoked.
func (h *Handlers) handleOAuthRevoke(w http.ResponseWriter, r *http.Request) {
	o := h.opts.OAuthServer
	if o == nil {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxOAuthFormBytes)
	// A body that will not parse — oversized, or malformed encoding — must not
	// reach the 200 below. RFC 7009 §2.2 returns 200 for an *invalid token*
	// (the end state the caller wanted is already true), but an *invalid
	// request* is an error per RFC 6749 §5.2. Swallowing the parse error
	// conflated the two: a caller revoking a compromised token got 200 while
	// nothing was revoked, and would stop treating the token as live exactly
	// when it still is.
	if err := r.ParseForm(); err != nil {
		tokenError(w, "invalid_request", "malformed or oversized revocation request")
		return
	}
	// `token` is REQUIRED (RFC 7009 §2.1), and its absence is a different
	// thing from a token the server does not recognise. An unrecognised value
	// is a 200 — nothing is live, which is what the caller wanted. A missing
	// parameter revokes nothing at all, so answering 200 to it repeats the
	// false assurance the parse check above exists to prevent. This is the
	// shape a client hits by sending a JSON body: ParseForm succeeds on it
	// without extracting anything, so the error is otherwise invisible.
	token := r.FormValue("token")
	if token == "" {
		tokenError(w, "invalid_request", "token parameter is required")
		return
	}
	if err := o.RevokeRefreshToken(token, r.FormValue("client_id")); err != nil {
		// Not revoked (the family and its team grant revoke together): never
		// reported as revoked. RFC 7009 section 2.2.1 allows a 503.
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":             "temporarily_unavailable",
			"error_description": "the revocation could not be completed; try again",
		})
		return
	}
	// Per RFC 7009, a successful revocation always returns 200.
	w.WriteHeader(http.StatusOK)
}

// handleOAuthRegister implements RFC 7591 Dynamic Client Registration.
// MCP clients (e.g. Claude Desktop) call this to register before starting OAuth flow.
//
// POST /oauth/register
// Content-Type: application/json
// {"client_name":"...","redirect_uris":["..."]}
func (h *Handlers) handleOAuthRegister(w http.ResponseWriter, r *http.Request) {
	o := h.opts.OAuthServer
	if o == nil {
		http.Error(w, "OAuth not configured", http.StatusNotFound)
		return
	}

	// RFC 7591 §3.2 requires no-store on registration responses; the body
	// carries freshly minted client credentials. Set once here so every exit
	// path below inherits it, matching /oauth/token and /oauth/revoke.
	w.Header().Set("Cache-Control", "no-store")

	if token := h.opts.OAuthRegistrationToken; token != "" {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if got == r.Header.Get("Authorization") || !hmac.Equal([]byte(got), []byte(token)) {
			oauthClientRegistrations.WithLabelValues("unauthorized").Inc()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error":             "invalid_token",
				"error_description": "registration requires a valid initial access token",
			})
			return
		}
	}

	// /oauth/token and /oauth/revoke already cap their bodies; registration did
	// not, so a single request could stream an unbounded JSON document into the
	// decoder. The per-IP rate limits throttle how often, not how large.
	r.Body = http.MaxBytesReader(w, r.Body, maxOAuthFormBytes)

	var req struct {
		ClientName   string   `json:"client_name"`
		RedirectURIs []string `json:"redirect_uris"`
	}
	raw, err := io.ReadAll(r.Body)
	if err == nil {
		err = json.Unmarshal(raw, &req)
	}
	if err != nil {
		oauthClientRegistrations.WithLabelValues("invalid_metadata").Inc()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":             "invalid_client_metadata",
			"error_description": "failed to parse request body",
		})
		return
	}

	// RFC 7591 metadata is JSON text, which must be UTF-8 (RFC 8259 §8.1).
	// Checked on the raw bytes because the decoder silently folds invalid
	// UTF-8 into U+FFFD: client_name feeds the idempotency key of a persisted
	// registration, so two different byte strings would otherwise quietly
	// become one client under a name neither of them sent.
	if !utf8.Valid(raw) {
		oauthClientRegistrations.WithLabelValues("invalid_metadata").Inc()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":             "invalid_client_metadata",
			"error_description": "registration metadata must be valid UTF-8",
		})
		return
	}

	if len(req.RedirectURIs) == 0 {
		oauthClientRegistrations.WithLabelValues("invalid_metadata").Inc()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":             "invalid_client_metadata",
			"error_description": "redirect_uris is required",
		})
		return
	}

	if desc := validateOAuthRegistrationMetadata(req.ClientName, req.RedirectURIs); desc != "" {
		oauthClientRegistrations.WithLabelValues("invalid_metadata").Inc()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":             "invalid_client_metadata",
			"error_description": desc,
		})
		return
	}

	// Registration must not mint a client for an arbitrary attacker callback.
	// Empty clientID means only the static allowlist and RFC 8252 loopback
	// URIs count — not some other client's previously registered URIs.
	for _, uri := range req.RedirectURIs {
		if !o.IsRedirectURIAllowed("", uri) {
			// Name the offending URI. A bare "redirect_uri is not allowed"
			// tells an operator nothing about which entry to add when a new
			// MCP client fails to register, and the DCR request body is not
			// recoverable afterwards — the only way to find out was to
			// intercept the client's own traffic. The value is the caller's
			// own input echoed into a JSON body, so this leaks nothing about
			// the allowlist itself; bound it so an oversized submission
			// cannot inflate the response or the log line.
			shown := truncateEchoedValue(uri)
			oauthClientRegistrations.WithLabelValues("redirect_rejected").Inc()
			slog.Warn("OAuth client registration rejected: redirect_uri not allowed",
				"redirect_uri", shown, "client_name", truncateEchoedValue(req.ClientName),
				"client_ip", requestClientIP(r), "user_agent", requestUserAgent(r))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error":             "invalid_redirect_uri",
				"error_description": fmt.Sprintf("redirect_uri %q is not allowed", shown),
			})
			return
		}
	}

	// Loopback callbacks are the ones an anonymous caller can mint freely.
	// Cloud MCP connectors register from shared egress IPs with allowlisted
	// https callbacks, so they stay on the per-minute budget only. The daily
	// check runs after the optional registration token so an unauthenticated
	// probe cannot exhaust a legitimate client's budget.
	if h.opts.OAuthRegisterDailyLimit != nil && registrationHasLoopback(req.RedirectURIs) {
		if !h.allowOAuthRegisterDaily(w, r) {
			return
		}
	}

	// Persisted and idempotent when a client store is configured (see
	// OAuthServer.RegisterDynamicClient): a repeat of the same registration
	// returns the same client_id, and the id survives a restart.
	client, err := o.RegisterDynamicClient(req.ClientName, req.RedirectURIs)
	if err != nil {
		oauthClientRegistrations.WithLabelValues("error").Inc()
		slog.Error("OAuth client registration failed", "error", err)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":             "server_error",
			"error_description": "client registration could not be stored; retry later",
		})
		return
	}

	// Bounded on the success path too: client_name and redirect_uris are
	// capped, but those caps are still longer than a log line should be.
	// A loopback URI passes the allowlist with an arbitrary path, so
	// redirect_uris is attacker-influenced even on success.
	loggedURIs := make([]string, 0, len(client.RedirectURIs))
	for _, uri := range client.RedirectURIs {
		loggedURIs = append(loggedURIs, truncateEchoedValue(uri))
	}
	slog.Info("OAuth client registered",
		"client_id", client.ClientID,
		"client_name", truncateEchoedValue(client.ClientName),
		"redirect_uris", loggedURIs,
		"client_ip", requestClientIP(r),
		"user_agent", requestUserAgent(r))
	oauthClientRegistrations.WithLabelValues("registered").Inc()
	// The registration is an unauthenticated write, so the durable record is
	// what an operator reads after a spike (mctl-api#200). Only bounded,
	// non-secret fields: the client id, a truncated name, the count and
	// schemes of the redirect URIs, and the hosts -- never the URIs
	// themselves, whose paths and queries are caller-controlled. The source
	// IP and user agent are stamped onto the row from the request.
	h.logAudit(r, audit.Entry{
		UserID:    audit.UserOAuthRegistration,
		Operation: audit.OperationOAuthClientRegister,
		Parameters: map[string]string{
			"client_id":           client.ClientID,
			"client_name":         truncateEchoedValue(client.ClientName),
			"redirect_uri_count":  strconv.Itoa(len(client.RedirectURIs)),
			"redirect_uri_scheme": redirectSchemes(client.RedirectURIs),
			"redirect_uri_host":   redirectHosts(client.RedirectURIs),
		},
		Status:    "succeeded",
		RiskLevel: string(operations.RiskLow),
	})

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"client_id":                  client.ClientID,
		"client_name":                client.ClientName,
		"redirect_uris":              client.RedirectURIs,
		"token_endpoint_auth_method": "none",
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"client_id_issued_at":        client.CreatedAt.Unix(),
		// RFC 7591 §2: the server may substitute the scope it will grant.
		// "mctl" is the only scope (scopes_supported) and every token carries
		// it, whether the request named a scope, named another one, or -- the
		// usual case, and the Cloudflare portal's -- named none.
		"scope": oauthScope,
	})
}

const (
	// maxOAuthClientNameLen bounds client_name at registration. RFC 7591
	// does not, and an unbounded name is stored and later echoed on consent
	// pages and in logs. Real MCP clients use short product names.
	maxOAuthClientNameLen = 256
	// maxOAuthRedirectURIs bounds how many callbacks one registration may
	// carry. Known MCP clients send one or two.
	maxOAuthRedirectURIs = 10
	// maxOAuthRedirectURILen bounds one callback. The request body is already
	// capped; this keeps a single URI from consuming that whole budget.
	maxOAuthRedirectURILen = 2048
)

func registrationHasLoopback(uris []string) bool {
	for _, uri := range uris {
		if auth.IsLoopbackRedirectURI(uri) {
			return true
		}
	}
	return false
}

func (h *Handlers) allowOAuthRegisterDaily(w http.ResponseWriter, r *http.Request) bool {
	limit := h.opts.OAuthRegisterPerDay
	if limit <= 0 {
		limit = oauthRegisterPerDay
	}
	allowed, err := h.opts.OAuthRegisterDailyLimit.Allow(r.Context(), requestClientIP(r), limit)
	if err != nil {
		oauthClientRegistrations.WithLabelValues("error").Inc()
		slog.Error("OAuth client registration daily limit lookup failed", "error", err)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":             "temporarily_unavailable",
			"error_description": "registration is temporarily unavailable; try again",
		})
		return false
	}
	if !allowed {
		oauthClientRegistrations.WithLabelValues("rate_limited").Inc()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":             "rate_limited",
			"error_description": "too many loopback registration requests from this address today",
		})
		return false
	}
	return true
}

// validateOAuthRegistrationMetadata returns an RFC 7591 error_description
// when the registration metadata is outside the bounds this server stores,
// or "" when it is acceptable. client_name remains optional.
func validateOAuthRegistrationMetadata(name string, uris []string) string {
	if utf8.RuneCountInString(name) > maxOAuthClientNameLen {
		return "client_name is too long"
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "client_name contains invalid characters"
		}
	}
	if len(uris) > maxOAuthRedirectURIs {
		return "too many redirect_uris"
	}
	for _, uri := range uris {
		if uri == "" {
			return "redirect_uris entries must be non-empty"
		}
		if len(uri) > maxOAuthRedirectURILen {
			return "redirect_uri is too long"
		}
	}
	return ""
}

func requestClientIP(r *http.Request) string {
	if m, ok := ClientMetaFromContext(r.Context()); ok {
		return m.IP
	}
	return remoteHost(r.RemoteAddr)
}

func requestUserAgent(r *http.Request) string {
	if m, ok := ClientMetaFromContext(r.Context()); ok {
		return m.UserAgent
	}
	return truncateUA(r.UserAgent())
}

// redirectHosts returns the distinct URI hosts of uris, sorted and
// comma-joined, for the registration audit row. The host is enough to tell
// a loopback probe from an allowlisted MCP callback; the path and query
// stay out of the durable record.
func redirectHosts(uris []string) string {
	seen := map[string]bool{}
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			seen["invalid"] = true
			continue
		}
		seen[strings.ToLower(truncateEchoedValue(u.Hostname()))] = true
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	slices.Sort(out)
	return strings.Join(out, ",")
}

// redirectSchemes returns the distinct URI schemes of uris, sorted and
// comma-joined, for the registration audit row. A URI that does not parse
// contributes "invalid" rather than its text.
func redirectSchemes(uris []string) string {
	seen := map[string]bool{}
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" {
			seen["invalid"] = true
			continue
		}
		seen[strings.ToLower(truncateEchoedValue(u.Scheme))] = true
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	slices.Sort(out)
	return strings.Join(out, ",")
}

// ─── GitHub OAuth helpers ─────────────────────────────────────────────────────

// ExchangeGitHubCode is exchangeGitHubCode for callers outside the package
// (the identity link flow's GitHub leg, wired in cmd/api).
func ExchangeGitHubCode(ctx context.Context, clientID, clientSecret, code, redirectURI string) (string, error) {
	return exchangeGitHubCode(ctx, clientID, clientSecret, code, redirectURI)
}

func exchangeGitHubCode(ctx context.Context, clientID, clientSecret, code, redirectURI string) (string, error) {
	body := url.Values{}
	body.Set("client_id", clientID)
	body.Set("client_secret", clientSecret)
	body.Set("code", code)
	body.Set("redirect_uri", redirectURI)

	req, err := http.NewRequestWithContext(ctx, "POST", "https://github.com/login/oauth/access_token", strings.NewReader(body.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("GitHub token exchange failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("reading GitHub response: %w", err)
	}

	var result struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		ErrorDesc   string `json:"error_description"`
	}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return "", fmt.Errorf("parsing GitHub response: %w", err)
	}
	if result.Error != "" {
		return "", fmt.Errorf("GitHub returned error: %s — %s", result.Error, result.ErrorDesc)
	}
	if result.AccessToken == "" {
		return "", fmt.Errorf("GitHub returned empty access token")
	}
	return result.AccessToken, nil
}

// ─── Error helpers ────────────────────────────────────────────────────────────

// oauthError redirects to redirect_uri with error params, or writes plain HTTP error
// if redirect_uri is empty/invalid.
func oauthError(w http.ResponseWriter, redirectURI, state, errCode, errDesc string) {
	if redirectURI == "" {
		http.Error(w, fmt.Sprintf("%s: %s", errCode, errDesc), http.StatusBadRequest)
		return
	}
	target, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, fmt.Sprintf("%s: %s", errCode, errDesc), http.StatusBadRequest)
		return
	}
	q := target.Query()
	q.Set("error", errCode)
	if errDesc != "" {
		q.Set("error_description", errDesc)
	}
	if state != "" {
		q.Set("state", state)
	}
	target.RawQuery = q.Encode()
	w.Header().Del("Content-Security-Policy")
	w.Header().Set("Location", target.String())
	w.WriteHeader(http.StatusFound)
}

// maxEchoedValueLen bounds how much of a caller-supplied value (a rejected
// redirect_uri, a client_name) is echoed back or written to the log. RFC 7591
// bounds neither field, so an unbounded echo would let a single request write
// an arbitrarily large log line.
const maxEchoedValueLen = 512

// truncateEchoedValue clips s to maxEchoedValueLen on a rune boundary, so a
// multi-byte sequence is never cut in half.
//
// The boundary is found by walking back to the nearest rune start, which
// moves at most three bytes and looks only at the bytes around the cut. An
// earlier version instead re-tested the whole prefix with utf8.ValidString
// and stripped a rune at a time until it passed: on input carrying an invalid
// byte anywhere before the cut that condition never became true, so it ate the
// entire string and logged nothing but the ellipsis — erasing the one detail
// the caller needed precisely when the input was malformed.
func truncateEchoedValue(s string) string {
	if len(s) <= maxEchoedValueLen {
		return s
	}
	cut := maxEchoedValueLen
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

func tokenError(w http.ResponseWriter, errCode, errDesc string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             errCode,
		"error_description": errDesc,
	})
}

// hasPrompt reports whether the space-delimited prompt parameter holds v.
func hasPrompt(q url.Values, v string) bool {
	return slices.Contains(strings.Fields(q.Get("prompt")), v)
}
