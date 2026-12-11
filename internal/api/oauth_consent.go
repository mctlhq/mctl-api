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
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/operations"
)

// consentCookie prefixes the per-flow consent cookie. It is a CSRF defence
// that also keeps flows apart: SameSite=Lax keeps it off a cross-site form
// POST, and each flow's cookie is named after its token hash, so two consent
// pages open in one browser do not overwrite each other. It is not a second
// factor: its value is sha256(token), so any HTTP client holding the token can
// send it. The single-use token is the secret that guards a consent.
const consentCookie = "__Host-mctl_consent"

// consentCookieName is the cookie of the flow whose token hashes to hash.
func consentCookieName(hash string) string { return consentCookie + "_" + hash[:16] }

func clearConsentCookie(w http.ResponseWriter, hash string) {
	http.SetCookie(w, &http.Cookie{Name: consentCookieName(hash), Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
}

// oauthConsentDecisions counts POST /oauth/consent outcomes: approve, deny,
// or why the decision was refused (invalid_request, wrong_browser,
// invalid_token, store_error, internal_error). It picks up a CIMD sign-in
// where oauth_upstream_signins{result="consent_required"} leaves it.
var oauthConsentDecisions = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "oauth_consent_decisions_total",
	Help: "POST /oauth/consent outcomes by result (mctl-api#684).",
}, []string{"result"})

func init() { prometheus.MustRegister(oauthConsentDecisions) }

// authzCompletion is an authorization the upstream has signed a human in
// for. Login, PrincipalID and Groups come from the upstream sign-in only;
// ClientID and the rest from the authorization request.
type authzCompletion struct {
	Login         string
	PrincipalID   string
	Groups        []string
	ClientID      string
	RedirectURI   string
	CodeChallenge string
	ClientState   string
	Upstream      string
	ClientName    string
	// AuthMethod is a CIMD client's token_endpoint_auth_method, read from
	// its document at consent; empty for every other client.
	AuthMethod string
	// Resource is the flow resource (OAuthServer.FlowResource): "" for the
	// default API resource.
	Resource string
	// TeamGrantID and SelectedTenant are the pending team grant a Glovo
	// code is bound to; empty for every other flow.
	TeamGrantID    string
	SelectedTenant string
	// PersonalGrant marks TeamGrantID as a personal grant, with no team.
	PersonalGrant bool
	// AuthTime is the upstream's report of when the human last
	// authenticated (ID token auth_time), set for a link flow only.
	AuthTime int64
}

// issueGrant issues the authorization code, writes the oauth.grant_issued
// audit entry and returns the URL to send the client to.
func (h *Handlers) issueGrant(r *http.Request, c authzCompletion) (string, error) {
	o := h.opts.OAuthServer
	var code string
	var err error
	switch {
	case o.IsGlovoLinkFlow(c.Resource):
		code, err = o.IssueCodeForLink(r.Context(), c.Login, c.PrincipalID, c.ClientID, c.RedirectURI, c.CodeChallenge, c.Groups, c.AuthMethod, c.Resource, c.AuthTime)
	case c.PersonalGrant:
		code, err = o.IssueCodeForPersonalGrant(r.Context(), c.Login, c.PrincipalID, c.ClientID, c.RedirectURI, c.CodeChallenge, c.Groups, c.AuthMethod, c.Resource, c.TeamGrantID)
	default:
		code, err = o.IssueCodeForTeamGrant(r.Context(), c.Login, c.PrincipalID, c.ClientID, c.RedirectURI, c.CodeChallenge, c.Groups, c.AuthMethod, c.Resource, c.TeamGrantID, c.SelectedTenant)
	}
	if err != nil {
		return "", err
	}
	target, err := url.Parse(c.RedirectURI)
	if err != nil {
		return "", err
	}
	// The principal goes in the principal column; the client only in
	// parameters, so the two identities are never merged.
	params := map[string]string{
		"client_id":     c.ClientID,
		"client_kind":   o.ClientKind(c.ClientID),
		"client_name":   truncateEchoedValue(c.ClientName),
		"redirect_host": target.Host,
		"upstream":      c.Upstream,
		"resource":      c.Resource,
	}
	if c.TeamGrantID != "" && c.PersonalGrant {
		params["grant_kind"], params["team_grant_id"] = "personal", c.TeamGrantID
	} else if c.TeamGrantID != "" {
		params["tenant"], params["team_grant_id"] = c.SelectedTenant, c.TeamGrantID
	}
	h.logAudit(r, audit.Entry{
		UserID: c.Login, PrincipalID: c.PrincipalID,
		Operation: "oauth.grant_issued", Status: "succeeded",
		RiskLevel:  string(operations.RiskLow),
		Parameters: params,
	})

	cq := target.Query()
	cq.Set("code", code)
	if c.ClientState != "" {
		cq.Set("state", c.ClientState)
	}
	target.RawQuery = cq.Encode()
	return target.String(), nil
}

// finishAuthorization completes an authorization after the upstream sign-in:
// a CIMD client is first shown the consent page, every other client gets its
// code at once, as before. It writes the response and returns the metric
// result.
func (h *Handlers) finishAuthorization(w http.ResponseWriter, r *http.Request, c authzCompletion) string {
	o := h.opts.OAuthServer
	if o.IsGlovoFlow(c.Resource) {
		// Every client kind: a Glovo code is never issued without the human
		// choosing a team.
		return h.requestTeamConsent(w, r, c)
	}
	// A CIMD client is always shown the consent page. So is every client kind
	// on the Glovo account-link resource: the human must see which client
	// asks for an account-link token, whether it is CIMD, DCR or static.
	if o.IsCIMDClient(c.ClientID) || o.IsGlovoLinkFlow(c.Resource) {
		return h.requestConsent(w, r, c)
	}
	loc, err := h.issueGrant(r, c)
	if err != nil {
		slog.Error("failed to issue auth code", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return "internal_error"
	}
	w.Header().Del("Content-Security-Policy")
	http.Redirect(w, r, loc, http.StatusFound)
	return "issued"
}

func consentHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (h *Handlers) requestConsent(w http.ResponseWriter, r *http.Request, c authzCompletion) string {
	o := h.opts.OAuthServer
	var client auth.RegisteredClient
	if o.IsCIMDClient(c.ClientID) {
		var err error
		client, err = o.ResolveCIMDClient(r.Context(), c.ClientID)
		if err != nil {
			slog.Warn("oauth: client metadata document refused at consent", "client_id", c.ClientID, "error", err)
			http.Error(w, "the client's metadata document is unavailable", http.StatusBadRequest)
			return "client_unavailable"
		}
	} else {
		// A DCR, static or allowlisted client reaches the page on the link
		// resource only. It has no document, so its registry entry names it;
		// one with no entry (an allowlisted redirect) is shown by client id.
		client, _ = o.GetClient(c.ClientID)
	}
	redirect, err := url.Parse(c.RedirectURI)
	if err != nil {
		http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
		return "internal_error"
	}
	clientURL, _ := url.Parse(c.ClientID)
	name := client.ClientName
	if name == "" && clientURL != nil {
		name = clientURL.Hostname()
	}
	if name == "" {
		name = c.ClientID
	}
	token, err := auth.NewConsentToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return "internal_error"
	}
	// The scope is read once, here, and both shown and recorded: the
	// decision is checked against what the human saw, not the policy then.
	scope := o.ConsentScope(c.Resource)
	err = o.StoreConsent(r.Context(), token, auth.ConsentEntry{
		Login: c.Login, PrincipalID: c.PrincipalID, Groups: c.Groups,
		ClientID: c.ClientID, ClientName: client.ClientName, RedirectURI: c.RedirectURI,
		CodeChallenge: c.CodeChallenge, ClientState: []byte(c.ClientState), Upstream: c.Upstream,
		AuthMethod: client.AuthMethod, Resource: c.Resource, AuthTime: c.AuthTime, Scope: scope,
		BrowserHash: consentHash(token),
	})
	if err != nil {
		slog.Error("failed to store consent", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return "internal_error"
	}
	http.SetCookie(w, &http.Cookie{
		Name: consentCookieName(consentHash(token)), Value: consentHash(token), Path: "/", MaxAge: 300,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
	// A customer or a ZITADEL-only human in principal mode signs in with no
	// GitHub login; the page then names the principal instead.
	account := c.Login
	if account == "" {
		account = c.PrincipalID
	}
	lines := []string{
		"An application is asking to access MCTL on your behalf.",
		"Application: " + name,
		"Client ID: " + c.ClientID,
		"Returns to: " + redirect.Host,
	}
	if scope == auth.BridgeReadScope {
		lines = append(lines, "Access requested: read-only Bridge access ("+auth.BridgeReadScope+") to "+c.Resource)
	}
	lines = append(lines, "You are signed in as "+account+". The application does not choose this account.")
	renderShellPage(w, http.StatusOK, "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'"+consentFormTarget(redirect)+"; frame-ancestors 'none'", consentPage,
		shellData{Title: "Authorize this application?", Lines: lines, Page: consentPageData{Token: token}})
	return "consent_required"
}

// consentFormTarget is the extra form-action source the consent page needs:
// the decision is answered with a 302 to the client's redirect_uri, and
// browsers apply form-action to the redirects of a form submission too
// (Chrome blocked ChatGPT's return on 'self' alone). The URI was already
// matched against the client's document; a host with characters outside a
// plain origin adds nothing, which leaves the redirect blocked rather than
// the policy open.
func consentFormTarget(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	if !consentSourceChars(scheme, false) || scheme == "" {
		return ""
	}
	if scheme != "http" && scheme != "https" {
		// A native client's private-use scheme: a scheme source.
		return " " + scheme + ":"
	}
	if u.Host == "" || !consentSourceChars(u.Host, true) {
		return ""
	}
	res := " " + scheme + "://" + u.Host
	hostname := strings.ToLower(u.Hostname())
	if hostname == "oauth-redirect.googleusercontent.com" || hostname == "oauth-redirect-sandbox.googleusercontent.com" ||
		strings.HasSuffix(hostname, ".google.com") || hostname == "google.com" {
		res += " https://*.google.com"
	}
	return res
}

func consentSourceChars(s string, host bool) bool {
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-', r == '+':
		case host && (r >= 'A' && r <= 'Z' || r == ':' || r == '[' || r == ']'):
		default:
			return false
		}
	}
	return true
}

type consentPageData struct{ Token string }

// consentPage is drawn in the page shell, which escapes every line,
// client_name included.
var consentPage = shellPage("consent", `<form class="actions" method="post" action="/oauth/consent" onsubmit="if(this.submitted)return false;this.submitted=true;setTimeout(()=>{for(const b of this.querySelectorAll('button'))b.disabled=true},0)">
<input type="hidden" name="token" value="{{.Token}}">
<button type="submit" name="decision" value="approve">Allow</button>
<button class="secondary" type="submit" name="decision" value="deny">Deny</button>
</form>`)

// handleOAuthConsent takes the consent decision of the human who signed in.
//
// POST /oauth/consent  (form: token, decision=approve|deny)
func (h *Handlers) handleOAuthConsent(w http.ResponseWriter, r *http.Request) {
	if h.opts.OAuthServer == nil {
		http.NotFound(w, r)
		return
	}
	oauthConsentDecisions.WithLabelValues(h.takeConsentDecision(w, r)).Inc()
}

// takeConsentDecision writes the response to a consent decision and returns
// the metric result.
func (h *Handlers) takeConsentDecision(w http.ResponseWriter, r *http.Request) string {
	o := h.opts.OAuthServer
	r.Body = http.MaxBytesReader(w, r.Body, maxOAuthFormBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return "invalid_request"
	}
	token, decision := r.PostForm.Get("token"), r.PostForm.Get("decision")
	if token == "" || (decision != "approve" && decision != "deny") {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return "invalid_request"
	}
	// The cookie is checked before the token is spent, so a cross-site POST
	// or a replay from a browser without the flow's cookie is refused without
	// burning the consent out from under the human. This rests on the
	// browser's SameSite handling: the hash is computable from the token, so
	// a non-browser client holding the token passes this check.
	hash := consentHash(token)
	cookie, cerr := r.Cookie(consentCookieName(hash))
	if cerr != nil || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(hash)) != 1 {
		http.Error(w, "invalid or expired consent", http.StatusBadRequest)
		return "wrong_browser"
	}
	// From here the token is spent whatever happens next, so a replay cannot
	// retry it.
	e, ok, err := o.TakeConsent(r.Context(), token)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return "store_error"
	}
	if !ok {
		// A replayed or expired token tidies up its flow cookie too.
		clearConsentCookie(w, hash)
		http.Error(w, "invalid or expired consent", http.StatusBadRequest)
		return "invalid_token"
	}
	if subtle.ConstantTimeCompare([]byte(hash), []byte(e.BrowserHash)) != 1 {
		http.Error(w, "invalid or expired consent", http.StatusBadRequest)
		return "wrong_browser"
	}
	clearConsentCookie(w, hash)
	state := string(e.ClientState)
	if decision == "deny" {
		oauthError(w, e.RedirectURI, state, "access_denied", "the user denied the request")
		return "deny"
	}
	// Before any grant or code is written: the scope the human saw must still
	// be the one the resource asks for. A record with no scope (written
	// before it was recorded) passes only where none is asked for.
	if err := o.CheckConsentScope(e.Resource, e.Scope); err != nil {
		oauthError(w, e.RedirectURI, state, "access_denied", "the access requested has changed; start the authorization again")
		return "scope_changed"
	}
	c := authzCompletion{
		Login: e.Login, PrincipalID: e.PrincipalID, Groups: e.Groups, ClientID: e.ClientID,
		RedirectURI: e.RedirectURI, CodeChallenge: e.CodeChallenge, ClientState: state,
		Upstream: e.Upstream, ClientName: e.ClientName, AuthMethod: e.AuthMethod, Resource: e.Resource,
		AuthTime: e.AuthTime,
	}
	if e.PersonalGrant {
		if result, ok := h.selectPersonal(w, r, e, &c); !ok {
			return result
		}
	} else if e.TeamSelection || o.IsGlovoFlow(e.Resource) {
		if result, ok := h.selectTeam(w, r, e, &c); !ok {
			return result
		}
	}
	loc, err := h.issueGrant(r, c)
	if err != nil {
		slog.Error("failed to issue auth code", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return "internal_error"
	}
	w.Header().Del("Content-Security-Policy")
	http.Redirect(w, r, loc, http.StatusFound)
	return "approve"
}

// requestTeamConsent is the consent step of a Glovo flow: it lists the teams
// the principal may act for and asks the human to choose one. Nothing is
// preselected, even when exactly one team is eligible.
func (h *Handlers) requestTeamConsent(w http.ResponseWriter, r *http.Request, c authzCompletion) string {
	o := h.opts.OAuthServer
	if c.PrincipalID == "" || !o.PrincipalMode {
		oauthError(w, c.RedirectURI, c.ClientState, "access_denied", "Glovo pilot requires principal sign-in")
		return "team_denied"
	}
	teams, err := o.EligibleTeams(r.Context(), c.PrincipalID)
	if err != nil {
		slog.Warn("oauth: team eligibility unavailable at consent", "error", err)
		renderShellPage(w, http.StatusServiceUnavailable, "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'", teamRetryPage,
			shellData{Title: "Try again later", Lines: []string{"Your teams could not be checked right now. Start again in a moment."}})
		return "team_unavailable"
	}
	personal := false
	if len(teams) == 0 {
		if !o.PersonalGrantsEnabled() {
			oauthError(w, c.RedirectURI, c.ClientState, "access_denied", "no team is available for this account")
			return "team_denied"
		}
		// No team: a human holding the glovo:c2 consent is offered access
		// for itself alone. A failed read is a refusal, never a grant.
		switch err := o.PersonalGrantAllowed(r.Context(), c.PrincipalID, time.Now()); {
		case errors.Is(err, auth.ErrPersonalGrantRefused):
			oauthError(w, c.RedirectURI, c.ClientState, "access_denied", h.glovoNotApprovedDescription())
			return "team_denied"
		case err != nil:
			slog.Warn("oauth: personal glovo access unavailable at consent", "error", err)
			renderShellPage(w, http.StatusServiceUnavailable, "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'", teamRetryPage,
				shellData{Title: "Try again later", Lines: []string{"Your access could not be checked right now. Start again in a moment."}})
			return "team_unavailable"
		}
		personal = true
	}
	redirect, err := url.Parse(c.RedirectURI)
	if err != nil {
		http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
		return "internal_error"
	}
	name, authMethod := c.ClientID, c.AuthMethod
	if o.IsCIMDClient(c.ClientID) {
		client, err := o.ResolveCIMDClient(r.Context(), c.ClientID)
		if err != nil {
			slog.Warn("oauth: client metadata document refused at consent", "client_id", c.ClientID, "error", err)
			http.Error(w, "the client's metadata document is unavailable", http.StatusBadRequest)
			return "client_unavailable"
		}
		if client.ClientName != "" {
			name = client.ClientName
		}
		authMethod, c.ClientName = client.AuthMethod, client.ClientName
	} else if rc, ok := o.GetClient(c.ClientID); ok && rc.ClientName != "" {
		name, c.ClientName = rc.ClientName, rc.ClientName
	}
	token, err := auth.NewConsentToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return "internal_error"
	}
	err = o.StoreConsent(r.Context(), token, auth.ConsentEntry{
		Login: c.Login, PrincipalID: c.PrincipalID, Groups: c.Groups,
		ClientID: c.ClientID, ClientName: c.ClientName, RedirectURI: c.RedirectURI,
		CodeChallenge: c.CodeChallenge, ClientState: []byte(c.ClientState), Upstream: c.Upstream,
		AuthMethod: authMethod, Resource: c.Resource, BrowserHash: consentHash(token),
		TeamSelection: !personal, EligibleTenants: teams, PersonalGrant: personal,
	})
	if err != nil {
		slog.Error("failed to store consent", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return "internal_error"
	}
	http.SetCookie(w, &http.Cookie{
		Name: consentCookieName(consentHash(token)), Value: consentHash(token), Path: "/", MaxAge: 300,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
	account := c.Login
	if account == "" {
		account = c.PrincipalID
	}
	if personal {
		renderShellPage(w, http.StatusOK, "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'"+consentFormTarget(redirect)+"; frame-ancestors 'none'", personalConsentPage,
			shellData{Title: "Allow Glovo access", Lines: []string{
				"An application is asking to use Glovo on your behalf.",
				"Application: " + name,
				"Client ID: " + c.ClientID,
				"Returns to: " + redirect.Host,
				"You are signed in as " + account + ". This access is for you alone, not for a team, and lasts while your Glovo link consent is active.",
			}, Page: teamConsentPageData{Token: token}})
		return "consent_required"
	}
	renderShellPage(w, http.StatusOK, "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'"+consentFormTarget(redirect)+"; frame-ancestors 'none'", teamConsentPage,
		shellData{Title: "Choose a team", Lines: []string{
			"An application is asking to use Glovo on your behalf.",
			"Application: " + name,
			"Client ID: " + c.ClientID,
			"Returns to: " + redirect.Host,
			"You are signed in as " + account + ". Choose the one team this access is for; it cannot be changed without signing in again.",
		}, Page: teamConsentPageData{Token: token, Teams: teams}})
	return "consent_required"
}

// glovoNotApprovedDescription is the error_description of a Glovo sign-in by
// someone with no team who may not hold a personal grant (yet): what is
// missing and, when this server serves the access page, where to get it. It
// is wording only; the caller decides who is refused and with which code.
func (h *Handlers) glovoNotApprovedDescription() string {
	const msg = "Glovo access is not approved for this account yet."
	p := h.glovoAccessSelf
	if p == nil || !p.opts.enabled() || !h.opts.GlovoConsent.accessMounted() || h.opts.TenantAuthzMode != TenantAuthzPrincipal {
		return msg
	}
	return msg + " Record your consent and request access at " + p.opts.BaseURL + glovoAccessSelfPath + " , then connect again once it is approved."
}

// teamRetryPage has no actions: the human starts the sign-in again.
var teamRetryPage = shellPage("team-retry", ``)

type teamConsentPageData struct {
	Token string
	Teams []string
}

// teamConsentPage lists the eligible teams as radio buttons, none checked.
var teamConsentPage = shellPage("team-consent", `<form class="actions" method="post" action="/oauth/consent" onsubmit="if(this.submitted)return false;this.submitted=true;setTimeout(()=>{for(const b of this.querySelectorAll('button'))b.disabled=true},0)">
<input type="hidden" name="token" value="{{.Token}}">
{{range .Teams}}<label><input type="radio" name="tenant" value="{{.}}" required> {{.}}</label>
{{end}}<button type="submit" name="decision" value="approve">Allow</button>
<button class="secondary" type="submit" name="decision" value="deny" formnovalidate>Deny</button>
</form>`)

// personalConsentPage asks to allow access for the principal alone: there is
// no team to choose.
var personalConsentPage = shellPage("personal-consent", `<form class="actions" method="post" action="/oauth/consent" onsubmit="if(this.submitted)return false;this.submitted=true;setTimeout(()=>{for(const b of this.querySelectorAll('button'))b.disabled=true},0)">
<input type="hidden" name="token" value="{{.Token}}">
<button type="submit" name="decision" value="approve">Allow</button>
<button class="secondary" type="submit" name="decision" value="deny" formnovalidate>Deny</button>
</form>`)

// selectPersonal turns an approved personal Glovo consent into a pending
// personal grant. The decision carries no team; a posted one is refused. It
// is re-checked now: the principal still has no eligible team (one that
// gained a team takes the team path by signing in again) and still holds
// the consent. Any failed read is a refusal and writes no grant.
func (h *Handlers) selectPersonal(w http.ResponseWriter, r *http.Request, e auth.ConsentEntry, c *authzCompletion) (string, bool) {
	o := h.opts.OAuthServer
	state := string(e.ClientState)
	if e.TeamSelection || !o.IsGlovoFlow(e.Resource) || len(r.PostForm["tenant"]) != 0 {
		oauthError(w, e.RedirectURI, state, "access_denied", "this access is not for a team")
		return "team_denied", false
	}
	teams, err := o.EligibleTeams(r.Context(), e.PrincipalID)
	if err != nil {
		slog.Warn("oauth: team eligibility unavailable at personal consent decision", "error", err)
		oauthError(w, e.RedirectURI, state, "temporarily_unavailable", "access could not be checked; try again")
		return "team_unavailable", false
	}
	if len(teams) != 0 {
		oauthError(w, e.RedirectURI, state, "access_denied", "a team is now available; sign in again to choose it")
		return "team_denied", false
	}
	switch err := o.PersonalGrantAllowed(r.Context(), e.PrincipalID, time.Now()); {
	case errors.Is(err, auth.ErrPersonalGrantRefused):
		oauthError(w, e.RedirectURI, state, "access_denied", h.glovoNotApprovedDescription())
		return "team_denied", false
	case err != nil:
		slog.Warn("oauth: personal glovo access unavailable at consent decision", "error", err)
		oauthError(w, e.RedirectURI, state, "temporarily_unavailable", "access could not be checked; try again")
		return "team_unavailable", false
	}
	g, err := o.CreatePersonalGrant(r.Context(), e.PrincipalID, e.ClientID)
	if err != nil {
		slog.Error("failed to create personal grant", "error", err)
		oauthError(w, e.RedirectURI, state, "temporarily_unavailable", "the decision could not be recorded; try again")
		return "team_unavailable", false
	}
	c.TeamGrantID, c.PersonalGrant = g.ID, true
	return "", true
}

// selectTeam turns an approved Glovo consent into a pending team grant bound
// to the completion. The posted team must be exactly one non-empty value that
// is in the eligibility recomputed now. It writes the refusal and reports ok
// false on any failure; the consent token is already spent, so a refusal is
// final and writes no grant.
func (h *Handlers) selectTeam(w http.ResponseWriter, r *http.Request, e auth.ConsentEntry, c *authzCompletion) (string, bool) {
	o := h.opts.OAuthServer
	state := string(e.ClientState)
	vals := r.PostForm["tenant"]
	if !e.TeamSelection || len(vals) != 1 || vals[0] == "" {
		oauthError(w, e.RedirectURI, state, "access_denied", "exactly one team must be selected")
		return "team_denied", false
	}
	teams, err := o.EligibleTeams(r.Context(), e.PrincipalID)
	if err != nil {
		slog.Warn("oauth: team eligibility unavailable at consent decision", "error", err)
		oauthError(w, e.RedirectURI, state, "temporarily_unavailable", "teams could not be checked; try again")
		return "team_unavailable", false
	}
	if !slices.Contains(teams, vals[0]) {
		oauthError(w, e.RedirectURI, state, "access_denied", "the selected team is not available")
		return "team_denied", false
	}
	g, err := o.CreateTeamGrant(r.Context(), e.PrincipalID, e.ClientID, vals[0])
	if err != nil {
		slog.Error("failed to create team grant", "error", err)
		oauthError(w, e.RedirectURI, state, "temporarily_unavailable", "the selection could not be recorded; try again")
		return "team_unavailable", false
	}
	c.TeamGrantID, c.SelectedTenant = g.ID, g.Tenant
	return "", true
}
