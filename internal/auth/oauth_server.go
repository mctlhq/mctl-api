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

package auth

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	"github.com/mctlhq/mctl-api/internal/auth/cimd"
	"github.com/mctlhq/mctl-api/internal/auth/clientstore"
	"github.com/mctlhq/mctl-api/internal/auth/flowstore"
	"github.com/mctlhq/mctl-api/internal/auth/refreshstore"
	"github.com/mctlhq/mctl-api/internal/auth/teamgrant"
	"golang.org/x/net/idna"
)

// ErrServerError is returned by OAuth server operations that fail due to a
// transient infrastructure problem (e.g. database unavailability) rather than
// an invalid token or client credential. Token-endpoint handlers must respond
// with HTTP 500 / error:"server_error" when they encounter this sentinel.
var ErrServerError = errors.New("server_error")

// ErrInvalidClient means client authentication failed (RFC 6749 section 5.2
// invalid_client): a missing, invalid or replayed client assertion, an
// assertion from a client that must not send one, or a CIMD client whose
// document could not be resolved to an authentication method.
var ErrInvalidClient = errors.New("invalid_client")

// errResolverNotConfigured is returned by resolveGroupsChecked when
// OAuthServer.TenantResolver is nil. It is not a failure: callers treat it as
// "feature off" and keep whatever groups the session already carried, so a
// deployment without a gitops reader behaves exactly as it always has
// (mctl-api#411).
var errResolverNotConfigured = errors.New("tenant resolver not configured")

// errResolverBusy means the resolver could not answer without waiting, because
// the gitops reader is mid-refresh (it holds its write lock across git
// subprocesses). It is transient and expected about once a minute, so it is
// neither negatively cached nor logged above debug. The session keeps its own
// groups until the next attempt.
var errResolverBusy = errors.New("tenant resolver busy (gitops refresh in progress)")

// groupsStaleWarnAfter is the fixed threshold beyond which a present but
// unrefreshed gitops checkout gets a rate-limited warning logged, even though
// the resolution still succeeds from it. Not configurable, and never
// overridden by a *looser* GroupsMaxStaleness -- only a *stricter* one can
// turn staleness into a failure. See resolveGroupsChecked.
const groupsStaleWarnAfter = 15 * time.Minute

// defaultGroupsCacheTTL is used when GroupsCacheTTL is unset.
const defaultGroupsCacheTTL = 30 * time.Second

// resolverFailureTTL is how long a resolver failure is negatively cached,
// capped at the groups cache TTL. It is shorter than the success memo on
// purpose. During an outage it costs one tenant scan per 5s, which is noise.
// After recovery, sessions stay on the fallback (fail-closed, beyond grace)
// for at most this long, because while a failure is cached nothing asks
// the resolver.
const resolverFailureTTL = 5 * time.Second

// busyWaitLimit bounds how long a per-request resolution waits for an
// in-progress gitops refresh once the session is past GroupsDegradedGrace
// (see sessionGroups); busyPollInterval is how often it retries meanwhile.
// Variables so tests can shorten them.
var (
	busyWaitLimit    = 2 * time.Second
	busyPollInterval = 25 * time.Millisecond
)

// groupsCacheEntry is one memoized group-resolution result. It holds tenant
// groups only; "admins" is added on every read by withAdmins, so a cache hit
// still reflects IsAdmin as of that call and each caller gets its own slice.
type groupsCacheEntry struct {
	tenants   []string
	expiresAt time.Time
}

// nonBlockingTenantResolver is satisfied by a TenantResolver that can decline
// to answer instead of waiting on a lock. *gitops.Reader implements it.
// resolveGroupsChecked prefers it, so per-request resolution (ValidateJWT)
// never queues behind a gitops fetch.
type nonBlockingTenantResolver interface {
	TryGetTenantsForUser(login string) (namespaces []string, ok bool, err error)
}

// warnLimiter lets a warning through at most once per interval.
type warnLimiter struct {
	mu   sync.Mutex
	last time.Time
}

func (l *warnLimiter) allow(interval time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if !l.last.IsZero() && now.Sub(l.last) < interval {
		return false
	}
	l.last = now
	return true
}

// groupsWarnInterval rate-limits every group-resolution warning. ValidateJWT
// resolves on each request, so an unlimited warning on a failure path would
// log once per request for the length of an outage.
const groupsWarnInterval = time.Minute

// staleSyncSource is satisfied by a TenantResolver that can also report when
// its backing checkout last synced successfully. *gitops.Reader implements
// it. A resolver that cannot report sync state (test doubles, future
// implementations) simply skips the freshness gate in
// resolveGroupsChecked.
type staleSyncSource interface {
	LastSync() time.Time
}

// OAuthServer implements OAuth 2.0 Authorization Code flow with PKCE (RFC 7636).
// It acts as a public-client OAuth server backed by GitHub for user authentication.
// Access tokens are short-lived JWTs signed with HMAC-SHA256.
type OAuthServer struct {
	// TokenPrincipalChecker refuses a disabled/deleted principal at mint time,
	// including pending authorization codes approved before account deletion.
	TokenPrincipalChecker PrincipalChecker

	// newClientID overrides the random id source for dynamic registrations.
	// Nil in production; tests set it to force a collision with a static id.
	newClientID func() string
	// BaseURL is the public base URL of this server, e.g. "https://api.mctl.ai".
	BaseURL string
	// ConnectReady opens the Connect resource (ConnectResource) at authorize,
	// code exchange and refresh. Set once at startup from the same value the
	// router gets; false (the zero value) answers invalid_target.
	ConnectReady bool
	// GitHubClientID / GitHubClientSecret are the GitHub OAuth App credentials.
	GitHubClientID     string
	GitHubClientSecret string
	// JWTSecret is the HMAC-SHA256 signing key for issued access tokens.
	// It also stays required once asymmetric signing is on: refresh-token
	// derivation (deriveSuccessorRefreshToken) uses it as key material.
	JWTSecret []byte
	// AccessTokenAudience is the aud minted into and required of access
	// tokens; empty selects BaseURL.
	AccessTokenAudience string
	// SupportResource is the RFC 8707 resource of the tenant support agent
	// (OAUTH_SUPPORT_RESOURCE). A token minted for it is accepted by
	// verification but confined to a few routes (see internal/api). Empty
	// disables it: the resource answers invalid_target.
	SupportResource string
	// GlovoResource is the RFC 8707 resource of the Glovo MCP facade
	// (GLOVO_MCP_RESOURCE). Empty disables it. It is admitted for a flow only
	// while GlovoReady holds (GLOVO_ENABLED plus every dependency), and then
	// only with an explicit team grant; otherwise ErrGlovoNotReady.
	// Verification accepts it only as the single aud of a token and confines
	// it to no route yet (see internal/api).
	GlovoResource string
	// GlovoLinkResource is the RFC 8707 resource of the Glovo account-link
	// flow (GLOVO_LINK_RESOURCE). Empty disables it, and every other flow is
	// then unchanged. It is admitted only while GlovoReady holds. A token
	// minted for it carries auth_time, never has a refresh token, and is
	// refused by this server's own verification: only the Glovo service,
	// which checks the signature against the JWKS, accepts it.
	GlovoLinkResource string
	// DownstreamResources are the MCP servers that trust this server's
	// tokens (OAUTH_MCP_RESOURCES, mctl-api#1062). A token for one of them
	// is minted only for a principal and never accepted by this API.
	DownstreamResources []DownstreamResource
	// IsAdminPrincipal reports a platform admin (ADMIN_PRINCIPALS); it gates
	// admin-only downstream resources. Nil means no principal is an admin.
	IsAdminPrincipal func(principalID string) bool
	// GlovoEnabled is the kill switch (GLOVO_ENABLED, default false). The
	// Glovo resource is admitted only while it is on and GlovoReady holds;
	// GlovoResource alone never opens it.
	GlovoEnabled bool
	// TeamGrants stores the team grants of Glovo flows; TeamEligibility is
	// the live membership-and-allowlist answer. Both are required by
	// GlovoReady. Inject via main.go after construction.
	TeamGrants      teamgrant.Store
	TeamEligibility TeamEligibility
	// GlovoConsent admits a personal grant: a principal with no eligible
	// team that holds the glovo:c2 consent is scoped to itself. Nil (the
	// default, and GLOVO_CONSENT_ENABLED off) keeps the team-only behaviour:
	// no personal grant is created, exchanged, refreshed or resolved.
	GlovoConsent GlovoConsentSource
	// RejectHS256 refuses every HS256 access token (OAUTH_JWT_ACCEPT_HS256
	// false). The zero value accepts them.
	RejectHS256 bool
	// RequireAud ends the grace for aud-less HS256 tokens
	// (OAUTH_JWT_REQUIRE_AUD).
	RequireAud bool
	// signingAlg is the alg new access tokens are signed with ("" = HS256).
	signingAlg string
	keys       *accessTokenKeySet
	// onHMAC is a test hook called before any HMAC is computed on verify.
	onHMAC func()
	// PrincipalMode is TENANT_AUTHZ_MODE=principal (mctl-api#377): an
	// access token is then accepted only with a pid claim, which names the
	// caller's principal; groups are not resolved from the login, and a
	// session with no recorded principal cannot be refreshed.
	PrincipalMode bool
	// AllowedRedirectURIs is the whitelist of permitted redirect_uri values.
	AllowedRedirectURIs []string
	// AccessTokenTTL is the lifetime of issued access tokens (default: 1h).
	AccessTokenTTL time.Duration
	// RefreshTokenTTL is the lifetime of issued refresh tokens (default: 30d).
	RefreshTokenTTL time.Duration
	// GitHubValidator is used to resolve team memberships for GitHub logins.
	GitHubValidator *GitHubValidator
	// TenantResolver resolves which tenants a GitHub login belongs to.
	TenantResolver TenantResolver

	// GroupsMaxStaleness, when > 0, enables strict mode for group
	// resolution: a TenantResolver checkout whose last successful sync
	// (reported via an optional LastSync() time.Time method) is older than
	// this counts as a failed resolution, same as the resolver returning an
	// error. 0 (the default) disables strict mode: a stale-but-present
	// checkout is then used and only logged/alerted on (see
	// resolveGroupsChecked). Configured from OAUTH_GROUPS_MAX_STALENESS.
	GroupsMaxStaleness time.Duration
	// GroupsDegradedGrace bounds how long the groups stored with a refresh
	// token, or claimed by a JWT, may stand in for a failed group
	// resolution before this server fails closed to admins-only. 0 selects
	// AccessTokenTTL (falling back to 1h if that is also unset), which is
	// the bound requirements.md names.
	GroupsDegradedGrace time.Duration
	// GroupsCacheTTL memoizes a successful group resolution per login, so
	// the per-request re-resolution ValidateJWT performs costs at most one
	// TenantResolver lookup per login per this interval. 0 selects
	// defaultGroupsCacheTTL (30s).
	GroupsCacheTTL time.Duration

	// lastResolveOK is the Unix-nanosecond time of the last successful group
	// resolution anywhere in this process (not per-session, per design.md:
	// the failure being tolerated is a property of the resolver, not of any
	// one session). Seeded to process start by NewOAuthServer, so a pod that
	// boots with a broken gitops checkout still has a bounded grace window
	// rather than an open-ended one.
	lastResolveOK atomic.Int64

	// groupsCacheMu guards groupsCache, the per-login memo of a successful
	// group resolution. Modelled on GitHubValidator.cache.
	groupsCacheMu sync.Mutex
	groupsCache   map[string]groupsCacheEntry

	// resolverFailMu guards resolverFailErr/resolverFailUntil: the negative
	// cache. After a resolver failure, further resolutions return the same
	// error without touching the resolver for resolverFailureTTL (capped at
	// GroupsCacheTTL). Otherwise, during
	// an outage, every authenticated request would re-read and re-parse every
	// tenant file. The cache is process-wide, not per login, because every
	// failure it holds (never-synced checkout, strict-mode staleness,
	// ListTenants error) is a property of the resolver.
	resolverFailMu    sync.Mutex
	resolverFailErr   error
	resolverFailUntil time.Time

	// Rate limiters for the stale-checkout, degraded and fail-closed warnings.
	staleWarn      warnLimiter
	degradedWarn   warnLimiter
	failClosedWarn warnLimiter

	// RefreshStore is an optional persistent store for refresh tokens.
	// When non-nil it replaces the in-memory refreshTokens store, making
	// refresh tokens survive pod restarts. Inject via main.go after construction.
	RefreshStore refreshstore.Store

	// ClientStore is an optional persistent store for RFC 7591 dynamic
	// registrations. When non-nil, RegisterDynamicClient writes to it and
	// GetClient reads from it instead of the in-memory registry, so a client
	// that registered once and cached its client_id -- the Cloudflare MCP
	// portal in automatic mode -- still resolves after a pod restart
	// (mctlhq/mctl-api#395). Registration is then idempotent: the id is
	// derived from the registration metadata, so the same client re-registering
	// gets the same row back instead of adding one. Rows are bounded by
	// MaxRegisteredClients (least recently seen evicted) and by
	// PersistedClientRetention. Inject via main.go after construction.
	ClientStore clientstore.Store

	// FlowStore is an optional shared store for pending authorizations and
	// issued authorization codes. When nil they live in this process's
	// memory, which is correct only while mctl-api runs one replica: the
	// authorize request, the upstream callback and the token exchange can
	// each land on a different pod. Inject via main.go after construction.
	FlowStore flowstore.Store

	// PersistedClientRetention is how long a persisted registration survives
	// without being seen (registered again, or used for a token exchange or
	// refresh). It replaces ClientRegistrationTTL for the persistent store:
	// that TTL runs from registration, which would drop a client that
	// registered once and has been using its tokens ever since. 0 selects
	// defaultPersistedClientRetention; negative disables it, and with it the
	// GC of unused registrations.
	PersistedClientRetention time.Duration

	// UnusedClientRetention is the shorter retention of a persisted
	// registration that has never completed a token exchange, counted from
	// when it was last registered. Anyone can create such a row, and nothing
	// is lost with it: /oauth/register accepts only callbacks that the
	// allowlist or the loopback rule already admits, so a client that comes
	// back later with its cached client_id can still sign in. 0 selects
	// defaultUnusedClientRetention; negative disables it.
	UnusedClientRetention time.Duration

	// MaxRegisteredClients caps how many RFC 7591 dynamic registrations are
	// held at once. /oauth/register is unauthenticated, so without a ceiling
	// the map grows for the lifetime of the process — and it grows during
	// ordinary use, not just under attack: an MCP client that fans out across
	// several processes registers a separate client per process on every
	// start. When the cap is reached the oldest entry is evicted. 0 selects
	// defaultMaxRegisteredClients.
	MaxRegisteredClients int

	// ClientRegistrationTTL bounds how long a dynamic registration is kept.
	// The cap above bounds memory; this bounds *staleness*, which the cap
	// cannot: an MCP client that registers once per process on every start
	// leaves entries behind forever, so without an age limit the map fills
	// with dead registrations and eviction starts discarding live ones to
	// make room for them. 0 selects defaultClientRegistrationTTL; negative
	// disables expiry.
	//
	// Expiring a registration is close to harmless here, which is why this is
	// safe to add: /oauth/register only ever accepts redirect URIs that are
	// already on the static allowlist or are RFC 8252 loopback, so an expired
	// client's URIs remain acceptable on their own merits. What it loses is
	// the per-client scoping, and re-registering restores that.
	ClientRegistrationTTL time.Duration

	// CIMD resolves Client ID Metadata Documents (OAUTH_CIMD_ACCEPT). Nil
	// disables CIMD: an https client_id then resolves exactly as before.
	CIMD *cimd.Resolver
	// CIMDAdvertise (OAUTH_CIMD_ADVERTISE) announces CIMD in discovery. It
	// has no effect while CIMD is nil.
	CIMDAdvertise bool

	consents sync.Map // token → consentMem, used when FlowStore is nil
	jtis     sync.Map // client_id + "\x00" + jti → expiry, used when FlowStore is nil

	codes         authCodeStore
	refreshTokens refreshTokenStore
	clientsMu     sync.Mutex
	clients       map[string]RegisteredClient // clientID → client (RFC 7591)
	// static holds pre-registered public clients (OAUTH_PREREGISTERED_CLIENTS).
	// They are outside the dynamic registry on purpose: no TTL, no eviction
	// under MaxRegisteredClients, no dependence on this process having seen a
	// registration. A counterpart that cannot perform RFC 7591 registration
	// -- the Cloudflare MCP portal, whose manual OAuth stores one client id
	// per upstream -- needs an id that is still valid after a pod restart,
	// which the in-memory dynamic registry cannot promise (a ClientStore can,
	// for a counterpart that does register: mctlhq/mctl-api#395).
	static map[string]RegisteredClient
}

// defaultMaxRegisteredClients bounds the dynamic-registration map when
// MaxRegisteredClients is unset. Matches the ceiling mctl-telegram applies to
// the same endpoint.
const defaultMaxRegisteredClients = 1000

// defaultClientRegistrationTTL bounds the age of a dynamic registration when
// ClientRegistrationTTL is unset. 24h matches the ceiling mctl-telegram
// applies to the same endpoint, and comfortably outlasts any single
// authorization flow — a client that still needs its registration a day later
// can re-register, which is one unauthenticated POST.
const defaultClientRegistrationTTL = 24 * time.Hour

// defaultPersistedClientRetention bounds how long a persisted registration is
// kept without being seen. Longer than the 30-day refresh-token lifetime, so a
// client that stays signed in never loses its registration, and a client that
// has been gone for three months is not worth a row.
const defaultPersistedClientRetention = 90 * 24 * time.Hour

// defaultUnusedClientRetention bounds how long a persisted registration that
// never completed a sign-in is kept. A registration only has to outlive one
// authorization flow, as with defaultClientRegistrationTTL.
const defaultUnusedClientRetention = 24 * time.Hour

// persistedClientRetention resolves the configured value; negative means
// "never expire".
func (s *OAuthServer) persistedClientRetention() time.Duration {
	if s.PersistedClientRetention == 0 {
		return defaultPersistedClientRetention
	}
	return s.PersistedClientRetention
}

// unusedClientRetention resolves the configured value; negative means "no
// shorter retention for unused registrations".
func (s *OAuthServer) unusedClientRetention() time.Duration {
	if s.UnusedClientRetention == 0 {
		return defaultUnusedClientRetention
	}
	return s.UnusedClientRetention
}

// ErrClientIDTaken is returned by RegisterDynamicClient when the id derived
// for a registration is already held by something else: a pre-registered
// client, or (only on a hash collision) a stored client with different
// metadata. Handlers map it to a server error; it is never the caller's fault.
var ErrClientIDTaken = errors.New("derived client_id is already taken")

// dynamicClientIDPrefix marks ids minted by idempotent registration, so an
// operator reading a log line can tell them from the random ids of the
// in-memory registry and from pre-registered ids.
const dynamicClientIDPrefix = "dcr_"

// derivedClientID is the idempotency key of a persisted registration: a hash
// of the client name and the redirect-URI set (deduplicated and sorted, so the
// order a client lists its callbacks in does not matter; each URI byte-exact,
// as IsRedirectURIAllowed compares them). The same client registering again
// gets the same id; a different name or a different callback set is a
// different client. The id is not a secret -- this server is public-client
// only and PKCE is the proof -- so a plain hash is enough.
//
// client_name is optional (RFC 7591 §2), so two unrelated anonymous clients
// that use the same fixed callback -- the MCP Inspector's
// http://localhost:6274/oauth/callback, say -- share one id and one row.
// That is benign for public PKCE clients and is what bounds the rows; a
// client that wants its own record names itself. The name must be valid
// UTF-8 (the handler refuses anything else with invalid_client_metadata):
// json.Marshal would otherwise fold invalid bytes into U+FFFD and derive the
// same id for different names.
func derivedClientID(name string, canonicalURIs []string) string {
	// Marshal cannot fail here: the value is a struct of an int, a string and
	// a []string, none of which has a type json rejects. Were it ever to fail,
	// every client would hash the same nil input -- which the ClientName /
	// RedirectURIs comparison in RegisterDynamicClient would then refuse as a
	// collision rather than share.
	b, _ := json.Marshal(struct {
		V    int      `json:"v"`
		Name string   `json:"client_name"`
		URIs []string `json:"redirect_uris"`
	}{1, name, canonicalURIs})
	sum := sha256.Sum256(b)
	return dynamicClientIDPrefix + hex.EncodeToString(sum[:16])
}

// canonicalRedirectURIs returns uris deduplicated and sorted.
func canonicalRedirectURIs(uris []string) []string {
	out := slices.Clone(uris)
	slices.Sort(out)
	return slices.Compact(out)
}

// clientRegistrationTTL resolves the configured value, honouring a negative
// duration as "never expire".
func (s *OAuthServer) clientRegistrationTTL() time.Duration {
	if s.ClientRegistrationTTL == 0 {
		return defaultClientRegistrationTTL
	}
	return s.ClientRegistrationTTL
}

// clientExpired reports whether c is older than the configured TTL. Callers
// must hold clientsMu.
func (s *OAuthServer) clientExpired(c RegisteredClient, now time.Time) bool {
	ttl := s.clientRegistrationTTL()
	if ttl < 0 {
		return false
	}
	return now.Sub(c.CreatedAt) > ttl
}

// RegisteredClient stores a dynamically registered OAuth client (RFC 7591).
//
// This is the internal record, not the wire type. The registration response
// is assembled field by field in handleOAuthRegister, which is where the RFC
// 7591 §3.2.1 shape is decided — notably client_id_issued_at, which must be
// integer seconds and is emitted as CreatedAt.Unix() there. These struct tags
// are vestigial: nothing marshals this type. They are kept only because the
// field names would otherwise read as unexplained.
type RegisteredClient struct {
	ClientID     string    `json:"client_id"`
	ClientName   string    `json:"client_name,omitempty"`
	RedirectURIs []string  `json:"redirect_uris"`
	CreatedAt    time.Time `json:"client_id_issued_at,omitempty"`
	// AuthMethod is a CIMD client's token_endpoint_auth_method. It is never
	// part of a registration response.
	AuthMethod string `json:"-"`
}

// AddPreregisteredClient seeds a static public client. It is the narrower
// counterpart of AllowedRedirectURIs: an exact registration trusts one
// callback for exactly one client_id, where widening the global allowlist
// would loosen redirect acceptance for every dynamically registered client.
//
// The same shape rules IsRedirectURIAllowed relies on apply here, at
// startup, so a misconfiguration is a refused boot rather than a client that
// silently never works: absolute URL, https (or http on a loopback host per
// RFC 8252), no fragment, no userinfo. There is no client_secret: the server
// is public-client only, PKCE is the proof, and no field could change that.
//
// A loopback entry is accepted but matched with its port: a static client
// trusts exactly what it lists and never the port-agnostic loopback rule,
// so a native app that binds an ephemeral port cannot be pre-registered and
// has to use dynamic registration instead.
func (s *OAuthServer) AddPreregisteredClient(clientID, clientName string, redirectURIs []string) error {
	if strings.TrimSpace(clientID) == "" {
		return errors.New("pre-registered client: client_id is required")
	}
	// The id is a map key compared byte for byte at every lookup, so padding
	// would seed a client that only resolves when the counterpart sends the
	// same padding -- one that silently never works.
	if clientID != strings.TrimSpace(clientID) {
		return fmt.Errorf("pre-registered client %q: client_id has leading or trailing whitespace", clientID)
	}
	if len(redirectURIs) == 0 {
		return fmt.Errorf("pre-registered client %q: at least one redirect_uri is required", clientID)
	}
	seen := make(map[string]struct{}, len(redirectURIs))
	for _, raw := range redirectURIs {
		if strings.ContainsRune(raw, '\\') {
			return fmt.Errorf("pre-registered client %q: redirect_uri must not contain a backslash", clientID)
		}
		u, err := url.Parse(raw)
		if err != nil || !u.IsAbs() || u.Host == "" {
			return fmt.Errorf("pre-registered client %q: redirect_uri %q is not an absolute URL", clientID, raw)
		}
		if u.User != nil {
			return fmt.Errorf("pre-registered client %q: redirect_uri must not contain userinfo", clientID)
		}
		if u.Fragment != "" || strings.Contains(raw, "#") {
			return fmt.Errorf("pre-registered client %q: redirect_uri must not contain a fragment", clientID)
		}
		if u.Scheme != "https" && !isLoopbackRedirectURI(raw) {
			return fmt.Errorf("pre-registered client %q: redirect_uri scheme %q is not allowed (https, or http on a loopback host)", clientID, u.Scheme)
		}
		if _, dup := seen[raw]; dup {
			return fmt.Errorf("pre-registered client %q: redirect_uri %q listed twice", clientID, raw)
		}
		seen[raw] = struct{}{}
	}
	s.clientsMu.Lock()
	defer s.clientsMu.Unlock()
	if s.static == nil {
		s.static = make(map[string]RegisteredClient)
	}
	if _, dup := s.static[clientID]; dup {
		return fmt.Errorf("pre-registered client %q: duplicate client_id", clientID)
	}
	// GetClient consults the static registry first, so seeding an id that a
	// dynamic registration already holds would silently re-point that client
	// at a different redirect set. Refused whether or not that can happen in
	// the startup order main uses today; the method is exported.
	if _, taken := s.clients[clientID]; taken {
		return fmt.Errorf("pre-registered client %q: client_id already held by a dynamic registration", clientID)
	}
	s.static[clientID] = RegisteredClient{
		ClientID:     clientID,
		ClientName:   clientName,
		RedirectURIs: append([]string(nil), redirectURIs...),
		// Zero CreatedAt marks the record as static; nothing reads it for
		// expiry because GetClient never subjects static entries to the TTL.
	}
	return nil
}

// PreregisteredClientCount reports how many static clients are seeded.
func (s *OAuthServer) PreregisteredClientCount() int {
	s.clientsMu.Lock()
	defer s.clientsMu.Unlock()
	return len(s.static)
}

// mintClientID returns a fresh dynamic client id: 128 random bits, or
// whatever newClientID yields when a test has set it.
func (s *OAuthServer) mintClientID() string {
	if s.newClientID != nil {
		return s.newClientID()
	}
	b := make([]byte, 16)
	// crypto/rand.Read cannot report failure on the Go version this module
	// requires: since Go 1.24 it is documented never to return an error and
	// panics instead if the system source is broken. Handling the error here
	// would be unreachable code; the discard is deliberate, not an oversight.
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// staticClient returns the pre-registered client with this id, if any.
func (s *OAuthServer) staticClient(clientID string) (RegisteredClient, bool) {
	s.clientsMu.Lock()
	defer s.clientsMu.Unlock()
	c, ok := s.static[clientID]
	return c, ok
}

// isStatic reports whether clientID names a pre-registered client.
func (s *OAuthServer) isStatic(clientID string) bool {
	_, ok := s.staticRedirectURIs(clientID)
	return ok
}

// staticRedirectURIs returns the callbacks a pre-registered client trusts,
// and false when clientID is not a static client.
func (s *OAuthServer) staticRedirectURIs(clientID string) ([]string, bool) {
	s.clientsMu.Lock()
	defer s.clientsMu.Unlock()
	c, ok := s.static[clientID]
	if !ok {
		return nil, false
	}
	return c.RedirectURIs, true
}

// RegisterClient stores a dynamically registered client in the in-memory
// registry under a fresh random id and returns it. It never consults
// ClientStore; RegisterDynamicClient is the entry point that chooses between
// the two.
func (s *OAuthServer) RegisterClient(name string, redirectURIs []string) RegisteredClient {
	clientID := s.mintClientID()
	// A 128-bit random id colliding with a static one is not a realistic
	// event, but the consequence -- a dynamic registration shadowing a
	// pre-registered client -- is bad enough to rule out rather than accept.
	for s.isStatic(clientID) {
		clientID = s.mintClientID()
	}

	client := RegisteredClient{
		ClientID:     clientID,
		ClientName:   name,
		RedirectURIs: redirectURIs,
		CreatedAt:    time.Now(),
	}

	s.clientsMu.Lock()
	defer s.clientsMu.Unlock()
	if s.clients == nil {
		s.clients = make(map[string]RegisteredClient)
	}
	// Drop expired entries before consulting the cap, so a map full of dead
	// registrations does not force the eviction of live ones.
	now := time.Now()
	for id, c := range s.clients {
		if s.clientExpired(c, now) {
			delete(s.clients, id)
		}
	}

	max := s.MaxRegisteredClients
	if max <= 0 {
		max = defaultMaxRegisteredClients
	}
	for len(s.clients) >= max {
		// Evict by registration time. Anything still in flight was registered
		// seconds ago, so at a cap of this size the victim is always a stale
		// entry unless the map is being deliberately churned — and in that
		// case dropping registrations beats growing without bound.
		var oldestID string
		var oldestAt time.Time
		for id, c := range s.clients {
			if oldestID == "" || c.CreatedAt.Before(oldestAt) {
				oldestID, oldestAt = id, c.CreatedAt
			}
		}
		if oldestID == "" {
			break
		}
		delete(s.clients, oldestID)
	}
	s.clients[clientID] = client
	return client
}

// RegisterDynamicClient is the RFC 7591 registration entry point used by
// POST /oauth/register. Without a ClientStore it is RegisterClient, the
// in-memory registry with a random id, unchanged. With one, the registration
// is persisted and idempotent: the id is derived from the name and the
// redirect-URI set (derivedClientID), so a client that registers again gets
// its existing record back rather than a new row, and the record outlives the
// process. The caller must have validated the redirect URIs already.
func (s *OAuthServer) RegisterDynamicClient(name string, redirectURIs []string) (RegisteredClient, error) {
	return s.RegisterDynamicClientWithin(context.Background(), name, redirectURIs, nil)
}

// DynamicClientMissing reports that registering name with redirectURIs would
// create a client. A failed lookup is not an absence: it reports false.
func (s *OAuthServer) DynamicClientMissing(ctx context.Context, name string, redirectURIs []string) bool {
	if s.ClientStore == nil {
		return true
	}
	_, err := s.ClientStore.Get(ctx, derivedClientID(name, canonicalRedirectURIs(redirectURIs)))
	return errors.Is(err, clientstore.ErrNotFound)
}

// RegisterDynamicClientWithin is RegisterDynamicClient under a limit on new
// clients: admit, when not nil, is asked only when the registration would
// create a client (see clientstore.Store.Register; without a ClientStore every
// one does), and when it returns false the error is clientstore.ErrNotAdmitted.
// ctx bounds the store write.
func (s *OAuthServer) RegisterDynamicClientWithin(ctx context.Context, name string, redirectURIs []string, admit func() bool) (RegisteredClient, error) {
	if s.ClientStore == nil {
		if admit != nil && !admit() {
			return RegisteredClient{}, clientstore.ErrNotAdmitted
		}
		return s.RegisterClient(name, redirectURIs), nil
	}
	uris := canonicalRedirectURIs(redirectURIs)
	clientID := derivedClientID(name, uris)
	// A derived id can only equal a static one if an operator configured
	// exactly this string, but the consequence -- a dynamic registration
	// answering for a pre-registered client -- is the same one RegisterClient
	// rules out, so it is refused here too rather than trusted not to happen.
	if s.isStatic(clientID) {
		return RegisteredClient{}, fmt.Errorf("register client: %w", ErrClientIDTaken)
	}
	max := s.MaxRegisteredClients
	if max <= 0 {
		max = defaultMaxRegisteredClients
	}
	stored, err := s.ClientStore.Register(ctx, clientstore.Client{
		ClientID:     clientID,
		ClientName:   name,
		RedirectURIs: uris,
	}, max, admit)
	if errors.Is(err, clientstore.ErrNotAdmitted) {
		return RegisteredClient{}, err
	}
	if err != nil {
		slog.Error("oauth: client store register failed", "error", err)
		if errors.Is(err, clientstore.ErrNotStored) {
			return RegisteredClient{}, fmt.Errorf("register client: %w: %w", ErrServerError, clientstore.ErrNotStored)
		}
		return RegisteredClient{}, fmt.Errorf("register client: %w", ErrServerError)
	}
	// The store returns the first registration's record on a repeat. With a
	// 128-bit hash of the metadata it can only differ on a collision; never
	// hand one client another's callbacks, however unlikely.
	if stored.ClientName != name || !slices.Equal(stored.RedirectURIs, uris) {
		slog.Error("oauth: derived client_id collides with a different registration", "client_id", clientID)
		return RegisteredClient{}, fmt.Errorf("register client: %w", ErrClientIDTaken)
	}
	return fromStored(stored), nil
}

func fromStored(c clientstore.Client) RegisteredClient {
	return RegisteredClient{
		ClientID:     c.ClientID,
		ClientName:   c.ClientName,
		RedirectURIs: c.RedirectURIs,
		CreatedAt:    c.CreatedAt,
	}
}

// touchClient records that clientID used a grant, so the persistent store's
// cap and retention measure activity rather than registration age. A client
// that registered once and then only refreshes -- the portal -- would
// otherwise be the first evicted. Best effort: a failed touch must not fail
// the token exchange it rides on.
func (s *OAuthServer) touchClient(clientID string) {
	if s.ClientStore == nil || clientID == "" || s.isStatic(clientID) {
		return
	}
	if err := s.ClientStore.Touch(clientID); err != nil {
		slog.Warn("oauth: client store touch failed", "error", err)
	}
}

// GCPersistedClients deletes persisted registrations past
// PersistedClientRetention, and never-used ones past UnusedClientRetention. A
// no-op without a ClientStore or with a negative PersistedClientRetention,
// which turns off all deletion by age.
func (s *OAuthServer) GCPersistedClients() error {
	r, unused := s.persistedClientRetention(), s.unusedClientRetention()
	if s.ClientStore == nil || r < 0 {
		return nil
	}
	// A zero cutoff is older than any row, so it deletes nothing.
	var cutoff, unusedCutoff time.Time
	now := time.Now()
	if r > 0 {
		cutoff = now.Add(-r)
	}
	if unused > 0 {
		unusedCutoff = now.Add(-unused)
	}
	return s.ClientStore.GC(cutoff, unusedCutoff)
}

// clientLookupTimeout bounds a persistent-store lookup made by GetClient. It
// is reached from unauthenticated endpoints with a caller-chosen client_id
// (/oauth/authorize), so a degraded database must cost those requests a
// fraction of a second, not the store's 5s default, and must not hold pool
// slots long enough for failing traffic to saturate the pool.
const clientLookupTimeout = 500 * time.Millisecond

// isDerivedClientID reports whether id has the exact shape derivedClientID
// produces. Anything else cannot be in the persistent store, so it is
// answered without a query.
func isDerivedClientID(id string) bool {
	rest, ok := strings.CutPrefix(id, dynamicClientIDPrefix)
	if !ok || len(rest) != 32 {
		return false
	}
	_, err := hex.DecodeString(rest)
	return err == nil && rest == strings.ToLower(rest)
}

// GetClient returns a registered client by ID, or false if not found.
// Pre-registered clients are consulted first, then the persistent store when
// one is configured, otherwise the in-memory registry. A store lookup is
// bounded by clientLookupTimeout and is only made for an id of the derived
// shape; a store error reads as "not found".
func (s *OAuthServer) GetClient(clientID string) (RegisteredClient, bool) {
	if clientID == "" {
		return RegisteredClient{}, false
	}
	if s.ClientStore == nil {
		return s.localClient(clientID)
	}
	if c, ok := s.staticClient(clientID); ok {
		return c, true
	}
	if !isDerivedClientID(clientID) {
		return RegisteredClient{}, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), clientLookupTimeout)
	defer cancel()
	stored, err := s.ClientStore.Get(ctx, clientID)
	if err != nil {
		if !errors.Is(err, clientstore.ErrNotFound) {
			slog.Warn("oauth: client store lookup failed", "error", err)
		}
		return RegisteredClient{}, false
	}
	// Read as absent once past retention, without waiting for the GC
	// ticker, for the same reason the in-memory registry expires on read.
	// UnusedClientRetention is enforced by GC alone: the row is only a record
	// of the client's name and callbacks, so it serves until it is deleted.
	if r := s.persistedClientRetention(); r > 0 && time.Since(stored.LastSeenAt) > r {
		return RegisteredClient{}, false
	}
	return fromStored(stored), true
}

// ClientForLog resolves clientID for log enrichment only, without ever
// touching the persistent store: the caller is the failure branch of
// unauthenticated /oauth/token, where a database round-trip would add load
// exactly when the database is already failing, for nothing but a name in a
// log line. consulted is false when the answer would have needed the store
// (a derived dcr_ id with a store configured); found is then meaningless.
func (s *OAuthServer) ClientForLog(clientID string) (c RegisteredClient, found, consulted bool) {
	if clientID == "" {
		return RegisteredClient{}, false, true
	}
	if s.ClientStore == nil {
		c, found = s.localClient(clientID)
		return c, found, true
	}
	if c, ok := s.staticClient(clientID); ok {
		return c, true, true
	}
	if isDerivedClientID(clientID) {
		return RegisteredClient{}, false, false
	}
	return RegisteredClient{}, false, true
}

// localClient looks clientID up in the static and in-memory registries.
func (s *OAuthServer) localClient(clientID string) (RegisteredClient, bool) {
	s.clientsMu.Lock()
	defer s.clientsMu.Unlock()
	if c, ok := s.static[clientID]; ok {
		return c, true
	}
	c, ok := s.clients[clientID]
	if !ok {
		return RegisteredClient{}, false
	}
	// An expired registration must read as absent rather than waiting for the
	// next RegisterClient to sweep it: otherwise expiry would depend on
	// unrelated traffic, and a quiet server would honour registrations
	// indefinitely.
	if s.clientExpired(c, time.Now()) {
		delete(s.clients, clientID)
		return RegisteredClient{}, false
	}
	return c, true
}

// RegisteredClientCount reports how many registrations the IN-MEMORY
// registry holds. With a ClientStore configured that registry is unused and
// this is 0; the persisted rows live in oauth_registered_clients. Exported for
// tests and for visibility into the in-memory cap.
func (s *OAuthServer) RegisteredClientCount() int {
	s.clientsMu.Lock()
	defer s.clientsMu.Unlock()
	return len(s.clients)
}

// NewOAuthServer creates a ready-to-use OAuthServer with sensible defaults.
func NewOAuthServer(baseURL, ghClientID, ghClientSecret string, jwtSecret []byte, allowedRedirectURIs []string, ghValidator *GitHubValidator) *OAuthServer {
	s := &OAuthServer{
		BaseURL:             baseURL,
		GitHubClientID:      ghClientID,
		GitHubClientSecret:  ghClientSecret,
		JWTSecret:           jwtSecret,
		AllowedRedirectURIs: allowedRedirectURIs,
		// 1h, was 7*24h. Nothing in production read that 7-day default —
		// main.go overwrites it from OAUTH_TOKEN_TTL, whose own default is 1h,
		// and IssueJWT falls back to 1h when the field is zero. So the
		// constructor was the only place claiming a week, and it claimed it to
		// every caller that did not know to override: tests, and any future
		// wiring. A default that disagrees with both the configured value and
		// the fallback is a trap, and the safe direction for a credential
		// lifetime is the short one.
		AccessTokenTTL:  1 * time.Hour,
		RefreshTokenTTL: 30 * 24 * time.Hour,
		GitHubValidator: ghValidator,
	}
	s.codes.init()
	s.refreshTokens.init()
	// Seeds the degraded-grace window from process start, not from whenever
	// the first resolution happens to run: a pod that boots with a broken
	// gitops checkout still has a bounded window rather than an open-ended
	// one (design.md "A checked resolver").
	s.lastResolveOK.Store(time.Now().UnixNano())
	return s
}

// ResolveGroups resolves the tenant groups for a GitHub login at sign-in.
// It is the exported entry point used at login
// (internal/api/oauth_handlers.go, right after the GitHub OAuth callback
// validates the login) and is built over resolveGroups. A resolver failure
// is returned, wrapped in ErrServerError, and the caller must not issue a
// token: the groups resolved here become the access token and the 30-day
// refresh-token snapshot, so an incomplete set would lock the user out of
// their tenants with nothing saying why (mctl-api#158). A deployment with
// no TenantResolver is the feature being off, not a failure: it yields
// "admins" as computed right now, as before. Unlike the per-request paths,
// login waits out an in-progress gitops refresh rather than accepting a
// "busy" decline. Login is not a hot path.
//
// ctx is checked before and after the lookup; TenantResolver itself takes
// no context, so a cancelled request is not interrupted mid-lookup.
func (s *OAuthServer) ResolveGroups(ctx context.Context, login string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("resolve groups: %w: %w", ErrServerError, err)
	}
	groups, err := s.resolveGroups(login, true)
	if errors.Is(err, errResolverNotConfigured) {
		return s.withAdmins(login, nil), nil
	}
	if err != nil {
		return nil, fmt.Errorf("resolve groups: %w: %w", ErrServerError, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("resolve groups: %w: %w", ErrServerError, err)
	}
	return groups, nil
}

// resolveGroupsChecked resolves groups for login, reporting failure instead
// of hiding it -- unlike the free function resolveGroups in oidc.go, and
// unlike this method's own predecessor. Rules, in order:
//
//  1. "admins" always comes from GitHubValidator.IsAdmin(login), computed
//     fresh on every call. It is never taken from a stored or claimed value:
//     that is what lets admin status be granted or withdrawn on the same
//     terms as any other group (requirements.md).
//  2. TenantResolver == nil returns errResolverNotConfigured. This is not a
//     failure; it means the feature is off. Callers keep the stored/claimed
//     groups verbatim (groupsForSession), so a deployment without a gitops
//     reader is unaffected.
//  3. A memoized result younger than GroupsCacheTTL is reused without
//     touching the resolver, bounding the added cost of per-request
//     resolution (ValidateJWT) to one lookup per login per TTL. A failure is
//     memoized too, process-wide, for resolverFailureTTL (5s), so an outage
//     costs at most one resolver lookup per 5s rather than one per request. The
//     lookup itself never waits: a resolver that implements
//     nonBlockingTenantResolver (gitops.Reader) and is mid-refresh answers
//     errResolverBusy, which callers treat like a failure but without
//     negative caching or a warning.
//  4. Freshness gate (checkResolverFreshness): if the resolver also reports
//     LastSync() (gitops.Reader does), a checkout that has never synced, or
//     that is stale beyond a configured GroupsMaxStaleness (strict mode), is
//     treated as a failed resolution -- never as "this user has no tenants".
//     A stale-but-present checkout under strict mode's threshold (or with
//     strict mode off) is not a failure; it is used, with a rate-limited
//     warning past the fixed groupsStaleWarnAfter.
//  5. A GetTenantsForUser error is a failure, wrapped with the login for
//     context.
//  6. On success the result is memoized and lastResolveOK is advanced, which
//     is what keeps the degraded-grace window from drifting toward
//     fail-closed while the resolver keeps working (even from a stale
//     checkout).
func (s *OAuthServer) resolveGroupsChecked(login string) ([]string, error) {
	return s.resolveGroups(login, false)
}

// resolveGroups implements resolveGroupsChecked. With wait set, the lookup
// blocks on the resolver instead of declining with errResolverBusy (used at
// login, see ResolveGroups).
func (s *OAuthServer) resolveGroups(login string, wait bool) ([]string, error) {
	if s.TenantResolver == nil {
		return nil, errResolverNotConfigured
	}
	if tenants, ok := s.cachedGroups(login); ok {
		return s.withAdmins(login, tenants), nil
	}
	// Login (wait) pays to get the right answer: it skips the negative
	// cache, since what it resolves becomes the refresh-token snapshot.
	if !wait {
		if err := s.recentResolverFailure(); err != nil {
			return nil, err
		}
	}
	if err := s.checkResolverFreshness(login); err != nil {
		s.noteResolverFailure(err)
		return nil, err
	}
	tenants, err := s.lookupTenants(login, wait)
	if errors.Is(err, errResolverBusy) {
		return nil, err
	}
	if err != nil {
		// No login in the message: this error is memoized process-wide and
		// may be logged against other users; both log sites add "user".
		err = fmt.Errorf("resolve tenant groups: %w", err)
		s.noteResolverFailure(err)
		return nil, err
	}
	tenants = tenantsOnly(tenants)
	s.lastResolveOK.Store(time.Now().UnixNano())
	s.storeGroupsCache(login, tenants)
	return s.withAdmins(login, tenants), nil
}

// lookupTenants asks the resolver for login's tenants. Unless wait is set, it
// does so without waiting when the resolver supports that (see
// nonBlockingTenantResolver), and returns errResolverBusy if it declined.
func (s *OAuthServer) lookupTenants(login string, wait bool) ([]string, error) {
	if nb, ok := s.TenantResolver.(nonBlockingTenantResolver); ok && !wait {
		tenants, answered, err := nb.TryGetTenantsForUser(login)
		if !answered {
			return nil, errResolverBusy
		}
		return tenants, err
	}
	return s.TenantResolver.GetTenantsForUser(login)
}

// recentResolverFailure returns the memoized resolver failure, if one was
// recorded less than resolverFailureTTL (capped at GroupsCacheTTL) ago.
// Recovery after an outage is bounded by that TTL: the memo is not cleared
// early, it simply expires.
func (s *OAuthServer) recentResolverFailure() error {
	s.resolverFailMu.Lock()
	defer s.resolverFailMu.Unlock()
	if s.resolverFailErr == nil || time.Now().After(s.resolverFailUntil) {
		return nil
	}
	return s.resolverFailErr
}

// noteResolverFailure memoizes err as the resolver's current failure for
// min(resolverFailureTTL, GroupsCacheTTL).
func (s *OAuthServer) noteResolverFailure(err error) {
	s.resolverFailMu.Lock()
	defer s.resolverFailMu.Unlock()
	ttl := min(resolverFailureTTL, s.groupsCacheTTL())
	s.resolverFailErr = err
	s.resolverFailUntil = time.Now().Add(ttl)
}

// checkResolverFreshness applies the freshness gate described on
// resolveGroupsChecked. It returns nil when resolution may proceed (fresh,
// stale-but-present with a rate-limited warning already logged, or the
// resolver does not report sync state at all), and a non-nil error only when
// the checkout is definitively too old to trust: never synced, or -- only in
// strict mode -- older than GroupsMaxStaleness.
func (s *OAuthServer) checkResolverFreshness(login string) error {
	src, ok := s.TenantResolver.(staleSyncSource)
	if !ok {
		return nil
	}
	last := src.LastSync()
	if last.IsZero() {
		// A missing tenants directory reads as (nil, nil), not an error
		// (gitops.Reader.ListTenants), which is indistinguishable from "this
		// user has no tenants" unless caught here first.
		return fmt.Errorf("gitops checkout for tenant resolution has never synced")
	}
	age := time.Since(last)
	if s.GroupsMaxStaleness > 0 && age > s.GroupsMaxStaleness {
		return fmt.Errorf("gitops checkout is %s old, beyond OAUTH_GROUPS_MAX_STALENESS (%s)", age.Round(time.Second), s.GroupsMaxStaleness)
	}
	// Independent of the strict-mode check above: the fixed 15m constant
	// never overrides a stricter operator setting, but it still applies (as
	// a warning, not a failure) whether or not strict mode is configured.
	if age > groupsStaleWarnAfter {
		s.warnStaleCheckout(login, age)
	}
	return nil
}

// warnStaleCheckout logs that a stale-but-present checkout is still being
// used to answer group resolution, rate-limited to once per minute so a
// long-lived incident does not flood logs.
func (s *OAuthServer) warnStaleCheckout(login string, age time.Duration) {
	if !s.staleWarn.allow(groupsWarnInterval) {
		return
	}
	slog.Warn("oauth: gitops checkout stale but present; resolving tenant groups from it anyway",
		"user", login, "age", age.Round(time.Second), "warn_after", groupsStaleWarnAfter)
}

// groupsCacheTTL resolves the configured memo TTL.
func (s *OAuthServer) groupsCacheTTL() time.Duration {
	if s.GroupsCacheTTL == 0 {
		return defaultGroupsCacheTTL
	}
	return s.GroupsCacheTTL
}

// cachedGroups returns the memoized tenant groups for login ("admins" not
// included), if an entry exists and has not yet expired.
func (s *OAuthServer) cachedGroups(login string) ([]string, bool) {
	s.groupsCacheMu.Lock()
	defer s.groupsCacheMu.Unlock()
	e, ok := s.groupsCache[login]
	if !ok || time.Now().After(e.expiresAt) {
		return nil, false
	}
	return e.tenants, true
}

// storeGroupsCache memoizes groups for login. Expired entries across the
// whole map are evicted opportunistically on every write (mirroring
// GitHubValidator.cache), so the map cannot grow without bound even though
// nothing ever sweeps it on a timer.
func (s *OAuthServer) storeGroupsCache(login string, tenants []string) {
	s.groupsCacheMu.Lock()
	defer s.groupsCacheMu.Unlock()
	if s.groupsCache == nil {
		s.groupsCache = make(map[string]groupsCacheEntry)
	}
	now := time.Now()
	for k, e := range s.groupsCache {
		if now.After(e.expiresAt) {
			delete(s.groupsCache, k)
		}
	}
	s.groupsCache[login] = groupsCacheEntry{tenants: tenants, expiresAt: now.Add(s.groupsCacheTTL())}
}

// withAdmins returns a new slice holding tenants -- with any incidental
// "admins" entry stripped -- plus a freshly computed "admins" when login is
// currently an admin. The result never aliases tenants, so it is safe to hand
// out from the memo. This
// is the only place group lists are assembled from a fresh IsAdmin check, so
// every caller that wants "admins" reflects live admin status goes through
// here rather than trusting a stored or claimed copy.
func (s *OAuthServer) withAdmins(login string, tenants []string) []string {
	groups := tenantsOnly(tenants)
	if s.GitHubValidator.IsAdmin(login) {
		groups = append([]string{"admins"}, groups...)
	}
	return groups
}

// tenantsOnly strips any "admins" entry from groups. Used to sanitize a
// stored or claimed snapshot before treating it as a fallback: that snapshot
// is never trusted as evidence of admin status, because withAdmins
// recomputes "admins" fresh every time.
func tenantsOnly(groups []string) []string {
	if len(groups) == 0 {
		return nil
	}
	out := make([]string, 0, len(groups))
	for _, g := range groups {
		if g != "admins" {
			out = append(out, g)
		}
	}
	return out
}

// degradedGrace resolves GroupsDegradedGrace, defaulting to AccessTokenTTL
// (the bound requirements.md names), and falling back further to 1h -- the
// same default IssueJWT itself falls back to -- if AccessTokenTTL is also
// unset.
func (s *OAuthServer) degradedGrace() time.Duration {
	if s.GroupsDegradedGrace != 0 {
		return s.GroupsDegradedGrace
	}
	if s.AccessTokenTTL != 0 {
		return s.AccessTokenTTL
	}
	return time.Hour
}

// lastResolveOKTime returns the last time any group resolution in this
// process succeeded.
func (s *OAuthServer) lastResolveOKTime() time.Time {
	return time.Unix(0, s.lastResolveOK.Load())
}

// groupsForSession returns the groups a token should carry for login, given
// the groups previously recorded for that session -- the snapshot stored
// with a refresh token, or the groups a JWT already claims. This is the
// degradation policy described in design.md "A checked resolver" /
// "groupsForSession":
//
//   - resolution succeeded: return the freshly resolved groups.
//   - no TenantResolver configured: return stored unchanged (feature off).
//   - any other failure, within GroupsDegradedGrace of the last successful
//     resolution anywhere in the process: return the stored tenant groups
//     with "admins" recomputed fresh, and log a warning. A resolver outage
//     is tolerated for a bounded window rather than either defeating a
//     removal forever or logging every session out on a single failed
//     git fetch.
//   - any other failure, beyond that grace window: fail closed to
//     admins-only, and log a warning. This is the bound that keeps a
//     resolver outage from defeating a tenant removal for longer than one
//     access-token TTL.
func (s *OAuthServer) groupsForSession(login string, stored []string) []string {
	groups, _ := s.sessionGroups(login, stored)
	return groups
}

// sessionGroups is groupsForSession that also reports whether the result is
// a fresh resolution (true), as opposed to the stored groups passed through
// or a degraded/fail-closed fallback (false).
func (s *OAuthServer) sessionGroups(login string, stored []string) ([]string, bool) {
	groups, err := s.resolveGroupsChecked(login)
	if err == nil {
		return groups, true
	}
	if errors.Is(err, errResolverNotConfigured) {
		return stored, false
	}
	// Busy says nothing about resolver health: we chose not to wait on an
	// in-progress gitops refresh. Within grace the session's groups are used
	// as-is. Beyond grace the snapshot is no longer trustworthy, but a busy
	// resolver can still answer, so wait for it -- boundedly, since a refresh
	// whose git fetch hangs holds the lock for up to gitCommandTimeout. Only
	// if it stays busy does this fall through to the fail-closed branch, so
	// a persistently locked reader cannot defeat a tenant removal (and the
	// first request after an idle spell, landing inside a normal short
	// refresh, is still answered correctly rather than failed closed).
	if errors.Is(err, errResolverBusy) {
		if time.Since(s.lastResolveOKTime()) <= s.degradedGrace() {
			slog.Debug("oauth: gitops refresh in progress; using session's tenant groups", "user", login)
			return s.withAdmins(login, tenantsOnly(stored)), false
		}
		if groups, err = s.awaitBusyResolver(login); err == nil {
			return groups, true
		}
	}
	if time.Since(s.lastResolveOKTime()) <= s.degradedGrace() {
		if s.degradedWarn.allow(groupsWarnInterval) {
			slog.Warn("oauth: group resolution degraded; using stored tenant groups", "user", login, "error", err)
		}
		return s.withAdmins(login, tenantsOnly(stored)), false
	}
	if s.failClosedWarn.allow(groupsWarnInterval) {
		slog.Warn("oauth: group resolution unavailable beyond grace; dropping tenant groups", "user", login, "error", err)
	}
	return s.withAdmins(login, nil), false
}

// awaitBusyResolver retries a non-blocking resolution while the resolver
// reports busy, for at most busyWaitLimit, and returns the last result.
func (s *OAuthServer) awaitBusyResolver(login string) ([]string, error) {
	deadline := time.Now().Add(busyWaitLimit)
	for {
		time.Sleep(busyPollInterval)
		groups, err := s.resolveGroups(login, false)
		if !errors.Is(err, errResolverBusy) || !time.Now().Before(deadline) {
			return groups, err
		}
	}
}

// ValidateRedirectPrefix reports whether a wildcard OAUTH_ALLOWED_REDIRECT_URIS
// entry (one ending in "*") is well formed: an https URL with a host and a
// path, the "*" only as the last character, and no userinfo, query or
// fragment. The matcher compares scheme, host and path only, so a query or
// fragment in an entry would be silently dropped and the entry would admit
// more than it reads; such entries are refused instead. Exact entries (no
// trailing "*") are not checked here.
func ValidateRedirectPrefix(entry string) error {
	_, err := parseRedirectPrefix(entry)
	return err
}

func parseRedirectPrefix(entry string) (*url.URL, error) {
	prefix, ok := strings.CutSuffix(entry, "*")
	if !ok {
		return nil, fmt.Errorf("wildcard entry must end in *")
	}
	if strings.ContainsAny(prefix, "*?#\\") {
		return nil, fmt.Errorf("wildcard entry may contain * only as its last character and no ?, # or backslash")
	}
	pu, err := url.Parse(prefix)
	if err != nil {
		return nil, fmt.Errorf("wildcard entry is not a URL: %w", err)
	}
	if pu.Scheme != "https" || pu.Host == "" || !strings.HasPrefix(pu.Path, "/") || pu.User != nil || pu.Opaque != "" {
		return nil, fmt.Errorf("wildcard entry must be an https URL with a host, no userinfo and a non-empty path prefix")
	}
	return pu, nil
}

// sharedTenantCallbackHost serves one OAuth callback for all Cloudflare
// accounts (MCP server portals). The MCP portal's client metadata document
// lists it, but anyone with a Cloudflare account can configure their own
// portal to send this server's users there under that client_id. Portal users
// sign in through the portal's own /servers-callback, which is per hostname.
const sharedTenantCallbackHost = "oauth-callbacks.cloudflareaccess.com"

// callbackHostProfile maps a host name the way a browser does before looking
// it up (UTS 46). Underscores and the like stay allowed, as browsers allow
// them.
var callbackHostProfile = idna.New(idna.MapForLookup(), idna.StrictDomainName(false))

// isSharedTenantCallback reports whether uri is on sharedTenantCallbackHost,
// however the host is spelled: it is compared in the ASCII form a browser
// would visit, which maps U+3002 to "." and fullwidth letters to ASCII ones.
// An unparsable uri, or a host with no such form, counts as shared: it must
// not be accepted on the strength of this check.
func isSharedTenantCallback(uri string) bool {
	u, err := url.Parse(uri)
	if err != nil {
		return true
	}
	host, err := callbackHostProfile.ToASCII(u.Hostname())
	if err != nil {
		return true
	}
	return strings.EqualFold(strings.TrimRight(host, "."), sharedTenantCallbackHost)
}

// IsRedirectURIAllowed returns true if uri is in the static whitelist, is a
// loopback callback, or was registered by the client identified by clientID.
// Allowlist entries ending with "/*" are treated as prefix matches
// (e.g. "https://chatgpt.com/connector/oauth/*" matches any path under that prefix).
//
// The clientID scope matters. This used to search every registered client's
// URIs, so any one registration vouched for a URI on behalf of all of them:
// with open dynamic registration, an attacker could register a client pointing
// at their own callback and then start a flow under a privileged client's ID
// with that callback, and the code would be delivered to them. PKCE is no help
// there — whoever starts the flow chooses the challenge. Registrations are now
// only honoured for the client that made them.
func (s *OAuthServer) IsRedirectURIAllowed(clientID, uri string) bool {
	return s.IsRedirectURIAllowedCtx(context.Background(), clientID, uri)
}

// IsRedirectURIAllowedCtx is IsRedirectURIAllowed with the caller's context,
// which a CIMD client_id needs for its metadata fetch.
func (s *OAuthServer) IsRedirectURIAllowedCtx(ctx context.Context, clientID, uri string) bool {
	// A pre-registered client trusts the callbacks it lists and nothing else:
	// not the global allowlist, not the loopback rule. That is the property
	// static registration exists to give -- onboarding one counterpart must
	// not let its id be used with a callback it never registered -- so it is
	// decided here, before either general rule can answer for it.
	if uris, ok := s.staticRedirectURIs(clientID); ok {
		return slices.Contains(uris, uri)
	}
	// A CIMD client is decided by its own metadata document alone, ahead of
	// the global allowlist and the loopback rule, with no fallback: an
	// unresolvable document refuses.
	if s.CIMD != nil && cimd.IsCIMDURL(clientID) {
		doc, err := s.CIMD.Resolve(ctx, clientID)
		if err != nil {
			slog.Warn("oauth: client metadata document refused", "client_id", clientID, "error", err)
			return false
		}
		if !cimd.RedirectAllowed(doc.RedirectURIs, uri) {
			dropped := make([]string, len(doc.DroppedRedirectURIs))
			for i, d := range doc.DroppedRedirectURIs {
				dropped[i] = clipForLog(d)
			}
			slog.Warn("oauth: redirect_uri not in the client metadata document", "client_id", clientID, "redirect_uri", clipForLog(uri), "redirect_uri_len", len(uri), "dropped_redirect_uris", dropped)
			return false
		}
		// A document can name a callback every account of a hosting provider
		// shares, so the document vouching for it says nothing about who
		// receives the code.
		if isSharedTenantCallback(uri) {
			slog.Warn("oauth: redirect_uri is a callback shared between tenants", "client_id", clientID, "redirect_uri", clipForLog(uri))
			return false
		}
		return true
	}
	for _, allowed := range s.AllowedRedirectURIs {
		if strings.HasSuffix(allowed, "*") {
			allowedParsed, err := parseRedirectPrefix(allowed)
			if err != nil {
				continue
			}
			u, err := url.Parse(uri)
			if err != nil || u.Scheme != allowedParsed.Scheme || !strings.EqualFold(u.Host, allowedParsed.Host) || u.User != nil || u.Fragment != "" {
				continue
			}
			// Reject dot-segments and URL-encoded dots in the path to prevent traversal evasion.
			if strings.Contains(u.Path, "..") || strings.Contains(u.Path, "/.") || strings.Contains(u.RawPath, "%2e") || strings.Contains(u.RawPath, "%2E") || strings.ContainsRune(u.Path, '\\') {
				continue
			}
			if !strings.HasPrefix(u.Path, allowedParsed.Path) {
				continue
			}
			// A delimiter-terminated prefix like "-" requires a non-empty remainder.
			if strings.HasSuffix(allowedParsed.Path, "-") && u.Path == allowedParsed.Path {
				continue
			}
			return true
		} else if allowed == uri {
			return true
		}
	}
	// Loopback redirects (RFC 8252 §7.3). A native app — the mctl CLI, Claude
	// Code — binds an ephemeral port and cannot know it ahead of registration,
	// so the port must not take part in the comparison and no static allowlist
	// entry can cover it. Without this, such a client works only until its
	// registration is gone -- a restart of the in-memory registry, or expiry
	// or eviction in either registry -- while the client keeps its cached
	// client_id and never re-registers, leaving authorize permanently at 400.
	//
	// Safe because the code is useless on its own: ExchangeCode verifies PKCE,
	// so a listener that intercepts a redirect on the user's own machine still
	// cannot redeem it without the verifier.
	if isLoopbackRedirectURI(uri) {
		return true
	}

	// Only this client's own registration counts.
	c, ok := s.GetClient(clientID)
	if !ok {
		return false
	}
	for _, u := range c.RedirectURIs {
		if u == uri {
			return true
		}
	}
	return false
}

// isLoopbackRedirectURI reports whether uri is a loopback redirect as described
// by RFC 8252 §7.3 — an http:// URI whose host is the local machine.
//
// The port is deliberately not examined: the whole point of the loopback flow is
// that the app picks a free port at runtime. The scheme is pinned to http
// because loopback listeners are plain HTTP by design, and https:// on a
// loopback host would be a sign of something other than this flow.
//
// "localhost" is accepted alongside the IP literals for compatibility with
// clients that use the name — RFC 8252 prefers the literals, since "localhost"
// resolves through the host's name resolution and could in principle be
// pointed elsewhere.
func isLoopbackRedirectURI(uri string) bool {
	// A backslash is not a valid URI character. Some user agents treat it as a
	// path separator while others (historically including Go) treated it as
	// userinfo, which is the classic allowlist/browser split that turns a
	// loopback check into an open redirect. Reject before parsing so the two
	// never get a chance to disagree.
	if strings.ContainsRune(uri, '\\') {
		return false
	}
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "http" {
		return false
	}
	// Userinfo has no place in a loopback callback, and accepting it would let
	// http://evil.com@localhost/callback pass the host check (Go's host is
	// localhost; some agents still treat the left of @ as the authority).
	if u.User != nil {
		return false
	}
	// Host names are case-insensitive (RFC 3986 §3.2.2) but url.Parse preserves
	// the case it was given, so "LOCALHOST" would otherwise miss.
	switch strings.ToLower(u.Hostname()) {
	case "127.0.0.1", "::1", "localhost":
		return true
	default:
		return false
	}
}

// GenerateState creates a secure random state value for CSRF protection.
func GenerateState() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Upstream identity providers an authorization can be started for. A
// pending authorization records its upstream, and each callback completes
// only its own (mctl-api#467).
const (
	UpstreamGitHub  = "github"
	UpstreamZitadel = "zitadel"
)

// StorePendingAuth stores a pending authorization keyed by opaque state,
// before the user has authenticated with GitHub.
func (s *OAuthServer) StorePendingAuth(ctx context.Context, state, clientID, redirectURI, codeChallenge, resource string) error {
	return s.storePending(ctx, state, pendingAuth{
		Upstream:      UpstreamGitHub,
		ClientID:      clientID,
		RedirectURI:   redirectURI,
		CodeChallenge: codeChallenge,
		Resource:      resource,
		CreatedAt:     time.Now(),
	})
}

// PendingOIDCAuth is an authorization whose user signs in at an OIDC
// upstream. Nonce and Verifier belong to that upstream leg; ClientState is
// the client's own state, returned with the code.
type PendingOIDCAuth struct {
	Upstream      string
	ClientID      string
	RedirectURI   string
	CodeChallenge string
	ClientState   string
	Nonce         string
	Verifier      string
	// Resource is the flow resource (FlowResource), "" for the default.
	Resource string
}

// StorePendingOIDCAuth stores a pending authorization under the state sent
// to the OIDC upstream.
func (s *OAuthServer) StorePendingOIDCAuth(ctx context.Context, state string, a PendingOIDCAuth) error {
	return s.storePending(ctx, state, pendingAuth{
		Upstream:      a.Upstream,
		ClientID:      a.ClientID,
		RedirectURI:   a.RedirectURI,
		CodeChallenge: a.CodeChallenge,
		ClientState:   a.ClientState,
		Nonce:         a.Nonce,
		Verifier:      a.Verifier,
		Resource:      a.Resource,
		CreatedAt:     time.Now(),
	})
}

func (s *OAuthServer) storePending(ctx context.Context, state string, p pendingAuth) error {
	if s.FlowStore == nil {
		s.codes.storePending(state, p)
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, flowStoreTimeout)
	defer cancel()
	rec := pendingRecord{pendingAuth: p, ClientState: []byte(p.ClientState)}
	if err := putFlow(ctx, s.FlowStore, flowstore.KindPending, state, rec, pendingAuthTTL); err != nil {
		slog.Error("oauth: flow store put pending failed", "error", err)
		return fmt.Errorf("store pending authorization: %w", ErrServerError)
	}
	return nil
}

// LoadPendingAuth returns and removes the pending auth entry for a state
// value. ok is false for an unknown or expired state; err is set only when
// the shared store could not be read, which is not the same answer and maps
// to a server error rather than "invalid state".
func (s *OAuthServer) LoadPendingAuth(ctx context.Context, state string) (pendingAuth, bool, error) {
	if s.FlowStore == nil {
		p, ok := s.codes.loadPending(state)
		return p, ok, nil
	}
	ctx, cancel := context.WithTimeout(ctx, flowStoreTimeout)
	defer cancel()
	var rec pendingRecord
	ok, err := takeFlow(ctx, s.FlowStore, flowstore.KindPending, state, &rec)
	if err != nil {
		slog.Error("oauth: flow store take pending failed", "error", err)
		return pendingAuth{}, false, fmt.Errorf("load pending authorization: %w", ErrServerError)
	}
	if !ok {
		return pendingAuth{}, false, nil
	}
	p := rec.pendingAuth
	p.ClientState = string(rec.ClientState)
	return p, true, nil
}

// pendingRecord is a pendingAuth as the shared store keeps it. ClientState
// is the client's raw state, which need not be UTF-8, and encoding/json
// would replace invalid bytes in a string; as []byte it is base64 and comes
// back byte for byte. It shadows the embedded string field.
type pendingRecord struct {
	pendingAuth
	ClientState []byte
}

// IssueCode generates a random authorization code for a GitHub login and
// the principal it signed in as ("" when it could not be resolved, which
// principal mode refuses before getting here). The code is stored alongside
// the PKCE challenge for later verification. A malformed principal id is
// refused here, at sign-in, rather than by IssueJWT once the code has been
// spent at the token endpoint.
func (s *OAuthServer) IssueCode(ctx context.Context, login, principalID, clientID, redirectURI, codeChallenge string, groups []string) (string, error) {
	return s.IssueCodeWithAuthMethod(ctx, login, principalID, clientID, redirectURI, codeChallenge, groups, "", "")
}

// IssueCodeWithAuthMethod is IssueCode for a CIMD client whose
// token_endpoint_auth_method was read from its document at consent. With
// none given, a CIMD client's document is resolved here instead.
func (s *OAuthServer) IssueCodeWithAuthMethod(ctx context.Context, login, principalID, clientID, redirectURI, codeChallenge string, groups []string, authMethod, resource string) (string, error) {
	return s.IssueCodeForTeamGrant(ctx, login, principalID, clientID, redirectURI, codeChallenge, groups, authMethod, resource, "", "")
}

// IssueCodeForTeamGrant is IssueCodeWithAuthMethod for a code bound to a
// pending team grant. A code for the Glovo resource without one is refused,
// so no path but the consent step can yield a Glovo token.
func (s *OAuthServer) IssueCodeForTeamGrant(ctx context.Context, login, principalID, clientID, redirectURI, codeChallenge string, groups []string, authMethod, resource, teamGrantID, selectedTenant string) (string, error) {
	return s.issueCodeForGrant(ctx, login, principalID, clientID, redirectURI, codeChallenge, groups, authMethod, resource, teamGrantID, selectedTenant, false)
}

// IssueCodeForLink is IssueCodeWithAuthMethod for the Glovo link resource: the
// code carries authTime, the upstream's own report of when the human last
// authenticated. A link code without one is refused, and so is a non-link
// resource, so no other flow can mint an auth_time.
func (s *OAuthServer) IssueCodeForLink(ctx context.Context, login, principalID, clientID, redirectURI, codeChallenge string, groups []string, authMethod, resource string, authTime int64) (string, error) {
	if !s.isGlovoLinkFlow(resource) || authTime <= 0 {
		return "", errors.New("a link code needs the link resource and an authentication time")
	}
	return s.issueCodeAt(ctx, login, principalID, clientID, redirectURI, codeChallenge, groups, authMethod, resource, "", "", false, authTime)
}

// IssueCodeForPersonalGrant is IssueCodeForTeamGrant for a code bound to a
// pending personal grant, which names no team.
func (s *OAuthServer) IssueCodeForPersonalGrant(ctx context.Context, login, principalID, clientID, redirectURI, codeChallenge string, groups []string, authMethod, resource, grantID string) (string, error) {
	return s.issueCodeForGrant(ctx, login, principalID, clientID, redirectURI, codeChallenge, groups, authMethod, resource, grantID, "", true)
}

func (s *OAuthServer) issueCodeForGrant(ctx context.Context, login, principalID, clientID, redirectURI, codeChallenge string, groups []string, authMethod, resource, teamGrantID, selectedTenant string, personal bool) (string, error) {
	return s.issueCodeAt(ctx, login, principalID, clientID, redirectURI, codeChallenge, groups, authMethod, resource, teamGrantID, selectedTenant, personal, 0)
}

// issueCodeAt is issueCodeForGrant with the authentication time a link code
// carries (0 for every other flow, which refuses a non-zero one).
func (s *OAuthServer) issueCodeAt(ctx context.Context, login, principalID, clientID, redirectURI, codeChallenge string, groups []string, authMethod, resource, teamGrantID, selectedTenant string, personal bool, authTime int64) (string, error) {
	if s.isGlovoLinkFlow(resource) {
		if !s.GlovoReady() {
			return "", ErrGlovoNotReady
		}
		if authTime <= 0 || teamGrantID != "" || personal {
			return "", errors.New("a link code needs an authentication time and no grant")
		}
	} else if authTime != 0 {
		return "", errors.New("an authentication time is only for the link resource")
	}
	if s.isGlovoFlow(resource) {
		if !s.GlovoReady() {
			return "", ErrGlovoNotReady
		}
		switch {
		case personal && (teamGrantID == "" || selectedTenant != "" || s.GlovoConsent == nil):
			return "", errors.New("a personal code for the glovo resource needs a personal grant and no team")
		case !personal && (teamGrantID == "" || selectedTenant == ""):
			return "", errors.New("a code for the glovo resource needs a team grant")
		}
	} else if teamGrantID != "" || personal {
		return "", errors.New("a team grant is only for the glovo resource")
	}
	if err := s.checkMintPrincipal(principalID); err != nil {
		return "", err
	}
	if principalID != "" && !ValidPrincipalID(principalID) {
		return "", fmt.Errorf("malformed principal id %q", principalID)
	}
	// Refused before a code exists, so a non-admin is told at sign-in rather
	// than by the token endpoint. The same holds for a Bridge resource's
	// owner, client and client authentication.
	if _, err := s.checkDownstreamPrincipal(resource, principalID); err != nil {
		return "", err
	}
	if err := s.checkBridgeReadGrant(resource, principalID, clientID, authMethod, nil); err != nil {
		return "", err
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate code: %w", err)
	}
	code := base64.RawURLEncoding.EncodeToString(b)
	entry := authCodeEntry{
		Login:         login,
		PrincipalID:   principalID,
		Groups:        groups,
		ClientID:      clientID,
		RedirectURI:   redirectURI,
		CodeChallenge: codeChallenge,
		Resource:      resource,
		CreatedAt:     time.Now(),
	}
	entry.TeamGrantID, entry.SelectedTenant, entry.PersonalGrant = teamGrantID, selectedTenant, personal
	entry.AuthTime = authTime
	// The scope is bound here, at consent, and never re-derived: the
	// exchange and every refresh refuse a grant whose resource policy has
	// changed since (checkBridgeGrantBinding).
	if s.bridgeReadPolicy(resource) != nil {
		entry.Scope = BridgeReadScope
	}
	if s.IsCIMDClient(clientID) {
		// Recorded so the code can only be redeemed with the authentication
		// the client declared when it was issued, even if its document later
		// says none.
		if authMethod == "" {
			doc, err := s.CIMD.Resolve(ctx, clientID)
			if err != nil {
				return "", fmt.Errorf("resolve client metadata document: %w", err)
			}
			authMethod = doc.AuthMethod
		}
		entry.AuthMethod = authMethod
	}
	if s.FlowStore == nil {
		s.codes.store(code, entry)
		return code, nil
	}
	ctx, cancel := context.WithTimeout(ctx, flowStoreTimeout)
	defer cancel()
	if err := putFlow(ctx, s.FlowStore, flowstore.KindCode, code, entry, authCodeTTL); err != nil {
		slog.Error("oauth: flow store put code failed", "error", err)
		return "", fmt.Errorf("store authorization code: %w", ErrServerError)
	}
	return code, nil
}

// takeCode consumes an authorization code from whichever store holds codes.
func (s *OAuthServer) takeCode(ctx context.Context, code string) (authCodeEntry, bool, error) {
	if s.FlowStore == nil {
		e, ok := s.codes.loadAndDelete(code)
		return e, ok, nil
	}
	ctx, cancel := context.WithTimeout(ctx, flowStoreTimeout)
	defer cancel()
	payload, ok, err := s.FlowStore.Take(ctx, flowstore.KindCode, code)
	if err != nil {
		slog.Error("oauth: flow store take code failed", "error", err)
		return authCodeEntry{}, false, fmt.Errorf("redeem authorization code: %w", ErrServerError)
	}
	if !ok {
		return authCodeEntry{}, false, nil
	}
	e, err := decodeCodeEntry(payload)
	if err != nil {
		slog.Error("oauth: flow store take code failed", "error", err)
		return authCodeEntry{}, false, fmt.Errorf("redeem authorization code: %w", ErrServerError)
	}
	return e, true, nil
}

// takeCodeIf is takeCode that leaves the code unspent when keep refuses
// the entry, and returns keep's error. A shared store that cannot decide
// atomically (it lacks flowstore.ConditionalTaker) takes the code first and
// asks keep afterwards, so the refusal there still spends it.
func (s *OAuthServer) takeCodeIf(ctx context.Context, code string, keep func(authCodeEntry) error) (authCodeEntry, bool, error) {
	if s.FlowStore == nil {
		return s.codes.loadAndDeleteIf(code, keep)
	}
	ct, ok := s.FlowStore.(flowstore.ConditionalTaker)
	if !ok {
		e, found, err := s.takeCode(ctx, code)
		if err != nil || !found {
			return e, found, err
		}
		if err := keep(e); err != nil {
			return authCodeEntry{}, false, err
		}
		return e, true, nil
	}
	ctx, cancel := context.WithTimeout(ctx, flowStoreTimeout)
	defer cancel()
	var refused error
	payload, found, err := ct.TakeIf(ctx, flowstore.KindCode, code, func(p []byte) error {
		// A malformed entry is not a refusal: it is taken and reported
		// below as a failed read, as takeCode does.
		if e, err := decodeCodeEntry(p); err == nil {
			refused = keep(e)
		}
		return refused
	})
	if refused != nil {
		return authCodeEntry{}, false, refused
	}
	if err != nil {
		slog.Error("oauth: flow store take code failed", "error", err)
		return authCodeEntry{}, false, fmt.Errorf("redeem authorization code: %w", ErrServerError)
	}
	if !found {
		return authCodeEntry{}, false, nil
	}
	e, err := decodeCodeEntry(payload)
	if err != nil {
		slog.Error("oauth: flow store take code failed", "error", err)
		return authCodeEntry{}, false, fmt.Errorf("redeem authorization code: %w", ErrServerError)
	}
	return e, true, nil
}

// decodeCodeEntry decodes a stored authorization code. A payload that does
// not decode, or decodes to an entry missing a field every redeemable code
// has (JSON null, {}, or a null client, redirect URI or PKCE challenge), is
// a failed read, not a code: the token endpoint requires a redirect_uri and
// a code_verifier, so a code without them was never one it could redeem.
// The writer omits Resource for the default API resource and writes it once
// otherwise, so a Resource that is present must be a single non-empty string:
// a null would otherwise decode as the default, and of two the last would
// silently win.
func decodeCodeEntry(p []byte) (authCodeEntry, error) {
	var e authCodeEntry
	if err := decodeFlow(flowstore.KindCode, p, &e); err != nil {
		return authCodeEntry{}, err
	}
	resource, err := storedResource(p)
	if err != nil {
		return authCodeEntry{}, fmt.Errorf("decode %s: %w", flowstore.KindCode, err)
	}
	if resource != nil && (e.Resource == "" || string(resource) == "null") {
		return authCodeEntry{}, fmt.Errorf("decode %s: malformed resource", flowstore.KindCode)
	}
	if e.ClientID == "" || e.RedirectURI == "" || e.CodeChallenge == "" {
		return authCodeEntry{}, fmt.Errorf("decode %s: entry lacks a client, redirect URI or PKCE challenge", flowstore.KindCode)
	}
	return e, nil
}

// storedResource returns the raw value of the Resource member of the JSON
// object p, nil if it has none, and an error if it has more than one. Names
// are matched as encoding/json matches them to a field, ignoring case. p must
// already have decoded into a struct.
func storedResource(p []byte) (json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(p))
	if _, err := dec.Token(); err != nil { // the opening brace
		return nil, err
	}
	var resource json.RawMessage
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, err
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		if name, ok := key.(string); ok && strings.EqualFold(name, "Resource") {
			if resource != nil {
				return nil, errors.New("duplicate resource")
			}
			resource = value
		}
	}
	return resource, nil
}

// flowStoreTimeout bounds one shared-store round trip on the sign-in path.
const flowStoreTimeout = 5 * time.Second

func putFlow(ctx context.Context, st flowstore.Store, kind, key string, v any, ttl time.Duration) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal %s: %w", kind, err)
	}
	return st.Put(ctx, kind, key, payload, ttl)
}

// takeFlow decodes a taken entry into v. A payload that does not decode is a
// failed read, not an absent entry.
func takeFlow(ctx context.Context, st flowstore.Store, kind, key string, v any) (bool, error) {
	payload, ok, err := st.Take(ctx, kind, key)
	if err != nil || !ok {
		return false, err
	}
	if err := decodeFlow(kind, payload, v); err != nil {
		return false, err
	}
	return true, nil
}

// decodeFlow decodes a stored entry. JSON null decodes into a struct
// without error and leaves it zero, so it is refused here: every stored
// entry is an object, and a null one is a failed read.
func decodeFlow(kind string, payload []byte, v any) error {
	if bytes.Equal(bytes.TrimSpace(payload), []byte("null")) {
		return fmt.Errorf("decode %s: null entry", kind)
	}
	if err := json.Unmarshal(payload, v); err != nil {
		return fmt.Errorf("decode %s: %w", kind, err)
	}
	return nil
}

// ExchangeCode validates an authorization code + PKCE verifier and returns a signed JWT.
// The code is consumed (one-time use). It sends no client authentication, so
// a private_key_jwt client is refused; see ExchangeCodeWithClientAuth.
func (s *OAuthServer) ExchangeCode(ctx context.Context, code, codeVerifier, clientID, redirectURI string) (string, string, error) {
	return s.ExchangeCodeWithClientAuth(ctx, code, codeVerifier, clientID, redirectURI, ClientAssertion{})
}

// ExchangeCodeWithClientAuth is ExchangeCode for a request that may carry
// a client assertion. The client is authenticated before the code is taken,
// so a request that fails authentication does not consume it.
func (s *OAuthServer) ExchangeCodeWithClientAuth(ctx context.Context, code, codeVerifier, clientID, redirectURI string, ca ClientAssertion) (string, string, error) {
	return s.ExchangeCodeForResource(ctx, code, codeVerifier, clientID, redirectURI, ca, nil)
}

// ExchangeCodeForResource is ExchangeCodeWithClientAuth for a request that
// may carry RFC 8707 resource values. An unknown resource is refused before
// the code is taken, so it does not burn it; one that differs from the
// resource the code was issued for is refused with ErrInvalidTarget and
// mints nothing.
func (s *OAuthServer) ExchangeCodeForResource(ctx context.Context, code, codeVerifier, clientID, redirectURI string, ca ClientAssertion, requested []string, scopes ...string) (string, string, error) {
	g, err := s.ExchangeCodeGrant(ctx, code, codeVerifier, clientID, redirectURI, ca, requested, scopes...)
	return g.AccessToken, g.RefreshToken, err
}

// TokenGrant is what a successful token request issued. Scope is the scope
// bound to the grant: BridgeReadScope for a Bridge grant, else "" (the
// legacy grant, reported as the general API scope).
type TokenGrant struct {
	AccessToken  string
	RefreshToken string
	Scope        string
}

// ExchangeCodeGrant is ExchangeCodeForResource that also reports the scope
// it bound, so the token response need not read it back out of the token.
func (s *OAuthServer) ExchangeCodeGrant(ctx context.Context, code, codeVerifier, clientID, redirectURI string, ca ClientAssertion, requested []string, scopes ...string) (TokenGrant, error) {
	var scope string
	access, refresh, err := s.exchangeCode(ctx, code, codeVerifier, clientID, redirectURI, ca, requested, &scope, scopes...)
	if err != nil {
		return TokenGrant{}, err
	}
	return TokenGrant{AccessToken: access, RefreshToken: refresh, Scope: scope}, nil
}

func (s *OAuthServer) exchangeCode(ctx context.Context, code, codeVerifier, clientID, redirectURI string, ca ClientAssertion, requested []string, boundScope *string, scopes ...string) (string, string, error) {
	method, err := s.authenticateClient(ctx, clientID, ca)
	if err != nil {
		return "", "", err
	}
	wantResource := ""
	if len(requested) > 0 {
		if wantResource, err = s.FlowResource(requested); err != nil {
			return "", "", err
		}
		// The scope is left to keep below, which refuses it without
		// spending the code only once PKCE and the rest have passed, as it
		// does when no resource is named.
		if err := s.CheckBridgeReadRequest(wantResource, clientID, scopes); err != nil && !errors.Is(err, ErrInvalidScope) {
			return "", "", err
		}
		if s.bridgeReadPolicy(wantResource) != nil && method != cimd.AuthMethodPrivateKeyJWT {
			return "", "", ErrInvalidClient
		}
	}
	// A request that would redeem the code but for the scope it names is
	// refused without spending the code: the scope is the client's own
	// choice, so it may correct it and retry. When the request names no
	// resource that check needs the code's resource, so it runs atomically
	// with the take. Every other refusal below still spends the code.
	keep := func(e authCodeEntry) error {
		if e.ClientID != clientID || e.RedirectURI != redirectURI ||
			(e.AuthMethod == cimd.AuthMethodPrivateKeyJWT && method != cimd.AuthMethodPrivateKeyJWT) ||
			!verifyPKCE(codeVerifier, e.CodeChallenge) ||
			(len(requested) > 0 && wantResource != e.Resource) {
			return nil
		}
		// A grant that is refused below whatever scope is asked for is not
		// kept: that would only invite a retry that cannot succeed.
		if !s.codeGrantStillEligible(e, method) {
			return nil
		}
		if err := s.CheckBridgeReadRequest(e.Resource, clientID, scopes); errors.Is(err, ErrInvalidScope) {
			return err
		}
		return nil
	}
	entry, ok, err := s.takeCodeIf(ctx, code, keep)
	if err != nil {
		return "", "", err
	}
	if !ok {
		return "", "", errors.New("invalid or expired authorization code")
	}
	if entry.ClientID != clientID {
		return "", "", errors.New("client_id mismatch")
	}
	if entry.AuthMethod == cimd.AuthMethodPrivateKeyJWT && method != cimd.AuthMethodPrivateKeyJWT {
		return "", "", fmt.Errorf("%w: the code was issued to a private_key_jwt client", ErrInvalidClient)
	}
	if entry.RedirectURI != redirectURI {
		return "", "", errors.New("redirect_uri mismatch")
	}
	if !verifyPKCE(codeVerifier, entry.CodeChallenge) {
		return "", "", errors.New("PKCE verification failed")
	}
	if len(requested) > 0 && wantResource != entry.Resource {
		return "", "", fmt.Errorf("%w: the code was issued for a different resource", ErrInvalidTarget)
	}
	bridge := entry.Scope == BridgeReadScope
	if entry.Scope != "" && !bridge {
		return "", "", errBridgeGrantChanged
	}
	if err := s.checkBridgeGrantBinding(entry.Resource, bridge); err != nil {
		return "", "", err
	}
	if err := s.checkBridgeReadGrant(entry.Resource, entry.PrincipalID, clientID, method, scopes); err != nil {
		return "", "", err
	}
	// The session remembers a private_key_jwt client's method, so it can
	// only be refreshed with it, whatever the document says later.
	bound := ""
	if method == cimd.AuthMethodPrivateKeyJWT {
		bound = method
	}
	if s.isGlovoFlow(entry.Resource) {
		return s.exchangeGlovoCode(ctx, entry, clientID, bound)
	}
	if s.isGlovoLinkFlow(entry.Resource) {
		return s.exchangeLinkCode(entry, clientID)
	}
	aud, err := s.sessionAudience(entry.Resource)
	if err != nil {
		return "", "", err
	}
	accessToken, err := s.issueJWTFor(entry.Login, entry.PrincipalID, entry.Groups, aud, entry.ClientID)
	if err != nil {
		return "", "", err
	}
	refreshToken, err := s.issueRefreshToken(entry.Login, entry.PrincipalID, entry.Groups, clientID, bound, grantResource(entry.Resource, bridge))
	if err != nil {
		return "", "", err
	}
	if bridge {
		*boundScope = BridgeReadScope
	}
	s.touchClient(clientID)
	return accessToken, refreshToken, nil
}

// codeGrantStillEligible reports whether the grant behind a code could be
// redeemed, by a client authenticating with method, if only the requested
// scope were acceptable. The scope bound at consent must still agree with the
// resource's Bridge policy, and a Bridge grant must also still pass that
// policy's owner, client and authentication checks, the downstream principal
// rule and the resource resolution the mint applies.
func (s *OAuthServer) codeGrantStillEligible(e authCodeEntry, method string) bool {
	bridge := e.Scope == BridgeReadScope
	if e.Scope != "" && !bridge {
		return false
	}
	if s.checkBridgeGrantBinding(e.Resource, bridge) != nil {
		return false
	}
	if !bridge {
		return true
	}
	// No scopes: the default, so only the grant itself is judged.
	if s.checkBridgeReadGrant(e.Resource, e.PrincipalID, e.ClientID, method, nil) != nil {
		return false
	}
	if _, err := s.checkDownstreamPrincipal(e.Resource, e.PrincipalID); err != nil {
		return false
	}
	_, err := s.sessionAudience(e.Resource)
	return err == nil
}

func (s *OAuthServer) checkMintPrincipal(pid string) error {
	if s.TokenPrincipalChecker == nil || pid == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := s.TokenPrincipalChecker.CheckPrincipal(ctx, pid); err != nil {
		return fmt.Errorf("token principal may not issue credentials: %w", err)
	}
	return nil
}

// maxClientIDLen bounds the client_id claim minted into and read from a token.
const maxClientIDLen = 512

// boundedClientID returns id when it is a sane client identifier, else "".
func boundedClientID(id string) string {
	if len(id) > maxClientIDLen {
		return ""
	}
	for _, r := range id {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return id
}

// IssueJWT creates a signed JWT access token for the given user. principalID
// becomes the pid claim; with no login, the token is for a principal with
// no GitHub login and its subject is the principal id.
func (s *OAuthServer) IssueJWT(login, principalID string, groups []string) (string, error) {
	return s.issueJWTFor(login, principalID, groups, "", "")
}

// issueJWTFor is IssueJWT for an explicit audience; "" is the default one.
func (s *OAuthServer) issueJWTFor(login, principalID string, groups []string, aud, clientID string) (string, error) {
	return s.issueJWTWithGrant(login, principalID, groups, aud, clientID, "", "", false)
}

// issueJWTWithGrant is issueJWTFor that also signs the grant claims: tgr and
// stn for a team grant, tgr and tgk "personal" for a personal grant. They are
// set only for the Glovo audience, never for any other.
func (s *OAuthServer) issueJWTWithGrant(login, principalID string, groups []string, aud, clientID, teamGrantID, selectedTenant string, personal bool) (string, error) {
	return s.issueJWTAt(login, principalID, groups, aud, clientID, teamGrantID, selectedTenant, personal, 0)
}

// issueJWTAt is issueJWTWithGrant with the authentication time a link token
// carries (0 for every other audience).
func (s *OAuthServer) issueJWTAt(login, principalID string, groups []string, aud, clientID, teamGrantID, selectedTenant string, personal bool, authTime int64) (string, error) {
	if aud == "" {
		aud = s.accessAudience()
	}
	if err := s.checkMintPrincipal(principalID); err != nil {
		return "", err
	}
	if principalID != "" && !ValidPrincipalID(principalID) {
		return "", fmt.Errorf("issue token: %q is not a principal id", principalID)
	}
	downstream, err := s.checkDownstreamPrincipal(aud, principalID)
	if err != nil {
		return "", err
	}
	subject := login
	if subject == "" {
		if principalID == "" {
			return "", errors.New("issue token: neither a login nor a principal")
		}
		subject = principalID
	}
	if downstream {
		// A downstream keys its user by principal: sub is the principal,
		// and neither the GitHub login nor the groups leave this server.
		subject, groups = principalID, nil
	}
	ttl := s.AccessTokenTTL
	if ttl == 0 {
		ttl = time.Hour
	}
	now := time.Now()
	payload := jwtPayload{
		Issuer:    s.BaseURL,
		Subject:   subject,
		Audience:  audience{aud},
		PID:       principalID,
		ClientID:  boundedClientID(clientID),
		Groups:    groups,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(ttl).Unix(),
	}
	if p := s.bridgeReadPolicy(aud); p != nil {
		if principalID != p.OwnerPrincipal || clientID != p.ClientID {
			return "", ErrDownstreamPrincipal
		}
		payload.Scope = BridgeReadScope
	}
	if s.isGlovoFlow(aud) {
		payload.TeamGrant, payload.SelectedTenant = teamGrantID, selectedTenant
		if personal {
			if teamGrantID == "" || selectedTenant != "" {
				return "", errors.New("issue token: a personal grant names a grant and no team")
			}
			payload.GrantKind = grantKindPersonal
		}
	}
	if s.isGlovoLinkFlow(aud) {
		// The upstream's own report of the last authentication, for the
		// link audience only: no other token carries auth_time.
		if authTime <= 0 {
			return "", errors.New("issue token: a link token needs an authentication time")
		}
		payload.AuthTime = authTime
	}
	return s.signAccessToken(payload)
}

// signAccessToken signs payload with the configured algorithm and key.
func (s *OAuthServer) signAccessToken(payload jwtPayload) (string, error) {
	if s.signingAlg == JWTAlgEdDSA || s.signingAlg == JWTAlgES256 {
		if s.keys == nil || s.keys.active == nil {
			return "", errors.New("issue token: no active signing key")
		}
		return signJWTAsymmetric(payload, s.keys.active)
	}
	return signJWT(payload, s.JWTSecret)
}

// IssueRefreshToken creates and stores a refresh token for the given user and client.
func (s *OAuthServer) IssueRefreshToken(login, principalID string, groups []string, clientID string) (string, error) {
	return s.issueRefreshToken(login, principalID, groups, clientID, "", "")
}

// issueRefreshToken is IssueRefreshToken for a session bound to the client
// authentication method it was issued under ("" for a public client).
func (s *OAuthServer) issueRefreshToken(login, principalID string, groups []string, clientID, authMethod, resource string) (string, error) {
	if err := s.checkMintPrincipal(principalID); err != nil {
		return "", err
	}
	if s.isGlovoFlow(resource) {
		return "", errors.New("a refresh token for the glovo resource is issued only by the bound code exchange")
	}
	if s.isGlovoLinkFlow(resource) {
		return "", errors.New("a refresh token is never issued for the glovo link resource")
	}
	token, expiresAt, err := s.newRefreshTokenValue()
	if err != nil {
		return "", err
	}
	if s.RefreshStore != nil {
		if err := s.RefreshStore.Insert(token, clientID, refreshstore.Session{Login: login, PrincipalID: principalID, Groups: groups, AuthMethod: authMethod, Resource: resource}, expiresAt); err != nil {
			slog.Error("oauth: refresh store insert failed", "error", err)
			return "", fmt.Errorf("store refresh token: %w", ErrServerError)
		}
		return token, nil
	}
	s.refreshTokens.store(token, refreshTokenEntry{
		Login:       login,
		PrincipalID: principalID,
		Groups:      groups,
		ClientID:    clientID,
		AuthMethod:  authMethod,
		Resource:    resource,
		CreatedAt:   time.Now(),
		ExpiresAt:   expiresAt,
	})
	return token, nil
}

// newRefreshTokenValue draws a refresh token and its expiry.
func (s *OAuthServer) newRefreshTokenValue() (string, time.Time, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", time.Time{}, fmt.Errorf("generate refresh token: %w", err)
	}
	ttl := s.RefreshTokenTTL
	if ttl == 0 {
		ttl = 30 * 24 * time.Hour
	}
	return base64.RawURLEncoding.EncodeToString(b), time.Now().Add(ttl), nil
}

// RefreshAccessToken validates a refresh token, rotates it, and issues a new access token.
// It sends no client authentication, so a private_key_jwt client is refused;
// see RefreshAccessTokenWithClientAuth.
func (s *OAuthServer) RefreshAccessToken(refreshToken, clientID string) (string, string, error) {
	return s.RefreshAccessTokenWithClientAuth(context.Background(), refreshToken, clientID, ClientAssertion{})
}

// RefreshAccessTokenWithClientAuth is RefreshAccessToken for a request that
// may carry a client assertion. The client is authenticated before the
// token is rotated, so a request that fails authentication leaves the
// session as it was.
func (s *OAuthServer) RefreshAccessTokenWithClientAuth(ctx context.Context, refreshToken, clientID string, ca ClientAssertion) (string, string, error) {
	return s.RefreshAccessTokenForResource(ctx, refreshToken, clientID, ca, nil)
}

// RefreshAccessTokenForResource is RefreshAccessTokenWithClientAuth for a
// request that may carry RFC 8707 resource values. The new access token is
// minted for the resource of the session; a request naming a different one
// is refused with ErrInvalidTarget before the token is rotated. The
// session's client authentication is checked first, so a private_key_jwt
// token presented without its assertion is treated as a downgrade whatever
// resource the request names.
func (s *OAuthServer) RefreshAccessTokenForResource(ctx context.Context, refreshToken, clientID string, ca ClientAssertion, requested []string, scopes ...string) (string, string, error) {
	g, err := s.RefreshGrant(ctx, refreshToken, clientID, ca, requested, scopes...)
	return g.AccessToken, g.RefreshToken, err
}

// RefreshGrant is RefreshAccessTokenForResource that also reports the scope
// bound to the session it rotated.
func (s *OAuthServer) RefreshGrant(ctx context.Context, refreshToken, clientID string, ca ClientAssertion, requested []string, scopes ...string) (TokenGrant, error) {
	var scope string
	access, refresh, err := s.refreshAccessToken(ctx, refreshToken, clientID, ca, requested, &scope, scopes...)
	if err != nil {
		return TokenGrant{}, err
	}
	return TokenGrant{AccessToken: access, RefreshToken: refresh, Scope: scope}, nil
}

func (s *OAuthServer) refreshAccessToken(ctx context.Context, refreshToken, clientID string, ca ClientAssertion, requested []string, boundScope *string, scopes ...string) (string, string, error) {
	method, err := s.authenticateClient(ctx, clientID, ca)
	if err != nil {
		return "", "", err
	}
	// Decided against the session, after its auth method (mctl-api#851).
	wantResource, resourceErr := "", error(nil)
	if len(requested) > 0 {
		wantResource, resourceErr = s.FlowResource(requested)
	}
	resourceRefused := func(sessionResource string) error {
		switch {
		case len(requested) == 0:
			return nil
		case resourceErr != nil:
			return resourceErr
		case wantResource != sessionResource:
			return fmt.Errorf("%w: the session was issued for a different resource", ErrInvalidTarget)
		}
		return nil
	}
	if s.RefreshStore != nil {
		newToken := deriveSuccessorRefreshToken(s.JWTSecret, refreshToken)
		ttl := s.RefreshTokenTTL
		if ttl == 0 {
			ttl = 30 * 24 * time.Hour
		}
		// Both refusals are decided inside the rotation, before it writes.
		// Decided after it, they spent the token: on 2026-10-17 the principal
		// cutover refused the portal's pid-less session only once its
		// successor was committed, the portal kept the old token, and its
		// next attempt was read as a replay and revoked the family as stolen.
		var refused error
		downgrade, revokeGrant := false, false
		var grant teamgrant.Grant
		var aud string
		var bridgeGrant bool
		accept := func(ctx context.Context, tx pgx.Tx, sess refreshstore.Session) error {
			refused, downgrade, revokeGrant, grant, aud, bridgeGrant = nil, false, false, teamgrant.Grant{}, "", false
			if err := checkSessionAuthMethod(sess.AuthMethod, method); err != nil {
				refused, downgrade = err, true
				return err
			}
			res, bridge := splitGrantResource(sess.Resource)
			if err := resourceRefused(res); err != nil {
				refused = err
				return err
			}
			// The audience is re-resolved and the downstream principal
			// checked here too, before the successor is written: a registry
			// entry removed, or a principal dropped from the admins of an
			// admin-only resource, refuses without spending the token.
			a, err := s.sessionAudience(res)
			if err != nil {
				refused = err
				return err
			}
			if _, err := s.checkDownstreamPrincipal(a, sess.PrincipalID); err != nil {
				refused = err
				return err
			}
			// Likewise a grant whose bound scope its resource's policy no
			// longer matches; the successor carries the tagged resource.
			if err := s.checkBridgeGrantBinding(a, bridge); err != nil {
				refused = err
				return err
			}
			if err := s.checkBridgeReadGrant(a, sess.PrincipalID, clientID, method, scopes); err != nil {
				refused = err
				return err
			}
			aud, bridgeGrant = a, bridge
			if err := s.refreshablePrincipal(sess.Login, sess.PrincipalID); err != nil {
				refused = err
				return err
			}
			// A team grant is read and refused here, on the rotation's own
			// transaction, and never written: a write would roll back with
			// the refusal. A lost grant or team revokes after RotateIfTx.
			if err := s.glovoRefreshAccept(ctx, tx, sess, clientID, &grant, &revokeGrant); err != nil {
				if !errors.Is(err, ErrServerError) {
					refused = err
				}
				return err
			}
			return nil
		}
		var sess refreshstore.Session
		var err error
		if bs, ok := s.RefreshStore.(refreshstore.BoundStore); ok {
			sess, err = bs.RotateIfTx(refreshToken, newToken, clientID, time.Now().Add(ttl), accept)
		} else {
			sess, err = s.RefreshStore.RotateIf(refreshToken, newToken, clientID, time.Now().Add(ttl), func(sess refreshstore.Session) error {
				return accept(ctx, nil, sess)
			})
		}
		if err != nil && refused != nil && errors.Is(err, refused) {
			if revokeGrant {
				// The grant is lost or its team is: end the family and the
				// grant together, after the refusal, never inside accept.
				if rerr := s.RefreshStore.RevokeFamily(refreshToken, clientID, "team_grant_invalid"); rerr != nil {
					slog.Error("oauth: refresh store revoke on lost team grant failed", "error", rerr)
				}
			}
			if downgrade {
				// The token was presented without the authentication its
				// session was issued under, so whoever holds it is not that
				// client: the whole family goes, as for a replayed token.
				if rerr := s.RefreshStore.RevokeFamily(refreshToken, clientID, "auth_method_downgrade"); rerr != nil {
					slog.Error("oauth: refresh store revoke on auth method downgrade failed", "error", rerr)
				}
			}
			return "", "", err
		}
		if err != nil {
			// Map store errors to the same string used by the in-memory path so
			// oauth_handlers.go doesn't need to import the refreshstore package.
			if errors.Is(err, refreshstore.ErrInvalidToken) && resourceErr != nil {
				return "", "", resourceErr
			}
			if errors.Is(err, refreshstore.ErrInvalidToken) || errors.Is(err, refreshstore.ErrReuseDetected) {
				return "", "", errors.New("invalid or expired refresh token")
			}
			if errors.Is(err, refreshstore.ErrClientMismatch) {
				return "", "", errors.New("client_id mismatch")
			}
			slog.Error("oauth: refresh store unexpected error", "error", err)
			return "", "", fmt.Errorf("oauth: %w", ErrServerError)
		}
		// The session RotateIf returned still carries storedGroups verbatim --
		// refreshstore.Store.RotateIf has no parameter for new groups, and
		// adding one would change the interface, the PostgresStore schema and
		// the in-flight-rotation grace path (design.md "Both refresh paths").
		// That snapshot's staleness is no longer load-bearing because
		// groupsForSession re-resolves it here, bounded by the degraded-grace
		// fallback when resolution fails.
		var groups []string
		if !s.PrincipalMode {
			groups = s.groupsForSession(sess.Login, sess.Groups)
		}
		accessToken, err := s.issueJWTWithGrant(sess.Login, sess.PrincipalID, groups, aud, clientID, sess.TeamGrantID, grant.Tenant, grant.IsPersonal())
		if err != nil {
			return "", "", err
		}
		if bridgeGrant {
			*boundScope = BridgeReadScope
		}
		s.touchClient(clientID)
		return accessToken, newToken, nil
	}

	s.refreshTokens.rotation.RLock()
	defer s.refreshTokens.rotation.RUnlock()
	// Another client's attempt must not end a Bridge session: refused before
	// the delete, as the persistent store does for every session.
	if peeked, found := s.refreshTokens.peek(refreshToken); found && peeked.ClientID != clientID {
		if res, bridge := splitGrantResource(peeked.Resource); bridge || s.bridgeReadPolicy(res) != nil {
			return "", "", errors.New("client_id mismatch")
		}
	}
	// A refusal on the resource must not delete the token; a downgrade
	// falls through and spends it below.
	if peeked, found := s.refreshTokens.peek(refreshToken); found && peeked.ClientID == clientID &&
		checkSessionAuthMethod(peeked.AuthMethod, method) == nil {
		res, bridge := splitGrantResource(peeked.Resource)
		if err := resourceRefused(res); err != nil {
			return "", "", err
		}
		// Likewise a removed registry entry or a principal no longer
		// allowed on a downstream resource: refused before the delete.
		aud, err := s.sessionAudience(res)
		if err != nil {
			return "", "", err
		}
		if _, err := s.checkDownstreamPrincipal(aud, peeked.PrincipalID); err != nil {
			return "", "", err
		}
		if err := s.checkBridgeGrantBinding(aud, bridge); err != nil {
			return "", "", err
		}
		if err := s.checkBridgeReadGrant(aud, peeked.PrincipalID, clientID, method, scopes); err != nil {
			return "", "", err
		}
	}
	entry, ok := s.refreshTokens.loadAndDelete(refreshToken)
	if !ok {
		if resourceErr != nil {
			return "", "", resourceErr
		}
		return "", "", errors.New("invalid or expired refresh token")
	}
	if entry.ClientID != clientID {
		return "", "", errors.New("client_id mismatch")
	}
	// The token is already deleted, which revokes it in this store.
	if err := checkSessionAuthMethod(entry.AuthMethod, method); err != nil {
		return "", "", err
	}
	res, bridge := splitGrantResource(entry.Resource)
	if err := resourceRefused(res); err != nil {
		return "", "", err
	}
	if s.isGlovoFlow(res) {
		// No team grant is bound without the Postgres store.
		return "", "", ErrTeamGrantInvalid
	}
	// The successor row records the groups only when they are a fresh
	// resolution. A degraded or fail-closed fallback must not overwrite the
	// snapshot: that would leave the next outage nothing to fall back on
	// (the store path never overwrites it, since Rotate carries it forward).
	if err := s.refreshablePrincipal(entry.Login, entry.PrincipalID); err != nil {
		return "", "", err
	}
	var groups []string
	fresh := false
	if !s.PrincipalMode {
		groups, fresh = s.sessionGroups(entry.Login, entry.Groups)
	}
	aud, err := s.sessionAudience(res)
	if err != nil {
		return "", "", err
	}
	if err := s.checkBridgeGrantBinding(aud, bridge); err != nil {
		return "", "", err
	}
	if err := s.checkBridgeReadGrant(aud, entry.PrincipalID, clientID, method, scopes); err != nil {
		return "", "", err
	}
	accessToken, err := s.issueJWTFor(entry.Login, entry.PrincipalID, groups, aud, clientID)
	if err != nil {
		return "", "", err
	}
	snapshot := entry.Groups
	if fresh {
		snapshot = groups
	}
	newRefreshToken, err := s.issueRefreshToken(entry.Login, entry.PrincipalID, snapshot, clientID, entry.AuthMethod, entry.Resource)
	if err != nil {
		return "", "", err
	}
	if bridge {
		*boundScope = BridgeReadScope
	}
	s.touchClient(clientID)
	return accessToken, newRefreshToken, nil
}

// checkSessionAuthMethod refuses to refresh a private_key_jwt session with
// any other client authentication, so a client whose document drops to none
// cannot keep refreshing a session it once had to sign for.
func checkSessionAuthMethod(bound, method string) error {
	if bound == cimd.AuthMethodPrivateKeyJWT && method != cimd.AuthMethodPrivateKeyJWT {
		return fmt.Errorf("%w: the session was issued to a private_key_jwt client", ErrInvalidClient)
	}
	return nil
}

// refreshablePrincipal refuses to refresh a session whose access tokens
// ValidateJWT would refuse anyway: in principal mode, one with no recorded
// principal (minted before mctl-api#377 recorded one), since re-deriving the
// principal from the login is what principal mode removes; outside it, one
// with no login (a ZITADEL-only principal, after a rollback from principal
// mode). Refreshing either would only mint tokens that answer 401, which a
// client retries in a loop. The error reads as an invalid grant, which is
// what tells a client to sign in again.
func (s *OAuthServer) refreshablePrincipal(login, principalID string) error {
	if (s.PrincipalMode && principalID == "") || (!s.PrincipalMode && login == "") {
		return errors.New("invalid or expired refresh token")
	}
	return nil
}

// RevokeRefreshToken revokes a stored refresh token (and its whole family when
// the persistent store is active — see refreshstore.Store).
// clientID scopes the revocation to tokens issued for that client; pass ""
// to revoke unconditionally (in-memory fallback, or when client is unknown).
//
// A store failure is returned, never swallowed: the family and its team grant
// are revoked in one transaction, and a revocation that did not happen must
// not be reported as one (RFC 7009 section 2.2.1 allows a 503).
func (s *OAuthServer) RevokeRefreshToken(refreshToken, clientID string) error {
	if refreshToken == "" {
		return nil
	}
	if s.RefreshStore != nil {
		if err := s.RefreshStore.RevokeFamily(refreshToken, clientID, "explicit_revoke"); err != nil {
			slog.Warn("oauth: failed to revoke refresh token family", "error", err)
			return fmt.Errorf("revoke refresh token: %w", ErrServerError)
		}
		return nil
	}
	s.refreshTokens.delete(refreshToken)
	return nil
}

// RevokePrincipalSessions revokes every refresh token recorded for
// principalID, in every family and for every client, and reports how many.
// Access tokens already issued stay valid until they expire
// (OAUTH_TOKEN_TTL); what ends is the session's ability to renew them.
// It is how an unlink ends the sessions signed in through the identity
// that was removed: a refresh does not record which identity signed in, so
// all of the principal's sessions end, and its holder signs in again.
func (s *OAuthServer) RevokePrincipalSessions(principalID, reason string) (int64, error) {
	if !ValidPrincipalID(principalID) {
		return 0, fmt.Errorf("revoke sessions: %q is not a principal id", principalID)
	}
	if s.RefreshStore != nil {
		n, err := s.RefreshStore.RevokePrincipal(principalID, reason)
		if err != nil {
			return 0, fmt.Errorf("revoke sessions: %w", err)
		}
		return n, nil
	}
	return s.refreshTokens.revokePrincipal(principalID), nil
}

// ValidateJWT validates a JWT issued by this server and returns the User.
func (s *OAuthServer) ValidateJWT(token string) (*User, error) {
	payload, err := s.verifyAccessToken(token)
	if err != nil {
		return nil, err
	}
	u, err := s.userFromPayload(payload)
	if err != nil {
		return nil, err
	}
	u.tokenAudience = payload.Audience
	if len(u.tokenAudience) == 0 {
		// The aud-less HS256 grace token is an API token.
		u.tokenAudience = audience{s.accessAudience()}
	}
	u.supportAudience = payload.support
	u.glovoAudience = payload.glovo
	u.connectAudience = payload.connect
	if payload.glovo {
		u.teamGrantID, u.selectedTenant = payload.TeamGrant, payload.SelectedTenant
		u.personalGrant = payload.GrantKind == grantKindPersonal
	}
	u.oauthClientID = boundedClientID(payload.ClientID)
	return u, nil
}

// userFromPayload maps a verified payload to the caller it stands for.
func (s *OAuthServer) userFromPayload(payload *jwtPayload) (*User, error) {
	// A subject that is a principal id is a principal with no GitHub
	// login. A GitHub login can never take that shape (logins hold no
	// underscore), so no such token can pass for a login, in any mode or
	// in an older build.
	principalOnly := ValidPrincipalID(payload.Subject)
	if s.PrincipalMode {
		if !ValidPrincipalID(payload.PID) {
			return nil, ErrTokenWithoutPrincipal
		}
		if principalOnly {
			if payload.Subject != payload.PID {
				return nil, errors.New("malformed token: subject and pid name different principals")
			}
			return &User{ID: payload.PID, principalID: payload.PID, tokenPrincipal: true}, nil
		}
		// Groups are decided by principal (PrincipalAuthz.Apply), never
		// resolved from the login here.
		u := NewGitHubUser(payload.Subject, nil)
		u.principalID, u.tokenPrincipal = payload.PID, true
		return u, nil
	}
	if principalOnly {
		return nil, errors.New("this token is for a principal without a GitHub login, which is accepted only when tenant authorization is by principal")
	}
	// The subject is the GitHub login the OAuth callback validated before
	// IssueCode; this server mints for no other identity provider. The
	// groups claim is retained on the token for compatibility and as the
	// degraded fallback (groupsForSession), not as the authority: it is
	// re-resolved here on every validation, which is what lets a same-session
	// tenant grant or removal reach a live session without waiting for the
	// access token to expire (requirements.md, the reported "karabu" case).
	u := NewGitHubUser(payload.Subject, s.groupsForSession(payload.Subject, payload.Groups))
	if ValidPrincipalID(payload.PID) {
		u.tokenPID = payload.PID
	}
	return u, nil
}

// ErrTokenWithoutPrincipal: in principal mode, a local access token that
// names no principal (minted before mctl-api#377 recorded one). Refused, so
// the holder signs in again, rather than resolved from its login.
var ErrTokenWithoutPrincipal = errors.New("this token predates principal sign-in; sign in again")

// ─── PKCE ─────────────────────────────────────────────────────────────────────

// verifyPKCE checks that SHA256(verifier) == challenge (base64url-encoded).
func verifyPKCE(verifier, challenge string) bool {
	if verifier == "" || challenge == "" {
		return false
	}
	h := sha256.New()
	h.Write([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(h.Sum(nil))
	return hmac.Equal([]byte(computed), []byte(challenge))
}

// ─── Minimal JWT (HMAC-SHA256, no external library) ───────────────────────────

// jwtHeader is the JOSE header of an access token.
type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ,omitempty"`
	Kid string `json:"kid,omitempty"`
}

// audience is the aud claim: a JSON string or an array of strings
// (RFC 7519 section 4.1.3). Minting always emits a single string.
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return errors.New("aud must be a string or an array of strings")
	}
	*a = audience(many)
	return nil
}

func (a audience) MarshalJSON() ([]byte, error) {
	if len(a) == 1 {
		return json.Marshal(a[0])
	}
	return json.Marshal([]string(a))
}

func (a audience) contains(want string) bool {
	want = normalizeIssuer(want)
	for _, v := range a {
		if normalizeIssuer(v) == want {
			return true
		}
	}
	return false
}

type jwtPayload struct {
	Issuer   string   `json:"iss"`
	Subject  string   `json:"sub"`
	Audience audience `json:"aud,omitempty"`
	Scope    string   `json:"scope,omitempty"`
	// PID is the canonical principal the token was minted for
	// (mctl-api#377). Subject is the GitHub login, or the principal id
	// itself for a principal with no GitHub login.
	PID string `json:"pid,omitempty"`
	// ClientID is the OAuth client the token was issued to (RFC 9068).
	// Provenance only: never read for authorization.
	ClientID  string   `json:"client_id,omitempty"`
	Groups    []string `json:"groups"`
	IssuedAt  int64    `json:"iat"`
	ExpiresAt int64    `json:"exp"`
	// ID is the jti claim. Only the internal support mint sets it; every
	// other access token omits it.
	ID string `json:"jti,omitempty"`
	// TeamGrant (tgr) and SelectedTenant (stn) are the team grant a Glovo
	// token was minted under. Minted only for the Glovo audience, and read
	// back only from it: on any other audience they are dropped at
	// verification, so forging them onto an API token does nothing.
	TeamGrant      string `json:"tgr,omitempty"`
	SelectedTenant string `json:"stn,omitempty"`
	// GrantKind (tgk) is "personal" when tgr names a personal grant, which
	// has no stn; absent for a team grant. Dropped with tgr and stn on every
	// audience but Glovo.
	GrantKind string `json:"tgk,omitempty"`
	// AuthTime (auth_time) is when the human last authenticated at the
	// upstream. Minted only for the Glovo link audience; no verified token
	// ever carries it, because verification refuses that audience.
	AuthTime int64 `json:"auth_time,omitempty"`
	// support is set by verification, never by the token: its aud names the
	// support resource, so it may reach only the routes mctl-support relays.
	support bool
	// glovo is set by verification, never by the token: its aud is exactly
	// the Glovo resource.
	glovo bool
	// connect is set by verification, never by the token: its aud is
	// exactly the Connect resource.
	connect bool
}

func (s *OAuthServer) accessAudience() string {
	if s.AccessTokenAudience != "" {
		return s.AccessTokenAudience
	}
	return s.BaseURL
}

func encodeJWTHeader(h jwtHeader) (string, error) {
	b, err := json.Marshal(h)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func signJWT(payload jwtPayload, secret []byte) (string, error) {
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	hdr, err := encodeJWTHeader(jwtHeader{Alg: JWTAlgHS256, Typ: "JWT"})
	if err != nil {
		return "", err
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	sigInput := hdr + "." + payloadB64
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(sigInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return sigInput + "." + sig, nil
}

func signJWTAsymmetric(payload jwtPayload, key *accessTokenKey) (string, error) {
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	hdr, err := encodeJWTHeader(jwtHeader{Alg: key.alg, Typ: "JWT", Kid: key.kid})
	if err != nil {
		return "", err
	}
	sigInput := hdr + "." + base64.RawURLEncoding.EncodeToString(payloadJSON)
	sig, err := key.sign([]byte(sigInput))
	if err != nil {
		return "", err
	}
	return sigInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// verifyJWT verifies an HS256 token against a bare secret and issuer, with the
// default policy (HS256 accepted, aud-less grace on, audience = issuer).
func verifyJWT(token string, secret []byte, expectedIssuer string) (*jwtPayload, error) {
	return (&OAuthServer{JWTSecret: secret, BaseURL: expectedIssuer}).verifyAccessToken(token)
}

// metricAlg bounds the alg label's cardinality.
func metricAlg(alg string) string {
	switch alg {
	case JWTAlgHS256, JWTAlgEdDSA, JWTAlgES256:
		return alg
	case "none", "":
		return "none"
	}
	return "other"
}

// verifyAccessToken is the single verification path for access tokens minted
// by this server. Order: parse header, pin alg, check signature (HMAC or
// key lookup), then iss, exp and aud.
func (s *OAuthServer) verifyAccessToken(token string) (*jwtPayload, error) {
	alg := "unknown"
	fail := func(result string, err error) (*jwtPayload, error) {
		oauthJWTVerifications.WithLabelValues(alg, result).Inc()
		return nil, err
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return fail("malformed", errors.New("malformed JWT"))
	}
	hdrJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return fail("malformed", errors.New("malformed JWT header"))
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrJSON, &hdr); err != nil {
		return fail("malformed", errors.New("malformed JWT header"))
	}
	alg = metricAlg(hdr.Alg)

	// Pin alg before any key work.
	// Asymmetric algs are admitted whenever a key set is configured, not only
	// the active signing alg, so retained keys keep verifying across a
	// rollback to HS256 or an alg rotation. lookup pins kid and alg to the
	// same key, so this does not open algorithm confusion.
	switch {
	case hdr.Alg == JWTAlgHS256 && !s.RejectHS256:
	case (hdr.Alg == JWTAlgEdDSA || hdr.Alg == JWTAlgES256) && s.keys != nil:
	default:
		return fail("alg_refused", errUnacceptedAlg)
	}

	var payloadJSON []byte
	if hdr.Alg == JWTAlgHS256 {
		if s.onHMAC != nil {
			s.onHMAC()
		}
		mac := hmac.New(sha256.New, s.JWTSecret)
		mac.Write([]byte(parts[0] + "." + parts[1]))
		expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
		if !hmac.Equal([]byte(expectedSig), []byte(parts[2])) {
			return fail("bad_signature", errors.New("invalid JWT signature"))
		}
		payloadJSON, err = base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			return fail("malformed", errors.New("malformed JWT payload"))
		}
	} else {
		key, err := s.keys.lookup(hdr.Kid, hdr.Alg)
		if err != nil {
			return fail("unknown_kid", err)
		}
		jws, err := jose.ParseSigned(token, []jose.SignatureAlgorithm{jose.SignatureAlgorithm(hdr.Alg)})
		if err != nil {
			return fail("malformed", errors.New("malformed JWT"))
		}
		payloadJSON, err = jws.Verify(key.public)
		if err != nil {
			return fail("bad_signature", errors.New("invalid JWT signature"))
		}
	}

	var payload jwtPayload
	if err := json.Unmarshal(payloadJSON, &payload); err != nil {
		return fail("malformed", errors.New("malformed JWT payload"))
	}
	if payload.Issuer != s.BaseURL {
		return fail("iss_mismatch", fmt.Errorf("unexpected JWT issuer: %q", payload.Issuer))
	}
	if time.Now().Unix() > payload.ExpiresAt {
		return fail("expired", errors.New("JWT expired"))
	}
	if len(payload.Audience) > 0 {
		switch {
		case payload.Audience.contains(ConnectResource):
			// First of all, so every mixture ([connect, default], [connect,
			// support], [connect, glovo], [connect, downstream]) is refused
			// outright instead of read as another audience. Classification
			// does not depend on ConnectReady: a token minted while ready
			// stays confinable after a flip.
			if len(payload.Audience) != 1 {
				return fail("aud_mismatch", errors.New("JWT audience for the connect resource must be exact"))
			}
			payload.connect = true
		case s.audNamesDownstream(payload.Audience):
			// First, so a mixed [downstream, api] aud is refused as well: a
			// token minted for a downstream MCP server is never an API token.
			return fail("aud_mismatch", errors.New("JWT audience is a downstream resource, not this API"))
		case s.GlovoLinkResource != "" && payload.Audience.contains(s.GlovoLinkResource):
			// A link token is for the Glovo service alone: neither this API
			// nor the MCP endpoint accepts it, alone or mixed with another aud.
			return fail("aud_mismatch", errors.New("JWT audience is the glovo link resource, not this API"))
		case s.GlovoResource != "" && payload.Audience.contains(s.GlovoResource):
			// First, so a mixed [glovo, api] or [glovo, support] aud is
			// refused outright instead of read as another audience.
			if len(payload.Audience) != 1 {
				return fail("aud_mismatch", errors.New("JWT audience for the glovo resource must be exact"))
			}
			payload.glovo = true
		case s.SupportResource != "" && payload.Audience.contains(s.SupportResource):
			// Wins over an API entry in the same aud: fail closed.
			payload.support = true
		case payload.Audience.contains(s.accessAudience()):
			// Deliberate second check: unreachable while the first case holds,
			// and the only thing standing if that case is ever moved (the
			// mutation run in docs/collaboration.md exercises exactly that).
			if payload.Audience.contains(ConnectResource) {
				return fail("aud_mismatch", errors.New("JWT audience is the connect resource, not this API"))
			}
		default:
			return fail("aud_mismatch", errors.New("JWT audience does not include this API"))
		}
	} else {
		if hdr.Alg != JWTAlgHS256 || s.RequireAud {
			return fail("aud_missing", errors.New("JWT has no audience"))
		}
		oauthJWTAudlessAccepted.Inc()
	}
	if !payload.glovo {
		payload.TeamGrant, payload.SelectedTenant, payload.GrantKind = "", "", ""
	}
	oauthJWTVerifications.WithLabelValues(alg, "ok").Inc()
	return &payload, nil
}

// ─── Auth code storage ────────────────────────────────────────────────────────

const authCodeTTL = 10 * time.Minute
const pendingAuthTTL = 5 * time.Minute

type authCodeEntry struct {
	Login         string
	PrincipalID   string
	Groups        []string
	ClientID      string
	RedirectURI   string
	CodeChallenge string
	CreatedAt     time.Time
	// AuthMethod is the CIMD client's declared token endpoint authentication
	// at issue time; empty for every other client (and for codes issued
	// before it was recorded).
	AuthMethod string `json:",omitempty"`
	// Resource is the flow resource the code was issued for ("" is the
	// default API resource).
	Resource string `json:",omitempty"`
	// TeamGrantID and SelectedTenant bind a Glovo code to the pending team
	// grant the human created at consent.
	TeamGrantID    string `json:",omitempty"`
	SelectedTenant string `json:",omitempty"`
	// PersonalGrant marks TeamGrantID as a personal grant: SelectedTenant is
	// then empty, and the code mints a token scoped to the principal alone.
	PersonalGrant bool `json:",omitempty"`
	// AuthTime is the upstream's report of the human's last authentication,
	// set only for a link code.
	AuthTime int64 `json:",omitempty"`
	// Scope is the scope consented to when the code was issued: BridgeReadScope
	// for a resource with a Bridge policy then, else empty.
	Scope string `json:",omitempty"`
}

type pendingAuth struct {
	// Upstream is the identity provider this authorization was sent to
	// (UpstreamGitHub, UpstreamZitadel).
	Upstream      string
	ClientID      string
	RedirectURI   string
	CodeChallenge string
	// ClientState, Nonce and Verifier are set for an OIDC upstream only.
	ClientState string
	Nonce       string
	Verifier    string
	// Resource is the flow resource ("" is the default API resource).
	Resource  string `json:",omitempty"`
	CreatedAt time.Time
}

type refreshTokenEntry struct {
	Login       string
	PrincipalID string
	Groups      []string
	ClientID    string
	AuthMethod  string
	Resource    string
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

type authCodeStore struct {
	codes   sync.Map // code → authCodeEntry
	pending sync.Map // state → pendingAuth
}

type refreshTokenStore struct {
	tokens sync.Map // token → refreshTokenEntry
	// rotation is held for reading by every in-memory rotation, from
	// taking the old token to storing its successor, and for writing by
	// revokePrincipal: a successor stored mid-scan would otherwise escape
	// the revocation.
	rotation sync.RWMutex
}

func (s *authCodeStore) init() {
	go s.gcLoop()
}

func (s *authCodeStore) store(code string, e authCodeEntry) {
	s.codes.Store(code, e)
}

func (s *authCodeStore) loadAndDelete(code string) (authCodeEntry, bool) {
	v, ok := s.codes.LoadAndDelete(code)
	if !ok {
		return authCodeEntry{}, false
	}
	e := v.(authCodeEntry)
	if time.Since(e.CreatedAt) > authCodeTTL {
		return authCodeEntry{}, false
	}
	return e, true
}

// loadAndDeleteIf is loadAndDelete that leaves the code in place when keep
// refuses it. The entry keep saw is only returned if this call is the one
// that deletes it, so two callers still cannot both redeem a code.
func (s *authCodeStore) loadAndDeleteIf(code string, keep func(authCodeEntry) error) (authCodeEntry, bool, error) {
	v, ok := s.codes.Load(code)
	if !ok {
		return authCodeEntry{}, false, nil
	}
	if e := v.(authCodeEntry); time.Since(e.CreatedAt) <= authCodeTTL {
		if err := keep(e); err != nil {
			return authCodeEntry{}, false, err
		}
	}
	e, ok := s.loadAndDelete(code)
	return e, ok, nil
}

func (s *authCodeStore) storePending(state string, p pendingAuth) {
	s.pending.Store(state, p)
}

func (s *authCodeStore) loadPending(state string) (pendingAuth, bool) {
	v, ok := s.pending.LoadAndDelete(state)
	if !ok {
		return pendingAuth{}, false
	}
	p := v.(pendingAuth)
	if time.Since(p.CreatedAt) > pendingAuthTTL {
		return pendingAuth{}, false
	}
	return p, true
}

func (s *authCodeStore) gcLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		s.codes.Range(func(k, v any) bool {
			if time.Since(v.(authCodeEntry).CreatedAt) > authCodeTTL {
				s.codes.Delete(k)
			}
			return true
		})
		s.pending.Range(func(k, v any) bool {
			if time.Since(v.(pendingAuth).CreatedAt) > pendingAuthTTL {
				s.pending.Delete(k)
			}
			return true
		})
	}
}

func (s *refreshTokenStore) init() {
	go s.gcLoop()
}

func (s *refreshTokenStore) store(token string, entry refreshTokenEntry) {
	s.tokens.Store(token, entry)
}

func (s *refreshTokenStore) loadAndDelete(token string) (refreshTokenEntry, bool) {
	v, ok := s.tokens.LoadAndDelete(token)
	if !ok {
		return refreshTokenEntry{}, false
	}
	entry := v.(refreshTokenEntry)
	if time.Now().After(entry.ExpiresAt) {
		return refreshTokenEntry{}, false
	}
	return entry, true
}

// peek reads a live token without consuming it.
func (s *refreshTokenStore) peek(token string) (refreshTokenEntry, bool) {
	v, ok := s.tokens.Load(token)
	if !ok {
		return refreshTokenEntry{}, false
	}
	entry := v.(refreshTokenEntry)
	if time.Now().After(entry.ExpiresAt) {
		return refreshTokenEntry{}, false
	}
	return entry, true
}

func (s *refreshTokenStore) delete(token string) {
	s.tokens.Delete(token)
}

// revokePrincipal deletes every refresh token of principalID, waiting for
// in-flight rotations so none of their successors is missed.
func (s *refreshTokenStore) revokePrincipal(principalID string) int64 {
	s.rotation.Lock()
	defer s.rotation.Unlock()
	var n int64
	s.tokens.Range(func(k, v any) bool {
		if v.(refreshTokenEntry).PrincipalID == principalID {
			s.tokens.Delete(k)
			n++
		}
		return true
	})
	return n
}

func (s *refreshTokenStore) gcLoop() {
	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		s.tokens.Range(func(k, v any) bool {
			if time.Now().After(v.(refreshTokenEntry).ExpiresAt) {
				s.tokens.Delete(k)
			}
			return true
		})
	}
}

// maxLoggedRedirectLen bounds a redirect_uri written to the log. The value on
// /authorize is caller-supplied and reaches the log before any other check, so
// an unbounded write would let one request emit an arbitrarily large record
// (the same reason internal/api clips echoed values).
const maxLoggedRedirectLen = 256

// clipForLog cuts s to maxLoggedRedirectLen on a rune boundary.
func clipForLog(s string) string {
	if len(s) <= maxLoggedRedirectLen {
		return s
	}
	i := maxLoggedRedirectLen
	for i > maxLoggedRedirectLen-utf8.UTFMax && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i] + "…"
}
