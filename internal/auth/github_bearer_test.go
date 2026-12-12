package auth

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// bearerValidatorFor caches alice (ADMIN_USERS) and bob under one token of
// each GitHub kind, and fails the test on any call to GitHub.
func bearerValidatorFor(t *testing.T) *GitHubValidator {
	t.Helper()
	v := NewGitHubValidator([]string{"alice"})
	v.client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		t.Errorf("unexpected call to %s", r.URL)
		return &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
	})}
	for _, p := range bearerTestPrefixes {
		v.cache[p+"alice"] = &githubUserInfo{Login: "alice", ID: 4242, CachedAt: time.Now()}
		v.cache[p+"bob"] = &githubUserInfo{Login: "bob", ID: 4343, CachedAt: time.Now()}
	}
	return v
}

// "" is a token with no documented prefix (the pre-2021 40-hex form).
var bearerTestPrefixes = []string{"ghp_", "github_pat_", "gho_", "ghu_", ""}

func bearerRequest(h func(http.Handler) http.Handler, token string) (int, string, *User) {
	var got *User
	srv := h(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = UserFromContext(r.Context())
	}))
	// /mcp and the REST API share this middleware; the MCP server forwards
	// the caller's bearer to the REST API on loopback.
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()
	srv.ServeHTTP(rr, req)
	return rr.Code, rr.Body.String(), got
}

func TestParseGitHubBearerMode(t *testing.T) {
	for raw, want := range map[string]GitHubBearerMode{
		"":           GitHubBearerDenyAdmin,
		"  ":         GitHubBearerDenyAdmin,
		"deny-admin": GitHubBearerDenyAdmin,
		"observe":    GitHubBearerObserve,
		" deny ":     GitHubBearerDeny,
	} {
		if got, err := ParseGitHubBearerMode(raw); err != nil || got != want {
			t.Errorf("ParseGitHubBearerMode(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{"off", "false", "allow", "Observe", "deny_admin"} {
		if got, err := ParseGitHubBearerMode(raw); err == nil {
			t.Errorf("ParseGitHubBearerMode(%q) = %q, want an error", raw, got)
		}
	}
}

// Every mode, on both authentication chains (registry and the
// MCTL_FEDERATION_DISABLED one), for every GitHub token kind.
func TestMiddleware_GitHubBearerModes(t *testing.T) {
	for _, federationDisabled := range []string{"", "true"} {
		for _, tc := range []struct {
			name       string
			opts       []MiddlewareOption
			admin, bob int
		}{
			{"default", nil, http.StatusUnauthorized, http.StatusOK},
			{"unset value", []MiddlewareOption{WithGitHubBearerMode("")}, http.StatusUnauthorized, http.StatusOK},
			{"unknown value", []MiddlewareOption{WithGitHubBearerMode("nonsense")}, http.StatusUnauthorized, http.StatusOK},
			{"deny-admin", []MiddlewareOption{WithGitHubBearerMode(GitHubBearerDenyAdmin)}, http.StatusUnauthorized, http.StatusOK},
			{"observe", []MiddlewareOption{WithGitHubBearerMode(GitHubBearerObserve)}, http.StatusOK, http.StatusOK},
			{"deny", []MiddlewareOption{WithGitHubBearerMode(GitHubBearerDeny)}, http.StatusUnauthorized, http.StatusUnauthorized},
		} {
			t.Run(tc.name+"/federationDisabled="+federationDisabled, func(t *testing.T) {
				t.Setenv("AUTH_REQUIRED", "true")
				t.Setenv("MCTL_FEDERATION_DISABLED", federationDisabled)
				h := Middleware(bearerValidatorFor(t), nil, nil, nil, tc.opts...)
				// In deny mode an unknown token is refused without asking
				// GitHub (the validator's transport fails the test).
				if tc.bob == http.StatusUnauthorized {
					if code, body, _ := bearerRequest(h, "ghp_uncached"); code != http.StatusUnauthorized {
						t.Errorf("uncached token: %d %s", code, body)
					}
				}
				for _, p := range bearerTestPrefixes {
					code, body, u := bearerRequest(h, p+"alice")
					if code != tc.admin || (u != nil) != (tc.admin == http.StatusOK) {
						t.Errorf("admin %q: status %d, handler reached=%v; want %d (%s)", p, code, u != nil, tc.admin, body)
					}
					code, body, u = bearerRequest(h, p+"bob")
					if code != tc.bob || (u != nil) != (tc.bob == http.StatusOK) {
						t.Errorf("non-admin %q: status %d, handler reached=%v; want %d (%s)", p, code, u != nil, tc.bob, body)
					}
					if u != nil && u.IsAdmin() {
						t.Errorf("non-admin %q is admin", p)
					}
				}
			})
		}
	}
}

// Admin in principal mode comes from ADMIN_PRINCIPALS, not from ADMIN_USERS;
// the policy follows that decision.
func TestMiddleware_GitHubBearerPrincipalMode(t *testing.T) {
	t.Setenv("AUTH_REQUIRED", "true")
	resolver := &fakePrincipals{answers: map[string]string{"github||4242": pzMember, "github||4343": pzAdmin}}
	pa := &PrincipalAuthz{Members: pzMembers{tenants: map[string][]string{pzMember: {"labs"}}}, Admins: map[string]bool{pzAdmin: true}}
	h := Middleware(bearerValidatorFor(t), nil, nil, nil, WithPrincipalResolver(resolver), WithPrincipalAuthz(pa))

	if code, body, u := bearerRequest(h, "ghp_bob"); code != http.StatusUnauthorized || u != nil {
		t.Fatalf("ADMIN_PRINCIPALS admin: %d %s", code, body)
	}
	// alice is in ADMIN_USERS only, so she is an ordinary member here.
	if code, body, u := bearerRequest(h, "ghp_alice"); code != http.StatusOK || u.IsAdmin() {
		t.Fatalf("ADMIN_USERS-only caller: %d %s", code, body)
	}
}

func TestMiddleware_GitHubBearerDecisionsAreCountedAndLogged(t *testing.T) {
	t.Setenv("AUTH_REQUIRED", "true")
	buf := captureLog(t)
	v := bearerValidatorFor(t)
	count := func(admin, decision string) float64 {
		return testutil.ToFloat64(githubBearerDecisions.WithLabelValues("classic_pat", admin, decision))
	}
	run := func(mode GitHubBearerMode, token, admin, decision string) {
		t.Helper()
		before := count(admin, decision)
		h := Middleware(v, nil, nil, nil, WithGitHubBearerMode(mode))
		for range 2 {
			bearerRequest(h, token)
		}
		if got := count(admin, decision) - before; got != 2 {
			t.Errorf("%s %s: %s count delta = %v, want 2", mode, token, decision, got)
		}
	}
	run(GitHubBearerObserve, "ghp_alice", "true", "would_deny")
	run(GitHubBearerObserve, "ghp_bob", "false", "allowed")
	run(GitHubBearerDenyAdmin, "ghp_alice", "true", "denied")
	run(GitHubBearerDenyAdmin, "ghp_bob", "false", "would_deny")

	out := buf.String()
	// Every refusal and would-be refusal is logged, not once per window.
	if n := strings.Count(out, "github bearer token would_deny"); n != 4 {
		t.Errorf("would_deny lines = %d, want 4:\n%s", n, out)
	}
	if n := strings.Count(out, "github bearer token denied"); n != 2 {
		t.Errorf("denied lines = %d, want 2:\n%s", n, out)
	}
	for _, secret := range []string{"ghp_alice", "ghp_bob"} {
		if strings.Contains(out, secret) {
			t.Fatalf("log leaks a token: %s", out)
		}
	}
}

// A GitHub token refused because principal authorization is unavailable still
// shows up in the migration gate, with the admin answer marked unknown.
func TestMiddleware_GitHubBearerCountedWhenAuthzUnavailable(t *testing.T) {
	t.Setenv("AUTH_REQUIRED", "true")
	resolver := &fakePrincipals{answers: map[string]string{"github||4242": pzMember}}
	pa := &PrincipalAuthz{Members: pzMembers{err: errors.New("gitops unavailable")}}
	h := Middleware(bearerValidatorFor(t), nil, nil, nil, WithPrincipalResolver(resolver), WithPrincipalAuthz(pa))
	counter := githubBearerDecisions.WithLabelValues("classic_pat", "unknown", "would_deny")
	before := testutil.ToFloat64(counter)

	if code, body, u := bearerRequest(h, "ghp_bob"); code != http.StatusServiceUnavailable || u != nil {
		t.Fatalf("authz unavailable: %d %s", code, body)
	}
	if got := testutil.ToFloat64(counter) - before; got != 1 {
		t.Errorf("would_deny with unknown admin: delta = %v, want 1", got)
	}
}

// Credentials that are not raw GitHub tokens are untouched even in deny,
// including a local OAuth JWT for the same admin's GitHub login.
func TestMiddleware_GitHubBearerLeavesOtherCredentials(t *testing.T) {
	const serviceToken = "test-service-token" // #nosec G101 -- fake test token
	for _, federationDisabled := range []string{"", "true"} {
		t.Run("federationDisabled="+federationDisabled, func(t *testing.T) {
			t.Setenv("AUTH_REQUIRED", "true")
			t.Setenv("MCTL_FEDERATION_DISABLED", federationDisabled)
			t.Setenv("MCTL_AGENT_SERVICE_TOKEN", serviceToken)
			v := bearerValidatorFor(t)
			oauth := NewOAuthServer("https://api.example.test", "id", "secret", []byte("test-jwt-secret-test-jwt-secret!"), nil, v)
			jwt, err := oauth.issueJWTFor("alice", "", []string{"admins"}, "", "")
			if err != nil {
				t.Fatal(err)
			}
			h := Middleware(v, nil, nil, oauth, WithGitHubBearerMode(GitHubBearerDeny))
			for name, token := range map[string]string{"oauth jwt": jwt, "service token": serviceToken} {
				code, body, u := bearerRequest(h, token)
				if code != http.StatusOK || !u.IsAdmin() {
					t.Errorf("%s: %d %s", name, code, body)
				}
			}
		})
	}
}
