// Copyright 2026 MCTL Authors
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
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/mctlhq/mctl-api/internal/auth"
)

// The Google-only guard on the Glovo resources, enforce mode (stage E).

var googleOnlyResources = []struct{ kind, resource string }{{"mcp", auth.GlovoResourceIntended}, {"link", linkTestRes}}

// enforceHarness is newGoogleOnlyHarness with a chosen upstream mode.
func enforceHarness(t *testing.T, guard GlovoGoogleOnlyMode, upstream OAuthUpstreamMode, customersOrg, googleIdP string) *upstreamHarness {
	t.Helper()
	h := newUpstreamHarness(t, upstream, linkedTo("mashkovd"))
	makeLinkReady(h.oauth, linkTestRes)
	zopts := &OAuthZitadelOptions{ProviderName: "zitadel", Issuer: h.idp.srv.URL, ClientID: testOAuthZClientID,
		ClientSecret: testOAuthZClientSecret, Store: h.store, CustomersOrgID: customersOrg,
		CustomersGitHubIdPID: testCustomersGitHubIdP, CustomersGoogleIdPID: googleIdP}
	h.router = NewRouter(Options{OAuthServer: h.oauth, OAuthUpstream: upstream, OAuthZitadel: zopts,
		Principals: signinResolver{prn: googleOnlyCustomerPRN}, TenantAuthzMode: TenantAuthzPrincipal, GlovoGoogleOnly: guard})
	return h
}

// Under enforce a Glovo authorization goes straight to the customers Google
// sign-in, whatever upstream= says and whichever upstream mode is on.
func TestGlovoGoogleOnlyEnforceStartsGoogle(t *testing.T) {
	for _, mode := range []OAuthUpstreamMode{OAuthUpstreamZitadel, OAuthUpstreamBoth} {
		for _, res := range googleOnlyResources {
			for _, choice := range []string{"", auth.UpstreamZitadel, oauthUpstreamCustomer, oauthUpstreamCustomerGoogle, auth.UpstreamGitHub, "nonsense"} {
				t.Run(string(mode)+"/"+res.kind+"/"+choice, func(t *testing.T) {
					extra := "&resource=" + url.QueryEscape(res.resource)
					if choice != "" {
						extra += "&" + oauthUpstreamParam + "=" + choice
					}
					h := enforceHarness(t, GlovoGoogleOnlyEnforce, mode, testCustomersOrg, testCustomersGoogleIdP)
					rec := h.get(authorizeQuery(extra))
					loc, _ := url.Parse(rec.Header().Get("Location"))
					if rec.Code != http.StatusFound || !strings.HasPrefix(loc.String(), h.idp.srv.URL+"/authorize") {
						t.Fatalf("authorize = %d %q, want a redirect to ZITADEL: %s", rec.Code, loc, rec.Body.String())
					}
					scope := " " + loc.Query().Get("scope") + " "
					for _, want := range []string{auth.ScopeOrgIDPrefix + testCustomersOrg, auth.ScopeIdPIDPrefix + testCustomersGoogleIdP} {
						if !strings.Contains(scope, " "+want+" ") {
							t.Errorf("scope %q lacks %q", scope, want)
						}
					}
					if strings.Contains(scope, testCustomersGitHubIdP) {
						t.Errorf("scope %q names the GitHub IdP", scope)
					}
				})
			}
		}
	}
}

// Without a Google sign-in to start, a Glovo authorization is refused: no
// chooser, no staff sign-in and no GitHub takes its place.
func TestGlovoGoogleOnlyEnforceWithoutGoogleFailsClosed(t *testing.T) {
	for name, tc := range map[string]struct {
		mode     OAuthUpstreamMode
		org, idp string
	}{
		"no Google IdP":             {OAuthUpstreamBoth, testCustomersOrg, ""},
		"no customers organization": {OAuthUpstreamZitadel, "", testCustomersGoogleIdP},
		"github upstream":           {OAuthUpstreamGitHub, testCustomersOrg, testCustomersGoogleIdP},
	} {
		for _, res := range googleOnlyResources {
			t.Run(name+"/"+res.kind, func(t *testing.T) {
				h := enforceHarness(t, GlovoGoogleOnlyEnforce, tc.mode, tc.org, tc.idp)
				rec := h.get(authorizeQuery("&resource=" + url.QueryEscape(res.resource) + "&upstream=github"))
				loc, _ := url.Parse(rec.Header().Get("Location"))
				if rec.Code != http.StatusFound || !strings.HasPrefix(loc.String(), testClientRedirect) ||
					loc.Query().Get("error") != "server_error" || !strings.Contains(loc.Query().Get("error_description"), "Google") ||
					loc.Query().Get("state") != "client-state" {
					t.Fatalf("authorize = %d %q, want server_error on the client redirect: %s", rec.Code, loc, rec.Body.String())
				}
			})
		}
	}
}

// Off and shadow leave a Glovo authorization to the chooser, and enforce
// leaves every other resource to it, byte for byte.
func TestGlovoGoogleOnlyEnforceLeavesAuthorizeAlone(t *testing.T) {
	authorize := func(guard GlovoGoogleOnlyMode, resource string) *httptest.ResponseRecorder {
		extra := ""
		if resource != "" {
			extra = "&resource=" + url.QueryEscape(resource)
		}
		return enforceHarness(t, guard, OAuthUpstreamBoth, testCustomersOrg, testCustomersGoogleIdP).get(authorizeQuery(extra))
	}
	for _, res := range googleOnlyResources {
		for _, guard := range []GlovoGoogleOnlyMode{"", GlovoGoogleOnlyOff, GlovoGoogleOnlyShadow} {
			if rec := authorize(guard, res.resource); rec.Code != http.StatusOK || len(googleChoices(rec.Body.String())) < 2 {
				t.Errorf("mode %q, %s: %d, want the chooser: %s", guard, res.kind, rec.Code, rec.Body.String())
			}
		}
	}
	for _, resource := range []string{"", "https://support.mctl.ai"} {
		off, on := authorize(GlovoGoogleOnlyOff, resource), authorize(GlovoGoogleOnlyEnforce, resource)
		if on.Code != http.StatusOK || responseShape(off) != responseShape(on) {
			t.Errorf("resource %q: enforce changed the chooser.\noff:\n%s\nenforce:\n%s", resource, responseShape(off), responseShape(on))
		}
	}
}

// The callback: Google reaches the consent page as with the mode off, and
// every other sign-in is refused before anything is looked up or created.
// The fake IdP returns its claims whatever was asked of it, as a reused
// session or a request started before the switch would.
func TestGlovoGoogleOnlyEnforceCallback(t *testing.T) {
	for _, s := range googleOnlySignins() {
		if s.customersOrg == "" {
			continue // no Google sign-in exists to start; covered above
		}
		for _, res := range googleOnlyResources {
			t.Run(s.name+"/"+res.kind, func(t *testing.T) {
				lines, all := captureShadowLogs(t)
				resolver := &recordingResolver{signinResolver: signinResolver{prn: googleOnlyCustomerPRN}}
				signin := s
				signin.resolver = resolver
				refused := testutil.ToFloat64(glovoGoogleOnlyRefused.WithLabelValues(res.kind, s.provider))
				result := testutil.ToFloat64(oauthUpstreamSignins.WithLabelValues(auth.UpstreamZitadel, glovoGoogleRequired)) +
					testutil.ToFloat64(oauthUpstreamSignins.WithLabelValues(oauthUpstreamZitadelCustomer, glovoGoogleRequired))
				h := newGoogleOnlyHarness(t, GlovoGoogleOnlyEnforce, signin)
				rec := h.signIn("", res.resource)
				refusedBy := testutil.ToFloat64(glovoGoogleOnlyRefused.WithLabelValues(res.kind, s.provider)) - refused
				resultBy := testutil.ToFloat64(oauthUpstreamSignins.WithLabelValues(auth.UpstreamZitadel, glovoGoogleRequired)) +
					testutil.ToFloat64(oauthUpstreamSignins.WithLabelValues(oauthUpstreamZitadelCustomer, glovoGoogleRequired)) - result
				if got := lines(); len(got) != 0 {
					t.Errorf("enforce wrote %d shadow lines: %v", len(got), got)
				}

				if s.provider == glovoSigninGoogle {
					if rec.Code != http.StatusOK || rec.Header().Get("Location") != "" {
						t.Fatalf("Google: callback = %d Location=%q, want the consent page: %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
					}
					off := newGoogleOnlyHarness(t, GlovoGoogleOnlyOff, s).signIn(s.upstream, res.resource)
					if responseShape(off) != responseShape(rec) {
						t.Fatalf("enforce changed the Google response.\noff:\n%s\nenforce:\n%s", responseShape(off), responseShape(rec))
					}
					if refusedBy != 0 || resultBy != 0 {
						t.Errorf("Google counted as refused: +%v, +%v", refusedBy, resultBy)
					}
					return
				}

				loc, _ := url.Parse(rec.Header().Get("Location"))
				q := loc.Query()
				if rec.Code != http.StatusFound || !strings.HasPrefix(loc.String(), testClientRedirect) ||
					q.Get("error") != "access_denied" || q.Get("state") != "client-state" || q.Has("code") {
					t.Fatalf("callback = %d %q, want access_denied on the client redirect: %s", rec.Code, loc, rec.Body.String())
				}
				if !strings.Contains(q.Get("error_description"), "sign in with your Google account") {
					t.Errorf("error_description = %q, want it to say to sign in with Google", q.Get("error_description"))
				}
				if len(rec.Result().Cookies()) != 0 {
					t.Errorf("a refusal set cookies: %v", rec.Result().Cookies())
				}
				resolver.mu.Lock()
				defer resolver.mu.Unlock()
				s.store.mu.Lock()
				defer s.store.mu.Unlock()
				if len(resolver.ids) != 0 || len(s.store.calls) != 0 {
					t.Errorf("a refused sign-in reached the principal resolver (%d) or the link store (%d)", len(resolver.ids), len(s.store.calls))
				}
				if refusedBy != 1 || resultBy != 1 {
					t.Errorf("refusal counters +%v, +%v, want +1 each", refusedBy, resultBy)
				}
				for _, secret := range s.secrets {
					if strings.Contains(all(), secret) {
						t.Errorf("the refusal logged %q: %s", secret, all())
					}
				}
			})
		}
	}
}

// Enforce does not look at any other resource: every sign-in gets the code
// it gets with the mode off.
func TestGlovoGoogleOnlyEnforceIgnoresOtherResources(t *testing.T) {
	for _, s := range googleOnlySignins() {
		for _, res := range []struct{ name, resource string }{{"default", ""}, {"support", "https://support.mctl.ai"}} {
			t.Run(s.name+"/"+res.name, func(t *testing.T) {
				_, all := captureShadowLogs(t)
				off := newGoogleOnlyHarness(t, GlovoGoogleOnlyOff, s).signIn(s.upstream, res.resource)
				on := newGoogleOnlyHarness(t, GlovoGoogleOnlyEnforce, s).signIn(s.upstream, res.resource)
				loc, _ := url.Parse(on.Header().Get("Location"))
				if on.Code != http.StatusFound || loc.Query().Get("code") == "" {
					t.Fatalf("callback = %d %q, want a code: %s", on.Code, loc, on.Body.String())
				}
				if responseShape(off) != responseShape(on) {
					t.Fatalf("enforce changed the response.\noff:\n%s\nenforce:\n%s", responseShape(off), responseShape(on))
				}
				if strings.Contains(all(), "google-only") {
					t.Fatalf("a non-Glovo resource mentions the guard in its logs: %s", all())
				}
			})
		}
	}
}

// A provider that could not be determined is not Google: refused. Only
// "google" passes, and only enforce and a Glovo resource look at all.
func TestGlovoGoogleOnlyEnforceRule(t *testing.T) {
	o := auth.NewOAuthServer("https://api.example", "gh-client", "gh-secret", []byte("test-secret"), []string{testClientRedirect}, nil)
	makeLinkReady(o, linkTestRes)
	refuses := func(mode GlovoGoogleOnlyMode, resource, provider string) bool {
		h := &Handlers{opts: Options{OAuthServer: o, GlovoGoogleOnly: mode}}
		rec := httptest.NewRecorder()
		got := h.refuseGlovoNonGoogle(rec, resource, provider, testClientRedirect, "s")
		if got != (rec.Header().Get("Location") != "") {
			t.Fatalf("%s %s %s: refused = %v but Location = %q", mode, resource, provider, got, rec.Header().Get("Location"))
		}
		return got
	}
	for _, res := range googleOnlyResources {
		for _, provider := range []string{glovoSigninGitHub, glovoSigninStaff, glovoSigninGitHubLegacy, glovoSigninUnknown, "", "Google", "password"} {
			if !refuses(GlovoGoogleOnlyEnforce, res.resource, provider) {
				t.Errorf("%s: provider %q passed", res.kind, provider)
			}
			for _, mode := range []GlovoGoogleOnlyMode{"", GlovoGoogleOnlyOff, GlovoGoogleOnlyShadow} {
				if refuses(mode, res.resource, provider) {
					t.Errorf("mode %q refused %q on %s", mode, provider, res.kind)
				}
			}
		}
		if refuses(GlovoGoogleOnlyEnforce, res.resource, glovoSigninGoogle) {
			t.Errorf("%s: Google refused", res.kind)
		}
	}
	for _, resource := range []string{"", "https://support.mctl.ai", "https://glovo.mctl.ai/other"} {
		if refuses(GlovoGoogleOnlyEnforce, resource, glovoSigninGitHub) {
			t.Errorf("resource %q refused", resource)
		}
	}
}

// A Glovo authorization sent to GitHub before the switch is refused when it
// comes back, before its GitHub code is exchanged.
func TestGlovoGoogleOnlyEnforceRefusesLegacyGitHubCallback(t *testing.T) {
	for _, res := range googleOnlyResources {
		t.Run(res.kind, func(t *testing.T) {
			h := enforceHarness(t, GlovoGoogleOnlyEnforce, OAuthUpstreamBoth, testCustomersOrg, testCustomersGoogleIdP)
			const state = "gh-state|client-state"
			if err := h.oauth.StorePendingAuth(context.Background(), state, "client", testClientRedirect, testChallenge(), res.resource); err != nil {
				t.Fatal(err)
			}
			before := testutil.ToFloat64(oauthUpstreamSignins.WithLabelValues(auth.UpstreamGitHub, glovoGoogleRequired))
			// A cancelled request: should the refusal be gone, the code
			// exchange fails here instead of calling github.com.
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			rec := httptest.NewRecorder()
			h.router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
				"/oauth/github/callback?code=x&state="+url.QueryEscape(state), nil).WithContext(ctx))
			loc, _ := url.Parse(rec.Header().Get("Location"))
			q := loc.Query()
			if rec.Code != http.StatusFound || !strings.HasPrefix(loc.String(), testClientRedirect) ||
				q.Get("error") != "access_denied" || q.Get("state") != "client-state" || q.Has("code") {
				t.Fatalf("callback = %d %q, want access_denied: %s", rec.Code, loc, rec.Body.String())
			}
			if !strings.Contains(q.Get("error_description"), "sign in with your Google account") {
				t.Errorf("error_description = %q", q.Get("error_description"))
			}
			if n := testutil.ToFloat64(oauthUpstreamSignins.WithLabelValues(auth.UpstreamGitHub, glovoGoogleRequired)) - before; n != 1 {
				t.Errorf("sign-in counter +%v, want +1", n)
			}
		})
	}
}
