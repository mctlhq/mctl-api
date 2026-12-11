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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mctlhq/mctl-api/internal/auth"
)

const (
	connectTestBase    = "https://api.example"
	connectTestSupport = "https://support.example"
	connectTestTG      = "https://tg.example"
)

var connectTestSecret = []byte("test-secret")

// forgeMultiAud signs an HS256 access token with an explicit aud list; a nil
// list leaves the claim out (the aud-less grace token).
func forgeMultiAud(t *testing.T, aud []string) string {
	t.Helper()
	enc := base64.RawURLEncoding
	hdr, _ := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	claims := map[string]any{"iss": connectTestBase, "sub": "dan", "groups": []string{},
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
	if aud != nil {
		claims["aud"] = aud
	}
	body, _ := json.Marshal(claims)
	in := enc.EncodeToString(hdr) + "." + enc.EncodeToString(body)
	mac := hmac.New(sha256.New, connectTestSecret)
	mac.Write([]byte(in))
	return in + "." + enc.EncodeToString(mac.Sum(nil))
}

type connectHarness struct {
	t        *testing.T
	oauth    *auth.OAuthServer
	router   http.Handler
	mainHits int
	basket   int
	connect  int
	collab   int
	tokens   map[string]string
}

func newConnectHarness(t *testing.T, ready bool, mutate func(*ConnectRoutes), basket bool) *connectHarness {
	t.Helper()
	t.Setenv("AUTH_REQUIRED", "true")
	h := &connectHarness{t: t}
	o := auth.NewOAuthServer(connectTestBase, "gh-client", "gh-secret", connectTestSecret,
		[]string{testClientRedirect}, auth.NewGitHubValidator(nil))
	o.SupportResource = connectTestSupport
	o.GlovoResource = auth.GlovoResourceIntended
	o.DownstreamResources = []auth.DownstreamResource{{Resource: connectTestTG}}
	o.ConnectReady = ready
	h.oauth = o
	h.tokens = map[string]string{
		"connect":            forgeMultiAud(t, []string{auth.ConnectResource}),
		"default":            forgeMultiAud(t, []string{connectTestBase}),
		"support":            forgeMultiAud(t, []string{connectTestSupport}),
		"glovo":              forgeMultiAud(t, []string{auth.GlovoResourceIntended}),
		"downstream":         forgeMultiAud(t, []string{connectTestTG}),
		"aud-less":           forgeMultiAud(t, nil),
		"connect+default":    forgeMultiAud(t, []string{auth.ConnectResource, connectTestBase}),
		"connect+support":    forgeMultiAud(t, []string{auth.ConnectResource, connectTestSupport}),
		"connect+glovo":      forgeMultiAud(t, []string{auth.ConnectResource, auth.GlovoResourceIntended}),
		"connect+downstream": forgeMultiAud(t, []string{auth.ConnectResource, connectTestTG}),
	}
	real := auth.Middleware(nil, nil, nil, o)
	mw := func(next http.Handler) http.Handler {
		rejected := real(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			u, err := o.ValidateJWT(tok)
			if err != nil {
				rejected.ServeHTTP(w, r)
				return
			}
			next.ServeHTTP(w, r.WithContext(auth.WithUser(r.Context(), u)))
		})
	}
	cr := &ConnectRoutes{
		Ready: ready,
		MCP:   http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { h.connect++; w.WriteHeader(http.StatusOK) }),
		Collab: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			h.collab++
			writeJSON(w, http.StatusOK, map[string]string{"collab": "ok"})
		}),
	}
	if mutate != nil {
		mutate(cr)
	}
	opts := Options{OAuthServer: o, AuthMiddleware: mw, Connect: cr,
		mcpHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { h.mainHits++; w.WriteHeader(http.StatusOK) })}
	if basket {
		opts.GlovoBasket = &GlovoBasketRoutes{Host: basketHost, Resource: auth.GlovoResourceIntended,
			MCP:       http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { h.basket++; w.WriteHeader(http.StatusOK) }),
			Decisions: baselineDecisions{}, Payloads: baselinePayloads{}}
	}
	h.router = NewRouter(opts)
	return h
}

func (h *connectHarness) do(host, method, path, tokenKind string, hdr ...string) *httptest.ResponseRecorder {
	h.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader("{}"))
	req.Host = host
	if tokenKind != "" {
		tok, ok := h.tokens[tokenKind]
		if !ok {
			tok = tokenKind
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	h.router.ServeHTTP(rec, req)
	return rec
}

func connectErrCode(rec *httptest.ResponseRecorder) string {
	var b struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &b)
	return b.Error
}

// T11(a): a Connect token is refused with 401 invalid_token on the main
// router, whatever the path, method or Host.
func TestConnectTokenRefusedOnMainRouter(t *testing.T) {
	h := newConnectHarness(t, true, nil, true)
	routes := [][2]string{
		{"POST", "/mcp"}, {"GET", "/mcp"}, {"DELETE", "/mcp"},
		{"GET", "/api/v1/whoami"}, {"GET", "/api/v1/tenants"}, {"GET", "/api/v1/services"},
		{"GET", "/api/v1/work-items"}, {"GET", "/api/v1/glovo/facade/context"}, {"POST", "/api/v1/glovo/facade/connections"},
		{"GET", "/api/v1/operations"}, {"GET", "/api/v1/nonexistent"},
	}
	for _, host := range []string{"api.example", "unknown.example", basketHost} {
		for _, rt := range routes {
			if host == basketHost && rt[1] != "/mcp" {
				continue
			}
			rec := h.do(host, rt[0], rt[1], "connect")
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("connect token on %s %s %s = %d, want 401: %s", host, rt[0], rt[1], rec.Code, rec.Body.String())
			}
		}
	}
	for _, rt := range routes[:3] {
		rec := h.do("api.example", rt[0], rt[1], "connect")
		if connectErrCode(rec) != "invalid_token" || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "invalid_token") {
			t.Errorf("%s %s: %d %s %q", rt[0], rt[1], rec.Code, rec.Body.String(), rec.Header().Get("WWW-Authenticate"))
		}
	}
	if h.mainHits != 0 || h.basket != 0 || h.connect != 0 {
		t.Fatalf("a connect token reached a handler: main=%d basket=%d connect=%d", h.mainHits, h.basket, h.connect)
	}
	// The default token still passes the gate on the main host.
	if rec := h.do("api.example", "POST", "/mcp", "default"); rec.Code != http.StatusOK || h.mainHits != 1 {
		t.Fatalf("default token on main /mcp = %d", rec.Code)
	}
	// Mixed audiences are refused at verification, never admitted anywhere.
	for _, k := range []string{"connect+default", "connect+support", "connect+glovo", "connect+downstream"} {
		for _, host := range []string{"api.example", auth.ConnectHost} {
			if rec := h.do(host, "POST", "/mcp", k); rec.Code != http.StatusUnauthorized {
				t.Errorf("%s on %s /mcp = %d, want 401", k, host, rec.Code)
			}
		}
	}
	if h.mainHits != 1 || h.connect != 0 {
		t.Fatalf("a mixed token reached a handler: main=%d connect=%d", h.mainHits, h.connect)
	}
}

// T11(b)/(c): only a Connect token reaches the Connect surface; any other
// audience gets 403 collab_audience_refused.
func TestConnectHostAudienceGate(t *testing.T) {
	h := newConnectHarness(t, true, nil, false)
	for _, path := range []string{"/mcp", "/api/v1/collab/items"} {
		// A downstream token never verifies (401 at the verifier); it is
		// refused all the same.
		if rec := h.do(auth.ConnectHost, "POST", path, "downstream"); rec.Code != http.StatusUnauthorized {
			t.Errorf("downstream token on connect %s = %d, want 401", path, rec.Code)
		}
		for _, kind := range []string{"default", "support", "glovo", "aud-less"} {
			rec := h.do(auth.ConnectHost, "POST", path, kind)
			if rec.Code != http.StatusForbidden || connectErrCode(rec) != "collab_audience_refused" {
				t.Errorf("%s token on connect %s = %d %s, want 403 collab_audience_refused", kind, path, rec.Code, rec.Body.String())
			}
		}
		if rec := h.do(auth.ConnectHost, "POST", path, "connect"); rec.Code != http.StatusOK {
			t.Errorf("connect token on connect %s = %d: %s", path, rec.Code, rec.Body.String())
		}
	}
	if h.connect != 1 || h.collab != 1 || h.mainHits != 0 {
		t.Fatalf("handlers reached: connect=%d collab=%d main=%d", h.connect, h.collab, h.mainHits)
	}
	// Authorization is the token's, never the Host's: the Host header spoofed
	// to the main host selects the main router, which refuses the token.
	if rec := h.do("api.example", "POST", "/mcp", "connect"); rec.Code != http.StatusUnauthorized {
		t.Errorf("connect token with main Host = %d", rec.Code)
	}
	// X-Forwarded-Host never selects the Connect router.
	if rec := h.do("api.example", "POST", "/mcp", "default", "X-Forwarded-Host", auth.ConnectHost); rec.Code != http.StatusOK || h.mainHits != 1 {
		t.Errorf("X-Forwarded-Host changed routing: %d", rec.Code)
	}
}

// T12: the routing and readiness table.
func TestConnectHostNotReady(t *testing.T) {
	for _, withBasket := range []bool{false, true} {
		h := newConnectHarness(t, false, nil, withBasket)
		paths := []string{"/mcp", "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp",
			"/api/v1/collab/x", "/collab/x", "/oauth/token", "/healthz", "/api/v1/whoami", "/"}
		for _, host := range []string{"connect.mctl.ai", "CONNECT.MCTL.AI", "connect.mctl.ai:443"} {
			for _, method := range []string{"GET", "POST", "DELETE"} {
				for _, p := range paths {
					rec := h.do(host, method, p, "connect")
					if rec.Code != http.StatusServiceUnavailable || connectErrCode(rec) != "connect_unavailable" {
						t.Errorf("%s %s %s = %d %s, want 503 connect_unavailable", host, method, p, rec.Code, rec.Body.String())
					}
				}
			}
		}
		if h.mainHits+h.basket+h.connect+h.collab != 0 {
			t.Fatalf("a request reached a handler while not ready: %+v", h)
		}
	}
}

func TestConnectHostInvalid(t *testing.T) {
	for _, ready := range []bool{false, true} {
		h := newConnectHarness(t, ready, nil, true)
		for _, host := range []string{"connect.mctl.ai:80", "connect.mctl.ai:8443", "connect.mctl.ai:", "connect.mctl.ai.", "connect.mctl.ai:abc"} {
			rec := h.do(host, "POST", "/mcp", "connect")
			if rec.Code != http.StatusBadRequest || connectErrCode(rec) != "connect_host_invalid" {
				t.Errorf("ready=%v host %q = %d %s, want 400 connect_host_invalid", ready, host, rec.Code, rec.Body.String())
			}
		}
		if h.mainHits+h.basket+h.connect != 0 {
			t.Fatal("an invalid reserved host reached a handler")
		}
	}
}

func TestConnectHostReadyRoutingTable(t *testing.T) {
	h := newConnectHarness(t, true, nil, true)
	for _, p := range []string{"/", "/healthz", "/readyz", "/oauth/token", "/oauth/authorize", "/.well-known/oauth-authorization-server",
		"/.well-known/jwks.json", "/api/v1/whoami", "/api/v1/tenants", "/collab/x", "/openapi.yaml"} {
		for _, tok := range []string{"", "connect", "default"} {
			if rec := h.do(auth.ConnectHost, "GET", p, tok); rec.Code != http.StatusNotFound {
				t.Errorf("connect host GET %s (%q) = %d, want 404", p, tok, rec.Code)
			}
		}
	}
	// /collab/* needs the UI flag and a page handler.
	pages := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	for name, c := range map[string]func(*ConnectRoutes){
		"flag on, no pages": func(c *ConnectRoutes) { c.UIEnabled = true },
		"pages, flag off":   func(c *ConnectRoutes) { c.Pages = pages },
	} {
		hh := newConnectHarness(t, true, c, false)
		if rec := hh.do(auth.ConnectHost, "GET", "/collab/x", ""); rec.Code != http.StatusNotFound {
			t.Errorf("%s: /collab/x = %d, want 404", name, rec.Code)
		}
	}
	hh := newConnectHarness(t, true, func(c *ConnectRoutes) { c.UIEnabled = true; c.Pages = pages }, false)
	if rec := hh.do(auth.ConnectHost, "GET", "/collab/x", ""); rec.Code != http.StatusOK {
		t.Errorf("flag on with pages: /collab/x = %d, want 200", rec.Code)
	}
	// A nil Collab handler answers 404 for a Connect token.
	hc := newConnectHarness(t, true, func(c *ConnectRoutes) { c.Collab = nil }, false)
	if rec := hc.do(auth.ConnectHost, "GET", "/api/v1/collab/x", "connect"); rec.Code != http.StatusNotFound {
		t.Errorf("nil collab handler = %d, want 404", rec.Code)
	}
	// A nil MCP handler answers 503, never the main /mcp.
	hm := newConnectHarness(t, true, func(c *ConnectRoutes) { c.MCP = nil }, false)
	if rec := hm.do(auth.ConnectHost, "POST", "/mcp", "connect"); rec.Code != http.StatusServiceUnavailable || connectErrCode(rec) != "connect_unavailable" {
		t.Errorf("nil mcp handler = %d %s", rec.Code, rec.Body.String())
	}
	if hm.mainHits != 0 {
		t.Error("a nil Connect MCP handler fell back to the main /mcp")
	}
}

func TestCollabPathsNotServedOnOtherHosts(t *testing.T) {
	for _, ready := range []bool{false, true} {
		h := newConnectHarness(t, ready, func(c *ConnectRoutes) {
			c.UIEnabled = true
			c.Pages = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
		}, true)
		for _, host := range []string{"api.example", "unknown.example", basketHost, ""} {
			for _, p := range []string{"/api/v1/collab", "/api/v1/collab/x", "/collab/x", "/collab"} {
				for _, tok := range []string{"", "connect", "default"} {
					if rec := h.do(host, "GET", p, tok); rec.Code != http.StatusNotFound {
						t.Errorf("ready=%v host %q GET %s (%q) = %d, want 404", ready, host, p, tok, rec.Code)
					}
				}
			}
		}
		if h.collab != 0 {
			t.Fatal("the collab handler was served on another host")
		}
	}
}

// T16: discovery on the Connect host.
func TestConnectHostDiscovery(t *testing.T) {
	h := newConnectHarness(t, true, nil, false)
	const want = `Bearer resource_metadata="https://connect.mctl.ai/.well-known/oauth-protected-resource/mcp"`
	for _, tok := range []string{"", "garbage", "Bearer-less"} {
		for _, method := range []string{"POST", "GET", "DELETE"} {
			rec := h.do(auth.ConnectHost, method, "/mcp", tok)
			if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != want {
				t.Errorf("%s /mcp (%q) = %d %q, want 401 %q", method, tok, rec.Code, rec.Header().Get("WWW-Authenticate"), want)
			}
		}
	}
	root := h.do(auth.ConnectHost, "GET", "/.well-known/oauth-protected-resource", "")
	mcp := h.do(auth.ConnectHost, "GET", "/.well-known/oauth-protected-resource/mcp", "")
	if root.Code != http.StatusOK || root.Body.String() != mcp.Body.String() {
		t.Fatalf("root and /mcp metadata differ: %d %q vs %q", root.Code, root.Body.String(), mcp.Body.String())
	}
	var meta ProtectedResourceMeta
	if err := json.Unmarshal(root.Body.Bytes(), &meta); err != nil {
		t.Fatal(err)
	}
	if meta.Resource != auth.ConnectResource || len(meta.AuthorizationServers) != 1 || meta.AuthorizationServers[0] != connectTestBase ||
		len(meta.ScopesSupported) != 1 || meta.ScopesSupported[0] != "mctl" {
		t.Fatalf("metadata = %+v", meta)
	}
	// The metadata comes from constants, never from the request.
	if rec := h.do(auth.ConnectHost, "GET", "/.well-known/oauth-protected-resource", "", "X-Forwarded-Host", "evil.example"); rec.Body.String() != root.Body.String() {
		t.Error("metadata followed a forwarded header")
	}
	for _, p := range []string{"/.well-known/oauth-authorization-server", "/.well-known/jwks.json", "/oauth/token", "/oauth/authorize"} {
		if rec := h.do(auth.ConnectHost, "GET", p, ""); rec.Code != http.StatusNotFound {
			t.Errorf("connect host %s = %d, want 404", p, rec.Code)
		}
	}
}

func TestDefaultConnectIsNotReady(t *testing.T) {
	// No Connect option at all: the reserved host is still answered by the
	// Connect wrapper, never the main router.
	router := NewRouter(Options{mcpHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })})
	for _, host := range []string{"connect.mctl.ai", "connect.mctl.ai:443"} {
		req := httptest.NewRequest("POST", "/mcp", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable || connectErrCode(rec) != "connect_unavailable" {
			t.Errorf("%s = %d %s", host, rec.Code, rec.Body.String())
		}
	}
}

// Condition C1 of the M1b review: tool-to-REST calls arrive over loopback, so
// the Connect router's per-IP budget must not count loopback peers (it would be
// one bucket shared by every user), while a real client address is still
// limited.
func TestConnectRouterLoopbackNotCountedByPerIPLimit(t *testing.T) {
	h := newConnectHarness(t, true, nil, false)
	probe := func(remote string) (limited int) {
		for i := 0; i < 150; i++ {
			req := httptest.NewRequest("GET", "/.well-known/oauth-protected-resource", nil)
			req.Host = auth.ConnectHost
			req.RemoteAddr = remote
			rec := httptest.NewRecorder()
			h.router.ServeHTTP(rec, req)
			if rec.Code == http.StatusTooManyRequests {
				limited++
			}
		}
		return limited
	}
	if n := probe("127.0.0.1:4000"); n != 0 {
		t.Fatalf("loopback peer was rate limited %d times", n)
	}
	if n := probe("192.0.2.7:4000"); n == 0 {
		t.Fatal("a non-loopback peer was never rate limited: the per-IP limiter is not active")
	}
}

// forgeConnectVariant signs an otherwise valid Connect token with the given
// secret, issuer and expiry, to stand for a token this server did not mint.
func forgeConnectVariant(secret []byte, iss string, exp time.Time) string {
	enc := base64.RawURLEncoding
	hdr, _ := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	body, _ := json.Marshal(map[string]any{"iss": iss, "sub": "dan", "groups": []string{},
		"aud": []string{auth.ConnectResource}, "iat": time.Now().Add(-time.Hour).Unix(), "exp": exp.Unix()})
	in := enc.EncodeToString(hdr) + "." + enc.EncodeToString(body)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(in))
	return in + "." + enc.EncodeToString(mac.Sum(nil))
}

// Condition C3: a Connect-audience token this server did not mint, or that has
// expired, is an authentication failure on the Connect host (401 with the exact
// metadata hint), not an audience refusal (403), and never reaches a handler.
func TestConnectForeignTokenIsUnauthorizedWithHint(t *testing.T) {
	h := newConnectHarness(t, true, nil, false)
	const want = `Bearer resource_metadata="https://connect.mctl.ai/.well-known/oauth-protected-resource/mcp"`
	cases := map[string]string{
		"bad signature": forgeConnectVariant([]byte("another-secret"), connectTestBase, time.Now().Add(time.Hour)),
		"wrong issuer":  forgeConnectVariant(connectTestSecret, "https://elsewhere.example", time.Now().Add(time.Hour)),
		"expired":       forgeConnectVariant(connectTestSecret, connectTestBase, time.Now().Add(-time.Minute)),
	}
	for name, tok := range cases {
		for _, p := range []string{"/mcp", "/api/v1/collab/x"} {
			rec := h.do(auth.ConnectHost, "POST", p, tok)
			if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != want {
				t.Errorf("%s on %s = %d %q, want 401 %q", name, p, rec.Code, rec.Header().Get("WWW-Authenticate"), want)
			}
		}
	}
	if h.connect != 0 || h.collab != 0 || h.mainHits != 0 {
		t.Fatalf("a foreign token reached a handler: connect=%d collab=%d main=%d", h.connect, h.collab, h.mainHits)
	}
	// Control: the same shape signed correctly is admitted, so the refusals above are not a harness artefact.
	if rec := h.do(auth.ConnectHost, "POST", "/mcp", forgeConnectVariant(connectTestSecret, connectTestBase, time.Now().Add(time.Hour))); rec.Code != http.StatusOK {
		t.Fatalf("a valid connect token = %d", rec.Code)
	}
}
