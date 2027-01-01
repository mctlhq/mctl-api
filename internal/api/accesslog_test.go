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
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/mctlhq/mctl-api/internal/accesslog"
	"github.com/mctlhq/mctl-api/internal/auth"
	mctlmcp "github.com/mctlhq/mctl-api/internal/mcp"
	"github.com/mctlhq/mctl-api/internal/operations"
)

type logSink struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *logSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *logSink) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func (s *logSink) accessRecords(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(s.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("log line is not JSON: %q", line)
		}
		if m["log_type"] == "access" {
			out = append(out, m)
		}
	}
	return out
}

func captureLog(t *testing.T) *logSink {
	t.Helper()
	sink := &logSink{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(sink, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return sink
}

// The service token of the test router; it must never reach the log.
var accessTestBearer = "svc-" + strings.Repeat("z9", 20)

func mustCIDRs(t *testing.T, raw string) []*net.IPNet {
	t.Helper()
	nets, err := ParseTrustedProxyCIDRs(raw)
	if err != nil {
		t.Fatal(err)
	}
	return nets
}

// accessTestRouter is the real router with the real auth middleware, behind
// an ingress at 10.0.0.9 and an edge in 198.51.100.0/24.
func accessTestRouter(t *testing.T, mcpSrv *mctlmcp.Server) http.Handler {
	t.Helper()
	t.Setenv("MCTL_AGENT_SERVICE_TOKEN", accessTestBearer)
	return NewRouter(Options{
		Registry:          operations.NewRegistry(),
		AuthMiddleware:    auth.Middleware(nil, nil, nil, nil),
		MCPServer:         mcpSrv,
		TrustedProxyCIDRs: mustCIDRs(t, "10.0.0.9"),
		TrustedEdgeCIDRs:  mustCIDRs(t, "198.51.100.0/24"),
	})
}

func throughEdge(method, target, body string) *http.Request {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.RemoteAddr = "10.0.0.9:4000"
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	req.Header.Set("Cf-Connecting-Ip", "203.0.113.42")
	req.Header.Set("User-Agent", "test-client/1.0")
	req.Header.Set("Authorization", "Bearer "+accessTestBearer)
	return req
}

func wantFields(t *testing.T, rec map[string]any, want map[string]any) {
	t.Helper()
	for k, v := range want {
		if rec[k] != v {
			t.Errorf("%s = %v, want %v (record %v)", k, rec[k], v, rec)
		}
	}
}

func TestAccessLogRecordsAuthenticatedRead(t *testing.T) {
	h := accessTestRouter(t, nil)
	sink := captureLog(t)

	req := throughEdge(http.MethodGet, "/api/v1/whoami?secret=query-value-marker", "")
	req.Header.Set("X-Request-Id", "req-123")
	req.Header.Set("Cookie", "session=cookie-marker")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("whoami = %d %s", w.Code, w.Body.String())
	}

	recs := sink.accessRecords(t)
	if len(recs) != 1 {
		t.Fatalf("access records = %d, want 1: %v", len(recs), recs)
	}
	wantFields(t, recs[0], map[string]any{
		"msg": "access", "kind": "http", "listener": "api",
		"method": "GET", "route": "/api/v1/whoami", "status": float64(200),
		"user": auth.ServiceUserID, "principal_type": auth.KindService,
		"auth_method": auth.AuthMethodStaticToken, "token_kind": "static",
		"client_ip": "203.0.113.42", "user_agent": "test-client/1.0", "request_id": "req-123",
	})
	if _, ok := recs[0]["principal"]; !ok {
		t.Errorf("no principal field: %v", recs[0])
	}
	for _, leak := range []string{accessTestBearer, "query-value-marker", "cookie-marker", "Bearer"} {
		if strings.Contains(sink.String(), leak) {
			t.Errorf("log contains %q", leak)
		}
	}
}

func TestAccessLogRecordsRoutePatternNotPath(t *testing.T) {
	h := accessTestRouter(t, nil)
	sink := captureLog(t)

	h.ServeHTTP(httptest.NewRecorder(), throughEdge(http.MethodGet, "/api/v1/operations/path-value-marker", ""))

	recs := sink.accessRecords(t)
	if len(recs) != 1 {
		t.Fatalf("access records = %d, want 1", len(recs))
	}
	wantFields(t, recs[0], map[string]any{"route": "/api/v1/operations/{name}"})
	if strings.Contains(sink.String(), "path-value-marker") {
		t.Errorf("log contains a path value: %s", sink.String())
	}
}

func TestAccessLogSkipsHealthMetricsAndUnauthenticated(t *testing.T) {
	h := accessTestRouter(t, nil)
	sink := captureLog(t)

	for _, path := range []string{"/healthz", "/readyz", "/metrics"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+accessTestBearer)
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	bad := throughEdge(http.MethodGet, "/api/v1/whoami", "")
	bad.Header.Del("Authorization")
	h.ServeHTTP(httptest.NewRecorder(), bad)

	if recs := sink.accessRecords(t); len(recs) != 0 {
		t.Fatalf("access records = %v, want none", recs)
	}
}

func TestAccessLogSubjectAndRefusal(t *testing.T) {
	sink := captureLog(t)
	caller := auth.NewSurfaceUser("telegram")
	human := auth.NewRelayedUser("linked-human", nil, caller)

	substitute := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(auth.WithUser(r.Context(), human)))
		})
	}
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	serve := func(h http.Handler) {
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		h.ServeHTTP(httptest.NewRecorder(), req.WithContext(auth.WithUser(req.Context(), caller)))
	}
	serve(accessLog(listenerAPI)(substitute(accessLogSubject(ok))))
	serve(accessLog(listenerAPI)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})))
	func() {
		defer func() { _ = recover() }()
		serve(accessLog(listenerAPI)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") })))
	}()

	func() {
		defer func() { _ = recover() }()
		serve(accessLog(listenerAPI)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			panic("boom after the status was sent")
		})))
	}()

	recs := sink.accessRecords(t)
	if len(recs) != 4 {
		t.Fatalf("access records = %d, want 4", len(recs))
	}
	wantFields(t, recs[0], map[string]any{"user": "surface:telegram", "on_behalf_of_user": "linked-human", "status": float64(204)})
	wantFields(t, recs[1], map[string]any{"status": float64(403), "on_behalf_of_user": nil})
	wantFields(t, recs[2], map[string]any{"status": float64(500), "panic": true})
	wantFields(t, recs[3], map[string]any{"status": float64(200), "panic": true})
}

// The whole path of an MCP read: the tool call, and the loopback REST request
// it makes, both name the outer client.
func TestAccessLogRecordsMCPToolCall(t *testing.T) {
	var h http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	t.Cleanup(srv.Close)
	h = accessTestRouter(t, mctlmcp.NewServer(srv.URL, ""))
	sink := captureLog(t)

	req := throughEdge(http.MethodPost, "/mcp",
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mctl_whoami","arguments":{"ignored":"argument-marker"}}}`)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("X-Request-Id", "outer-req")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"isError":true`) {
		t.Fatalf("tools/call = %d %s", w.Code, w.Body.String())
	}

	byKey := map[string]map[string]any{}
	for _, r := range sink.accessRecords(t) {
		key := r["kind"].(string)
		if route, ok := r["route"].(string); ok {
			key += " " + route
		}
		byKey[key] = r
	}
	if len(byKey) != 3 {
		t.Fatalf("access records = %v, want tool call, POST /mcp and the loopback read", byKey)
	}
	client := map[string]any{"client_ip": "203.0.113.42", "user_agent": "test-client/1.0", "request_id": "outer-req", "user": auth.ServiceUserID}
	for _, key := range []string{"mcp_tool", "http /mcp", "http /api/v1/whoami"} {
		if byKey[key] == nil {
			t.Fatalf("no record %q in %v", key, byKey)
		}
		wantFields(t, byKey[key], client)
	}
	wantFields(t, byKey["mcp_tool"], map[string]any{"tool": "mctl_whoami", "status": "ok", "auth_method": auth.AuthMethodStaticToken})
	wantFields(t, byKey["http /api/v1/whoami"], map[string]any{"loopback": true})
	for _, leak := range []string{accessTestBearer, "argument-marker"} {
		if strings.Contains(sink.String(), leak) {
			t.Errorf("log contains %q", leak)
		}
	}
}

func TestClientIPBelievesOnlyTheHopThatWroteTheHeader(t *testing.T) {
	trust := ProxyTrust{CIDRs: mustCIDRs(t, "10.0.0.9"), Edge: mustCIDRs(t, "198.51.100.0/24")}
	cases := []struct {
		name, peer, xff string
		cf              []string
		want            string
	}{
		{"through edge", "10.0.0.9", "198.51.100.7", []string{"203.0.113.42"}, "203.0.113.42"},
		{"bypassing edge", "10.0.0.9", "192.0.2.5", []string{"203.0.113.42"}, "192.0.2.5"},
		{"client-written left of XFF", "10.0.0.9", "198.51.100.7, 192.0.2.5", []string{"203.0.113.42"}, "192.0.2.5"},
		{"peer is not the proxy", "192.0.2.6", "198.51.100.7", []string{"203.0.113.42"}, "192.0.2.6"},
		{"two header values", "10.0.0.9", "198.51.100.7", []string{"203.0.113.42", "203.0.113.43"}, "198.51.100.7"},
		{"header is not an address", "10.0.0.9", "198.51.100.7", []string{"nonsense"}, "198.51.100.7"},
		{"no header", "10.0.0.9", "198.51.100.7", nil, "198.51.100.7"},
		{"no XFF", "10.0.0.9", "", []string{"203.0.113.42"}, "10.0.0.9"},
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = c.peer + ":1000"
		if c.xff != "" {
			req.Header.Set("X-Forwarded-For", c.xff)
		}
		for _, v := range c.cf {
			req.Header.Add("Cf-Connecting-Ip", v)
		}
		if got := clientIP(req, trust); got != c.want {
			t.Errorf("%s: clientIP = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestClientMetaIgnoresForgedLoopbackHeaders(t *testing.T) {
	real := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/x", nil)
	real = real.WithContext(accesslog.WithClientMeta(real.Context(), ClientMeta{IP: "203.0.113.42", RequestID: "outer"}))
	accesslog.ForwardLoopback(real)

	run := func(remote string, mutate func(http.Header)) ClientMeta {
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.RemoteAddr = remote
		req.Header = real.Header.Clone()
		if mutate != nil {
			mutate(req.Header)
		}
		var got ClientMeta
		clientMetaMiddleware(ProxyTrust{})(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			got, _ = ClientMetaFromContext(r.Context())
		})).ServeHTTP(httptest.NewRecorder(), req)
		return got
	}

	if got := run("127.0.0.1:5", nil); got.IP != "203.0.113.42" || got.RequestID != "outer" || !got.Loopback {
		t.Errorf("loopback call = %+v", got)
	}
	if got := run("192.0.2.6:5", nil); got.IP != "192.0.2.6" || got.Loopback {
		t.Errorf("same headers from another peer = %+v", got)
	}
	if got := run("127.0.0.1:5", func(h http.Header) { h.Set("X-Mctl-Loopback-Secret", "guess") }); got.IP != "127.0.0.1" || got.Loopback {
		t.Errorf("wrong secret = %+v", got)
	}

	remote := httptest.NewRequest(http.MethodGet, "https://api.example.test/x", nil)
	remote = remote.WithContext(real.Context())
	accesslog.ForwardLoopback(remote)
	if len(remote.Header) != 0 {
		t.Errorf("a non-loopback request was stamped: %v", remote.Header)
	}
}

func TestClientMetaBoundsTheRequestID(t *testing.T) {
	for in, want := range map[string]string{
		"host/abc-000001":        "host/abc-000001",
		"free text":              "invalid",
		strings.Repeat("a", 129): "invalid",
	} {
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Header.Set("X-Request-Id", in)
		var got ClientMeta
		middleware.RequestID(clientMetaMiddleware(ProxyTrust{})(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			got, _ = ClientMetaFromContext(r.Context())
		}))).ServeHTTP(httptest.NewRecorder(), req)
		if got.RequestID != want {
			t.Errorf("request id for %q = %q, want %q", in, got.RequestID, want)
		}
	}
}

// The user agent and the request id are the caller's own text: a token
// repeated in either must not reach the access log or an audit record.
func TestClientMetaNeverRepeatsTheCredential(t *testing.T) {
	bearer := accessTestBearer
	for name, value := range map[string]string{
		"alone":               bearer,
		"inside":              "client/1.0 " + bearer,
		"past the truncation": strings.Repeat("a", maxUserAgentLen-4) + bearer,
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/x", nil)
			req.Header.Set("Authorization", "Bearer "+bearer)
			req.Header.Set("User-Agent", value)
			req.Header.Set("X-Request-Id", value)
			var got ClientMeta
			middleware.RequestID(clientMetaMiddleware(ProxyTrust{})(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				got, _ = ClientMetaFromContext(r.Context())
			}))).ServeHTTP(httptest.NewRecorder(), req)
			if got.UserAgent != "redacted" || got.RequestID != "redacted" {
				t.Errorf("user agent = %q, request id = %q, want both redacted", got.UserAgent, got.RequestID)
			}
		})
	}
}

// A credential the request did not authenticate with is just as secret. The
// values are built here so that no scanner reads them as real ones.
func TestClientMetaRedactsCredentialShapes(t *testing.T) {
	for name, c := range map[string]struct{ in, want string }{
		"github token":         {"ghp_" + strings.Repeat("A", 36), "redacted"},
		"jwt":                  {"eyJ" + "hbGci.eyJ" + "zdWIi.c2ln", "redacted"},
		"agent run token":      {"run/art_" + strings.Repeat("b", 43), "redacted"},
		"token after a letter": {"xart_" + strings.Repeat("b", 43), "redacted"},
		"token after _":        {"run_art_" + strings.Repeat("b", 43), "redacted"},
		"part of a token":      {"run/art_" + strings.Repeat("b", 24), "redacted"},
		"ordinary text":        {"smart_client-with-a-long-name/1.0", "smart_client-with-a-long-name/1.0"},
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/x", nil)
			req.Header.Set("Authorization", "Bearer "+accessTestBearer)
			req.Header.Set("User-Agent", c.in)
			req.Header.Set("X-Request-Id", c.in)
			var got ClientMeta
			middleware.RequestID(clientMetaMiddleware(ProxyTrust{})(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				got, _ = ClientMetaFromContext(r.Context())
			}))).ServeHTTP(httptest.NewRecorder(), req)
			if got.UserAgent != c.want || got.RequestID != c.want {
				t.Errorf("user agent = %q, request id = %q, want %q", got.UserAgent, got.RequestID, c.want)
			}
		})
	}
}

// A lookup that hangs must not hold back the others until their answers
// expire.
func TestProxyHostsLooksUpSideBySide(t *testing.T) {
	healthy := make(chan struct{})
	var once sync.Once
	var held atomic.Bool
	p := newProxyHosts(context.Background(), "slow.example.test,ingress.example.test",
		func(ctx context.Context, _, host string) ([]net.IP, error) {
			if host == "ingress.example.test." {
				once.Do(func() { close(healthy) })
				return []net.IP{net.ParseIP("10.0.0.1")}, nil
			}
			select {
			case <-healthy:
				return nil, nil
			case <-ctx.Done():
				held.Store(true)
				return nil, ctx.Err()
			}
		}, time.Now)
	if held.Load() || !p.Contains(net.ParseIP("10.0.0.1")) {
		t.Fatal("a hanging lookup held back the healthy one")
	}
}

// A failed lookup is not reported as a name without addresses.
func TestProxyHostsAfterAFailedLookup(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		want bool
	}{
		"failed":    {context.DeadlineExceeded, false},
		"not found": {&net.DNSError{Err: "no such host", IsNotFound: true}, true},
	} {
		p := newProxyHosts(context.Background(), "ingress.example.test",
			func(context.Context, string, string) ([]net.IP, error) { return nil, c.err }, time.Now)
		if got := p.answeredEmpty("ingress.example.test."); got != c.want {
			t.Errorf("%s: answeredEmpty = %v, want %v", name, got, c.want)
		}
	}
}

// One lost lookup must not drop the ingress: the same refresh asks again.
// Unconfirmed covers every way the addresses of a name can be unknown.
func TestProxyHostsUnconfirmed(t *testing.T) {
	now := time.Now()
	var v4, v6 error
	empty := false
	p := newProxyHosts(context.Background(), "ingress.example.test",
		func(_ context.Context, network, _ string) ([]net.IP, error) {
			if network == "ip6" {
				return nil, v6
			}
			if empty {
				return nil, nil
			}
			return []net.IP{net.ParseIP("10.0.0.9")}, v4
		}, func() time.Time { return now })
	check := func(step string, want bool) {
		t.Helper()
		if got := p.Unconfirmed(); got != want {
			t.Errorf("%s: Unconfirmed() = %v, want %v", step, got, want)
		}
	}
	check("resolved", false)
	v4 = context.DeadlineExceeded
	p.refresh(context.Background())
	check("ip4 lookup failed", true)
	v4, v6 = nil, context.DeadlineExceeded
	p.refresh(context.Background())
	check("ip6 lookup failed", true)
	v6 = nil
	p.refresh(context.Background())
	check("recovered", false)
	now = now.Add(proxyHostsMaxAge + time.Second)
	check("no refresh completed", true)
	empty = true
	p.refresh(context.Background())
	check("name without an address", true)
	if (*ProxyHosts)(nil).Unconfirmed() {
		t.Error("no names: Unconfirmed() = true, want false")
	}
}

func TestProxyHostsAsksAgainAfterOneFailure(t *testing.T) {
	var mu sync.Mutex
	calls := map[string]int{}
	p := newProxyHosts(context.Background(), "ingress.example.test",
		func(_ context.Context, network, _ string) ([]net.IP, error) {
			mu.Lock()
			defer mu.Unlock()
			if calls[network]++; calls[network] == 1 {
				return nil, context.DeadlineExceeded
			}
			return []net.IP{net.ParseIP("10.0.0.1")}, nil
		}, time.Now)
	if !p.Contains(net.ParseIP("10.0.0.1")) {
		t.Fatal("one failed lookup dropped the ingress")
	}
}

// A name looked up through the search list can answer "not found" when the
// real candidate only failed, so every lookup is rooted.
func TestProxyHostsLooksUpRootedNames(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]bool{}
	newProxyHosts(context.Background(), "ingress.ns, ingress.example.test.",
		func(_ context.Context, _, host string) ([]net.IP, error) {
			mu.Lock()
			defer mu.Unlock()
			seen[host] = true
			return nil, nil
		}, time.Now)
	want := map[string]bool{"ingress.ns.": true, "ingress.example.test.": true}
	if !reflect.DeepEqual(seen, want) {
		t.Errorf("looked up %v, want %v", seen, want)
	}
}

func TestProxyHosts(t *testing.T) {
	now := time.Unix(1000, 0)
	answer, failure := []net.IP{net.ParseIP("10.0.0.1")}, error(nil)
	answer6, failure6 := []net.IP{net.ParseIP("fd00::1")}, error(nil)
	p := newProxyHosts(context.Background(), "ingress.example.test",
		func(_ context.Context, network, _ string) ([]net.IP, error) {
			if network == "ip6" {
				return answer6, failure6
			}
			return answer, failure
		},
		func() time.Time { return now })
	trusted := func(ip string) bool { return p.Contains(net.ParseIP(ip)) }

	if !trusted("10.0.0.1") || trusted("10.0.0.2") {
		t.Fatal("first answer is not the trusted set")
	}
	answer = []net.IP{net.ParseIP("10.0.0.2")}
	p.refresh(context.Background())
	if trusted("10.0.0.1") || !trusted("10.0.0.2") {
		t.Fatal("a replaced pod address is still trusted, or the new one is not")
	}
	// One family failing drops its addresses and leaves the other's.
	answer6, failure6 = nil, &net.DNSError{Err: "server misbehaving", IsTemporary: true}
	p.refresh(context.Background())
	if trusted("fd00::1") || !trusted("10.0.0.2") {
		t.Fatal("a failed AAAA lookup kept its addresses, or dropped the IPv4 ones")
	}
	// "Not found" says the name has none.
	answer6, failure6 = []net.IP{net.ParseIP("fd00::1")}, nil
	p.refresh(context.Background())
	failure6 = &net.DNSError{Err: "no such host", IsNotFound: true}
	p.refresh(context.Background())
	if trusted("fd00::1") || !trusted("10.0.0.2") {
		t.Fatal("a not-found AAAA answer kept the old address")
	}
	failure6 = nil
	// A timed out lookup confirms nothing: the address may be another pod's
	// by now.
	failure = context.DeadlineExceeded
	p.refresh(context.Background())
	if trusted("10.0.0.2") {
		t.Fatal("an address is trusted after the lookup that should confirm it failed")
	}
	failure = nil
	p.refresh(context.Background())
	if !trusted("10.0.0.2") {
		t.Fatal("a recovered lookup did not restore the address")
	}
	// An answer does not live for ever when nothing refreshes it.
	now = now.Add(proxyHostsMaxAge)
	if !trusted("10.0.0.2") {
		t.Fatal("an answer expired early")
	}
	now = now.Add(time.Second)
	if trusted("10.0.0.2") {
		t.Fatal("an expired answer is still trusted")
	}

	none := NewProxyHosts(context.Background(), " ")
	if none.Contains(net.ParseIP("10.0.0.1")) {
		t.Fatal("no names must trust nothing")
	}
}

// A surface relay through the real router: the record names the surface that
// called and the human it acted for.
func TestAccessLogNamesTheRelayedHuman(t *testing.T) {
	e := newSIDEnv(t)
	if code, body := e.redeem("telegram", e.challenge("alice", "telegram"), "4242"); code != http.StatusCreated {
		t.Fatalf("redeem = %d %v", code, body)
	}
	sink := captureLog(t)
	e.do("telegram", http.MethodGet, "/api/v1/work-items/wi-absent/events", nil, SurfaceActorHeader, "4242")

	recs := sink.accessRecords(t)
	if len(recs) != 1 {
		t.Fatalf("access records = %d, want 1: %v", len(recs), recs)
	}
	wantFields(t, recs[0], map[string]any{"user": "surface:telegram", "on_behalf_of_user": "alice",
		"route": "/api/v1/work-items/{id}/events"})
}

func TestAccessLogNamesTheListener(t *testing.T) {
	h := newConnectHarness(t, true, nil, true)
	sink := captureLog(t)
	h.do(auth.ConnectHost, http.MethodPost, "/mcp", "connect")
	h.do(basketHost, http.MethodPost, "/mcp", "glovo")
	if h.connect != 1 || h.basket != 1 {
		t.Fatalf("connect=%d basket=%d", h.connect, h.basket)
	}

	recs := sink.accessRecords(t)
	if len(recs) != 2 {
		t.Fatalf("access records = %d, want 2: %v", len(recs), recs)
	}
	wantFields(t, recs[0], map[string]any{"listener": "connect", "route": "/mcp", "user": "dan"})
	wantFields(t, recs[1], map[string]any{"listener": "glovo_basket", "route": "/mcp", "user": "dan"})
}
