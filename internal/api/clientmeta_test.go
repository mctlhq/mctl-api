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
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/httprate"
	"github.com/mctlhq/mctl-api/internal/audit"
)

func TestParseTrustedProxyCIDRs(t *testing.T) {
	nets, err := ParseTrustedProxyCIDRs("10.42.4.181, 10.42.5.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if len(nets) != 2 {
		t.Fatalf("len=%d", len(nets))
	}
	if !nets[0].Contains(mustIP("10.42.4.181")) || nets[0].Contains(mustIP("10.42.4.182")) {
		t.Fatalf("bare IP should be /32: %s", nets[0])
	}
	if !nets[1].Contains(mustIP("10.42.5.93")) {
		t.Fatalf("cidr should contain 10.42.5.93")
	}
}

func TestClientIP_IgnoresSpoofedXFF(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/audit", nil)
	req.RemoteAddr = "10.0.0.9:1234"
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	if got := clientIP(req, ProxyTrust{}); got != "10.0.0.9" {
		t.Fatalf("untrusted XFF leaked: got %q", got)
	}
}

func TestClientIP_TrustsXFFFromTraefik(t *testing.T) {
	trusted, err := ParseTrustedProxyCIDRs("10.42.4.181/32,10.42.6.242/32")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/audit", nil)
	req.RemoteAddr = "10.42.4.181:443"
	req.Header.Set("X-Forwarded-For", "6.6.6.6, 203.0.113.9")
	if got := clientIP(req, ProxyTrust{CIDRs: trusted}); got != "203.0.113.9" {
		t.Fatalf("got %q, want client 203.0.113.9 (rightmost, ignoring spoofed leftmost)", got)
	}
}

func TestClientIP_RejectsGarbageXFF(t *testing.T) {
	trusted, err := ParseTrustedProxyCIDRs("10.42.4.181/32")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.42.4.181:443"
	req.Header.Set("X-Forwarded-For", "not-an-ip")
	if got := clientIP(req, ProxyTrust{CIDRs: trusted}); got != "10.42.4.181" {
		t.Fatalf("got %q, want RemoteAddr", got)
	}
}

// An edge range that a proxy range also holds is still the edge: the address
// the edge named is the client, not something further left.
func TestClientIP_EdgeInsideProxyRanges(t *testing.T) {
	trusted, err := ParseTrustedProxyCIDRs("10.0.0.9,198.18.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	edge, err := ParseTrustedProxyCIDRs("198.18.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.0.0.9:443"
	req.Header.Set("X-Forwarded-For", "6.6.6.6, 198.18.0.7")
	req.Header.Set("Cf-Connecting-Ip", "198.51.100.7")
	trust := ProxyTrust{CIDRs: trusted, Edge: edge}
	if got := clientIP(req, trust); got != "198.51.100.7" {
		t.Errorf("got %q, want the client the edge named", got)
	}
	req.Header.Del("Cf-Connecting-Ip")
	if got := clientIP(req, trust); got != "198.18.0.7" {
		t.Errorf("without the edge header got %q, want the edge address", got)
	}
}

// An entry that is not an address ends the walk: what is left of it is the
// caller's to write.
func TestClientIP_StopsAtUnparseableEntry(t *testing.T) {
	trusted, err := ParseTrustedProxyCIDRs("10.0.0.9,10.0.0.10")
	if err != nil {
		t.Fatal(err)
	}
	for _, xff := range []string{"6.6.6.6, unknown", "6.6.6.6, 203.0.113.9:5555", "6.6.6.6,", "6.6.6.6, unknown, 10.0.0.10"} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "10.0.0.9:443"
		req.Header.Set("X-Forwarded-For", xff)
		if got := clientIP(req, ProxyTrust{CIDRs: trusted}); got != "10.0.0.9" {
			t.Errorf("%q: got %q, want the peer", xff, got)
		}
	}
}

func TestClientIP_ZonedPeerIsStillTheTrustedProxy(t *testing.T) {
	nets, err := ParseTrustedProxyCIDRs("fe80::/10")
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "[fe80::9%eth0]:443"
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	if got := clientIP(r, ProxyTrust{CIDRs: nets}); got != "203.0.113.7" {
		t.Fatalf("clientIP = %q, want 203.0.113.7", got)
	}
}

func TestLogAudit_RecordsIPAndUA(t *testing.T) {
	logger := audit.NewLogger()
	trusted, err := ParseTrustedProxyCIDRs("10.42.4.181/32")
	if err != nil {
		t.Fatal(err)
	}
	h := &Handlers{opts: Options{AuditLog: logger, TrustedProxyCIDRs: trusted}}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/operations/x/execute", nil)
	req.RemoteAddr = "10.42.4.181:443"
	req.Header.Set("X-Forwarded-For", "198.51.100.20")
	req.Header.Set("User-Agent", "soc-test/1.0")
	clientMetaMiddleware(ProxyTrust{CIDRs: trusted})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.logAudit(r, audit.Entry{UserID: "alice", Operation: "deploy-service", Status: "submitted"})
	})).ServeHTTP(httptest.NewRecorder(), req)

	entries := logger.List(1)
	if len(entries) != 1 {
		t.Fatalf("entries=%d", len(entries))
	}
	if entries[0].ClientIP != "198.51.100.20" {
		t.Fatalf("ClientIP=%q", entries[0].ClientIP)
	}
	if entries[0].UserAgent != "soc-test/1.0" {
		t.Fatalf("UserAgent=%q", entries[0].UserAgent)
	}
}

func TestTruncateUA(t *testing.T) {
	long := strings.Repeat("a", maxUserAgentLen+20)
	if got := truncateUA(long); len(got) != maxUserAgentLen {
		t.Fatalf("len=%d", len(got))
	}
	// Multi-byte tail must not be split mid-rune.
	mb := strings.Repeat("a", maxUserAgentLen-1) + "é"
	got := truncateUA(mb)
	if !utf8.ValidString(got) {
		t.Fatalf("truncated UA is invalid UTF-8: %q", got)
	}
}

func mustIP(s string) net.IP {
	ip := net.ParseIP(s)
	if ip == nil {
		panic("invalid IP " + s)
	}
	return ip
}

// buildLimitedRouter mirrors the real wiring: clientMetaMiddleware resolves the
// IP, then a per-IP rate limit keys off it. Used to prove the limit cannot be
// escaped by varying X-Forwarded-For.
func buildLimitedRouter(trusted []*net.IPNet, limit int) http.Handler {
	r := chi.NewRouter()
	r.Use(clientMetaMiddleware(ProxyTrust{CIDRs: trusted}))
	r.Use(httprate.Limit(limit, time.Minute, httprate.WithKeyFuncs(keyByTrustedIP)))
	r.Get("/probe", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	return r
}

// A client behind no trusted proxy must not be able to mint a fresh rate-limit
// bucket per request by rotating X-Forwarded-For. This is the regression test
// for httprate.KeyByRealIP: with that key func (plus chi middleware.RealIP)
// every request below lands in its own bucket and none of them 429s.
func TestRateLimit_SpoofedXFFCannotEscapeBucket(t *testing.T) {
	h := buildLimitedRouter(nil, 2)
	codes := make([]int, 0, 4)
	for i := 0; i < 4; i++ {
		req := httptest.NewRequest(http.MethodGet, "/probe", nil)
		req.RemoteAddr = "203.0.113.7:5555"
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("1.2.3.%d", i))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		codes = append(codes, w.Code)
	}
	if codes[0] != http.StatusOK || codes[1] != http.StatusOK {
		t.Fatalf("first two requests should pass, got %v", codes)
	}
	if codes[2] != http.StatusTooManyRequests || codes[3] != http.StatusTooManyRequests {
		t.Fatalf("rotating X-Forwarded-For escaped the rate limit: got %v", codes)
	}
}

// The mirror case: two genuinely different clients arriving through a trusted
// proxy must get separate buckets, so the fix does not over-throttle.
func TestRateLimit_TrustedProxySeparatesClients(t *testing.T) {
	trusted, err := ParseTrustedProxyCIDRs("10.42.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	h := buildLimitedRouter(trusted, 1)
	get := func(xff string) int {
		req := httptest.NewRequest(http.MethodGet, "/probe", nil)
		req.RemoteAddr = "10.42.4.181:443"
		req.Header.Set("X-Forwarded-For", xff)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}
	if c := get("198.51.100.1"); c != http.StatusOK {
		t.Fatalf("client A first request: got %d", c)
	}
	if c := get("198.51.100.2"); c != http.StatusOK {
		t.Fatalf("client B must have its own bucket: got %d", c)
	}
	if c := get("198.51.100.1"); c != http.StatusTooManyRequests {
		t.Fatalf("client A second request should be limited: got %d", c)
	}
}

// Without clientMetaMiddleware in the chain the key falls back to the transport
// peer, not "" — otherwise every such request would share one bucket.
func TestKeyByTrustedIP_FallsBackToPeer(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/probe", nil)
	req.RemoteAddr = "192.0.2.44:9999"
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	got, err := keyByTrustedIP(req)
	if err != nil {
		t.Fatal(err)
	}
	if got != "192.0.2.44" {
		t.Fatalf("fallback should be the transport peer, got %q", got)
	}
}

// A DNS answer names no interface, so a link-local address is not the named
// ingress, neither as the peer nor as a forwarded entry.
func TestClientIP_LinkLocalIsNotTrustedByName(t *testing.T) {
	hosts := newProxyHosts(context.Background(), "ingress.ns.svc.cluster.local",
		func(context.Context, string, string) ([]net.IP, error) {
			return []net.IP{mustIP("fe80::9"), mustIP("10.0.0.9")}, nil
		}, time.Now)
	for _, c := range []struct{ peer, xff, want string }{
		{"[fe80::9%eth1]:443", "203.0.113.9", "fe80::9"},
		{"[fe80::9]:443", "203.0.113.9", "fe80::9"},
		{"10.0.0.9:443", "203.0.113.9, fe80::9", "fe80::9"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = c.peer
		req.Header.Set("X-Forwarded-For", c.xff)
		if got := clientIP(req, ProxyTrust{Hosts: hosts}); got != c.want {
			t.Errorf("%s %q: got %q, want %q", c.peer, c.xff, got, c.want)
		}
	}
}

// A secret pasted into a proxy setting must not reach the log.
func TestProxySettingsAreNotEchoed(t *testing.T) {
	raw := "https://user:" + "hunter2@ingress.example.test"
	for _, v := range []string{raw, raw + "/32", "10.0.0.1," + raw} {
		if _, err := ParseTrustedProxyCIDRs(v); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("error = %v", err)
		}
	}
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	newProxyHosts(context.Background(), raw, nil, time.Now)
	slog.SetDefault(prev)
	if logs.Len() == 0 || strings.Contains(logs.String(), "hunter2") {
		t.Errorf("logs = %s", logs.String())
	}
}

func TestParseTrustedProxyCIDRsMappedAddress(t *testing.T) {
	nets, err := ParseTrustedProxyCIDRs("::ffff:198.18.0.7")
	if err != nil || len(nets) != 1 || nets[0].String() != "198.18.0.7/32" {
		t.Fatalf("got %v, %v", nets, err)
	}
	for _, raw := range []string{"::ffff:198.18.0.0/24", "0:0:0:0:0:ffff:c612:7/0", "0::FFFF:198.18.0.7/32"} {
		if nets, err := ParseTrustedProxyCIDRs(raw); err == nil {
			t.Errorf("%q was read as %v", raw, nets)
		}
	}
	for _, raw := range []string{"::/0", "fd00::/8", "::ffff:198.18.0.0/120"} {
		if _, err := ParseTrustedProxyCIDRs(raw); err != nil {
			t.Errorf("%q refused: %v", raw, err)
		}
	}
}

// A token pasted into the host setting is a well-formed name.
func TestProxyHostNamesAreNotLogged(t *testing.T) {
	const raw = "svc-example.ns.svc.cluster.local"
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	up := atomic.Bool{}
	p := newProxyHosts(context.Background(), raw, func(context.Context, string, string) ([]net.IP, error) {
		if up.Load() {
			return []net.IP{net.ParseIP("10.0.0.1")}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: raw + ".", IsNotFound: true}
	}, time.Now)
	up.Store(true)
	p.refresh(context.Background())
	slog.SetDefault(prev)
	if !strings.Contains(logs.String(), "position=1") || strings.Contains(logs.String(), raw) {
		t.Errorf("logs = %s", logs.String())
	}
}

func TestParseTrustedProxyCIDRsRefusesAValueWithNothingInIt(t *testing.T) {
	for _, raw := range []string{",", " , "} {
		if _, err := ParseTrustedProxyCIDRs(raw); err == nil {
			t.Errorf("%q: no error", raw)
		}
	}
	for _, raw := range []string{"", "  "} {
		if nets, err := ParseTrustedProxyCIDRs(raw); err != nil || nets != nil {
			t.Errorf("%q: got %v, %v", raw, nets, err)
		}
	}
}

// Only a cluster Service name is ever looked up.
func TestNewProxyHostsRefusesWhatIsNoClusterServiceName(t *testing.T) {
	long := strings.Repeat("a", 64)
	for _, raw := range []string{
		"svc-example-secret", "svc-example.name", "ingress.example", "ingress", "ingress.",
		"svc.cluster.local", "ns.svc.cluster.local", "a.ns.svc.cluster.local.example", "-a.ns.svc.cluster.local", "bad name.example", "10.0.0.1", "10.0.0.0/24", "::1", "fe80::9%eth0",
		"http://ingress.example", "ingress.example:80", "-a.example", "a-.example",
		"a..example", "a.example..", ".", ",", "ингресс.example", long + ".example", "ingress.onion", "Ingress.ONION.",
		strings.Repeat("a.", 127) + "a",
	} {
		var logs bytes.Buffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
		var asked atomic.Int32
		hosts := newProxyHosts(context.Background(), raw, func(context.Context, string, string) ([]net.IP, error) {
			asked.Add(1)
			return nil, &net.DNSError{IsNotFound: true}
		}, time.Now)
		slog.SetDefault(prev)
		if hosts != nil || asked.Load() != 0 {
			t.Errorf("%q: looked up %d times", raw, asked.Load())
		}
		if !strings.Contains(logs.String(), "level=ERROR") || strings.Contains(logs.String(), "trusted proxy lookup") {
			t.Errorf("%q: logs = %s", raw, logs.String())
		}
	}
	for _, name := range []string{"traefik-headless.traefik.svc.cluster.local.", "_a.NS.SVC.Cluster.Local", "1.a.svc.cluster.local"} {
		if !isClusterServiceName(name) {
			t.Errorf("%q refused", name)
		}
	}
}
