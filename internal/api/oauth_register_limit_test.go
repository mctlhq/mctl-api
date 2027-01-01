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
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/mctlhq/mctl-api/internal/auth/clientstore"
	"github.com/mctlhq/mctl-api/internal/auth/clientstore/clientstoretest"
)

func cliRegistration(port int) string {
	return fmt.Sprintf(`{"client_name":"cli","redirect_uris":["http://127.0.0.1:%d/callback"]}`, port)
}

// registerDirect calls the handler behind the client address middleware but
// without the route's 30/min limiter, which would answer first.
func registerDirect(h *Handlers, trusted []*net.IPNet, remote, xff, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(body))
	req.RemoteAddr = net.JoinHostPort(remote, "1234")
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	rec := httptest.NewRecorder()
	clientMetaMiddleware(ProxyTrust{CIDRs: trusted})(http.HandlerFunc(h.handleOAuthRegister)).ServeHTTP(rec, req)
	return rec
}

func newLimitedHandlers(store clientstore.Store) *Handlers {
	o := newPortalOAuth(nil)
	o.ClientStore = store
	return &Handlers{opts: Options{OAuthServer: o}, newClients: newRegistrationLimiter()}
}

// One address may create newClientsPerHour clients. After that a new client
// is refused and not stored, a client that is already stored still gets its
// id back, and another address is unaffected.
func TestOAuthRegister_NewClientsPerHour(t *testing.T) {
	trusted, err := ParseTrustedProxyCIDRs("10.0.0.1/32")
	if err != nil {
		t.Fatal(err)
	}
	store := clientstoretest.New()
	h := newLimitedHandlers(store)
	const caller, other = "198.51.100.7", "198.51.100.8"

	for i := range newClientsPerHour {
		if rec := registerDirect(h, trusted, "10.0.0.1", caller, cliRegistration(20000+i)); rec.Code != http.StatusCreated {
			t.Fatalf("new client %d: status = %d, want 201", i+1, rec.Code)
		}
	}
	before := testutil.ToFloat64(oauthClientRegistrations.WithLabelValues("rate_limited"))
	rec := registerDirect(h, trusted, "10.0.0.1", caller, cliRegistration(30000))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("client over the limit: status = %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("429 headers = %v, want Retry-After and no-store", rec.Header())
	}
	var body map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil || body["error"] != "too_many_requests" {
		t.Errorf("429 body = %v (%v)", body, err)
	}
	if got := testutil.ToFloat64(oauthClientRegistrations.WithLabelValues("rate_limited")) - before; got != 1 {
		t.Errorf("rate_limited counter delta = %v, want 1", got)
	}
	if store.Len() != newClientsPerHour {
		t.Errorf("stored clients = %d, want %d", store.Len(), newClientsPerHour)
	}

	if rec := registerDirect(h, trusted, "10.0.0.1", caller, cliRegistration(20000)); rec.Code != http.StatusCreated {
		t.Errorf("repeat of a stored client over the limit: status = %d, want 201", rec.Code)
	}
	if rec := registerDirect(h, trusted, "10.0.0.1", other, cliRegistration(30000)); rec.Code != http.StatusCreated {
		t.Errorf("another address: status = %d, want 201", rec.Code)
	}
}

// Behind the real chain (edge, then an ingress followed by name) both the
// hourly and the per-minute limit count the client the edge saw, and nothing
// the client writes into X-Forwarded-For or Cf-Connecting-Ip moves it to
// another bucket.
func TestOAuthRegister_LimitsKeyOnTheClientBehindTheProxyChain(t *testing.T) {
	var failure error
	hosts := newProxyHosts(context.Background(), "ingress.ns.svc.cluster.local",
		func(_ context.Context, network, _ string) ([]net.IP, error) {
			if network == "ip6" {
				return nil, nil
			}
			return []net.IP{net.ParseIP("10.0.0.9")}, failure
		}, time.Now)
	edge, err := ParseTrustedProxyCIDRs("198.18.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	trust := ProxyTrust{Hosts: hosts, Edge: edge}
	// do sends one request through the edge: the client's own X-Forwarded-For
	// entries come first and the ingress appends the edge address.
	do := func(h http.Handler, client, forged, body string) int {
		req := httptest.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(body))
		req.RemoteAddr = "10.0.0.9:1234"
		req.Header.Set("X-Forwarded-For", forged+"198.18.0.7")
		req.Header.Set("Cf-Connecting-Ip", client)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	const caller, other = "198.51.100.7", "198.51.100.8"

	t.Run("new clients per hour", func(t *testing.T) {
		store := clientstoretest.New()
		h := clientMetaMiddleware(trust)(http.HandlerFunc(newLimitedHandlers(store).handleOAuthRegister))
		for i := range newClientsPerHour {
			forged := fmt.Sprintf("203.0.113.%d, ", i)
			if code := do(h, caller, forged, cliRegistration(20000+i)); code != http.StatusCreated {
				t.Fatalf("new client %d: status = %d, want 201", i+1, code)
			}
		}
		if code := do(h, caller, "203.0.113.200, ", cliRegistration(30000)); code != http.StatusTooManyRequests {
			t.Errorf("over the limit with a forged header: status = %d, want 429", code)
		}
		if code := do(h, other, "", cliRegistration(30001)); code != http.StatusCreated {
			t.Errorf("another client behind the same proxy and edge: status = %d, want 201", code)
		}

		// A request that did not pass the edge cannot name its address.
		req := httptest.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(cliRegistration(30002)))
		req.RemoteAddr = "10.0.0.9:1234"
		req.Header.Set("X-Forwarded-For", other+", "+caller)
		req.Header.Set("Cf-Connecting-Ip", other)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusTooManyRequests {
			t.Errorf("bypassing the edge: status = %d, want 429", rec.Code)
		}
	})

	t.Run("route limit", func(t *testing.T) {
		o := newPortalOAuth(nil)
		o.ClientStore = clientstoretest.New()
		router := NewRouter(Options{OAuthServer: o, TrustedProxyHosts: hosts, TrustedEdgeCIDRs: edge})
		for i := range 30 {
			if code := do(router, caller, fmt.Sprintf("203.0.113.%d, ", i), portalRegistration); code != http.StatusCreated {
				t.Fatalf("request %d: status = %d, want 201", i+1, code)
			}
		}
		if code := do(router, caller, "203.0.113.200, ", portalRegistration); code != http.StatusTooManyRequests {
			t.Errorf("over the limit with a forged header: status = %d, want 429", code)
		}
		if code := do(router, other, "", portalRegistration); code != http.StatusCreated {
			t.Errorf("another client: status = %d, want 201", code)
		}
	})

	// With the name unresolved, everyone behind the ingress is one private
	// address, which has no hourly bucket of its own. They share a bounded one:
	// the hourly limit does not go away with the lookup.
	t.Run("proxy name unresolved, new clients per hour", func(t *testing.T) {
		failure = context.DeadlineExceeded
		hosts.refresh(context.Background())
		defer func() {
			failure = nil
			hosts.refresh(context.Background())
		}()
		store := clientstoretest.New()
		limited := newLimitedHandlers(store)
		limited.opts.TrustedProxyHosts = hosts
		h := clientMetaMiddleware(trust)(http.HandlerFunc(limited.handleOAuthRegister))
		for i := range newClientsPerHourUnidentified {
			if code := do(h, fmt.Sprintf("198.51.100.%d", i%200), "", cliRegistration(20000+i)); code != http.StatusCreated {
				t.Fatalf("new client %d: status = %d, want 201", i+1, code)
			}
		}
		if code := do(h, other, "", cliRegistration(30000)); code != http.StatusTooManyRequests {
			t.Errorf("over the shared limit: status = %d, want 429", code)
		}
		if code := do(h, other, "", cliRegistration(20000)); code != http.StatusCreated {
			t.Errorf("repeat of a stored client: status = %d, want 201", code)
		}
		if store.Len() != newClientsPerHourUnidentified {
			t.Errorf("stored clients = %d, want %d", store.Len(), newClientsPerHourUnidentified)
		}

		// Confirmed again, the client the edge saw has its own bucket.
		failure = nil
		hosts.refresh(context.Background())
		if code := do(h, other, "", cliRegistration(30000)); code != http.StatusCreated {
			t.Errorf("after recovery: status = %d, want 201", code)
		}
	})

	// With the name unresolved the headers are not believed: everyone behind
	// the ingress shares its route bucket, so naming a new client buys nothing.
	t.Run("proxy name unresolved", func(t *testing.T) {
		failure = context.DeadlineExceeded
		hosts.refresh(context.Background())
		o := newPortalOAuth(nil)
		o.ClientStore = clientstoretest.New()
		router := NewRouter(Options{OAuthServer: o, TrustedProxyHosts: hosts, TrustedEdgeCIDRs: edge})
		for i := range 30 {
			if code := do(router, fmt.Sprintf("198.51.100.%d", i), "", portalRegistration); code != http.StatusCreated {
				t.Fatalf("request %d: status = %d, want 201", i+1, code)
			}
		}
		if code := do(router, other, "", portalRegistration); code != http.StatusTooManyRequests {
			t.Errorf("a new Cf-Connecting-Ip through an unconfirmed proxy: status = %d, want 429", code)
		}
	})
}

// Behind a declared proxy an address that identifies no caller is an ingress
// not recognised (a failed or outdated lookup, a replaced pod, a stale range)
// or an in-cluster peer. Those registrations share one bounded bucket; with no
// proxy declared they are not counted.
func TestOAuthRegister_UnrecognisedIngressSharesABucket(t *testing.T) {
	ranges, err := ParseTrustedProxyCIDRs("10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	var failure error
	hosts := newProxyHosts(context.Background(), "ingress.ns.svc.cluster.local",
		func(_ context.Context, network, _ string) ([]net.IP, error) {
			if network == "ip6" {
				return nil, nil
			}
			return []net.IP{net.ParseIP("10.0.0.9")}, failure
		}, time.Now)
	register := func(h *Handlers, trust ProxyTrust, remote string, port int) int {
		req := httptest.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(cliRegistration(port)))
		req.RemoteAddr = net.JoinHostPort(remote, "1234")
		req.Header.Set("X-Forwarded-For", "198.51.100.7")
		rec := httptest.NewRecorder()
		clientMetaMiddleware(trust)(http.HandlerFunc(h.handleOAuthRegister)).ServeHTTP(rec, req)
		return rec.Code
	}
	check := func(name string, opts Options, remote string) {
		t.Run(name, func(t *testing.T) {
			h := newLimitedHandlers(clientstoretest.New())
			h.opts.TrustedProxyCIDRs, h.opts.TrustedProxyHosts = opts.TrustedProxyCIDRs, opts.TrustedProxyHosts
			h.opts.ProxyDeclared = opts.ProxyDeclared
			for i := range newClientsPerHourUnidentified {
				if code := register(h, opts.proxyTrust(), remote, 20000+i); code != http.StatusCreated {
					t.Fatalf("new client %d: status = %d, want 201", i+1, code)
				}
			}
			if code := register(h, opts.proxyTrust(), remote, 30000); code != http.StatusTooManyRequests {
				t.Errorf("over the shared limit: status = %d, want 429", code)
			}
		})
	}
	named := Options{TrustedProxyHosts: hosts}
	// A setting nothing could be read from still declares a proxy.
	check("unreadable setting", Options{ProxyDeclared: ProxyDeclared("10.0.0.0/99", "")}, "10.0.0.2")
	// The names are confirmed, and the request still comes from a pod that
	// replaced the ingress since the last lookup.
	check("replaced pod", named, "10.0.0.10")
	check("stale range", Options{TrustedProxyCIDRs: ranges}, "10.0.0.2")
	failure = context.DeadlineExceeded
	hosts.refresh(context.Background())
	check("failed lookup", named, "10.0.0.9")
	check("loopback proxy", named, "127.0.0.1")
}

func TestProxyDeclared(t *testing.T) {
	for _, tc := range []struct {
		cidrs, hosts string
		want         bool
	}{
		{"", "", false},
		{"  ", "", false},
		{"10.0.0.0/99", "", true},
		{"", ".", true},
		{"", "ingress.ns.svc.cluster.local", true},
	} {
		if got := ProxyDeclared(tc.cidrs, tc.hosts); got != tc.want {
			t.Errorf("ProxyDeclared(%q, %q) = %v, want %v", tc.cidrs, tc.hosts, got, tc.want)
		}
	}
}

// One name written several ways is looked up by one worker per family.
func TestNewProxyHostsLooksUpEachNameOnce(t *testing.T) {
	var mu sync.Mutex
	calls := map[string]int{}
	newProxyHosts(context.Background(), "ingress.ns.svc.cluster.local, Ingress.NS.svc.Cluster.Local.,ingress.ns.svc.cluster.local,",
		func(_ context.Context, network, host string) ([]net.IP, error) {
			mu.Lock()
			defer mu.Unlock()
			calls[network+" "+host]++
			return nil, nil
		}, time.Now)
	want := map[string]int{"ip4 ingress.ns.svc.cluster.local.": 1, "ip6 ingress.ns.svc.cluster.local.": 1}
	if !maps.Equal(calls, want) {
		t.Errorf("lookups = %v, want %v", calls, want)
	}
}

// A platform that registers the same client for each of its users, from one
// address, never runs into the hourly limit.
func TestOAuthRegister_RepeatsDoNotCountAsNew(t *testing.T) {
	h := newLimitedHandlers(clientstoretest.New())
	for i := range 3 * newClientsPerHour {
		if rec := registerDirect(h, nil, "198.51.100.7", "", portalRegistration); rec.Code != http.StatusCreated {
			t.Fatalf("repeat %d: status = %d, want 201", i+1, rec.Code)
		}
	}
}

// gatedStore holds every registration until release is closed.
type gatedStore struct {
	*clientstoretest.MemoryStore
	release chan struct{}
}

func (g gatedStore) Register(ctx context.Context, c clientstore.Client, maxClients int, admit func() bool) (clientstore.Client, error) {
	<-g.release
	return g.MemoryStore.Register(ctx, c, maxClients, admit)
}

// A client that registers once per process at the same moment spends one slot
// of the hourly limit, even when its processes leave from different addresses.
func TestOAuthRegister_ConcurrentSameClientCountsOnce(t *testing.T) {
	store := gatedStore{clientstoretest.New(), make(chan struct{})}
	h := newLimitedHandlers(store)
	const processes = 8
	addr := func(i int) string { return fmt.Sprintf("198.51.100.%d", 7+i%2) }
	codes := make(chan int, processes)
	for i := range processes {
		go func() {
			codes <- registerDirect(h, nil, addr(i), "", cliRegistration(20000)).Code
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(store.release)
	for range processes {
		if code := <-codes; code != http.StatusCreated {
			t.Errorf("concurrent registration: status = %d, want 201", code)
		}
	}
	// One of the two addresses spent one slot between them.
	created := 0
	for i := range 2 {
		for port := range newClientsPerHour {
			if registerDirect(h, nil, addr(i), "", cliRegistration(30000+1000*i+port)).Code == http.StatusCreated {
				created++
			}
		}
	}
	if want := 2*newClientsPerHour - 1; created != want {
		t.Errorf("new clients left after the burst = %d, want %d", created, want)
	}
}

// brokenStore fails one half of the store while the other still works.
type brokenStore struct {
	*clientstoretest.MemoryStore
	getErr, registerErr, commitErr error
}

func (b *brokenStore) Get(ctx context.Context, id string) (clientstore.Client, error) {
	if b.getErr != nil {
		return clientstore.Client{}, b.getErr
	}
	return b.MemoryStore.Get(ctx, id)
}

func (b *brokenStore) Register(ctx context.Context, c clientstore.Client, maxClients int, admit func() bool) (clientstore.Client, error) {
	if b.registerErr != nil {
		return clientstore.Client{}, b.registerErr
	}
	if b.commitErr != nil {
		// The write goes through to admission, then reports commitErr.
		stored, err := b.MemoryStore.Register(ctx, c, maxClients, admit)
		if err != nil {
			return stored, err
		}
		return clientstore.Client{}, b.commitErr
	}
	return b.MemoryStore.Register(ctx, c, maxClients, admit)
}

// The limit does not depend on a lookup: it holds while reads fail and writes
// succeed.
func TestOAuthRegister_LimitHoldsWhenReadsFail(t *testing.T) {
	h := newLimitedHandlers(&brokenStore{MemoryStore: clientstoretest.New(), getErr: errors.New("read down")})
	for i := range newClientsPerHour {
		if rec := registerDirect(h, nil, "198.51.100.7", "", cliRegistration(20000+i)); rec.Code != http.StatusCreated {
			t.Fatalf("new client %d: status = %d, want 201", i+1, rec.Code)
		}
	}
	if rec := registerDirect(h, nil, "198.51.100.7", "", cliRegistration(30000)); rec.Code != http.StatusTooManyRequests {
		t.Errorf("client over the limit: status = %d, want 429", rec.Code)
	}
}

// A write that fails does not use up a slot.
func TestOAuthRegister_FailedWriteDoesNotSpendLimit(t *testing.T) {
	store := &brokenStore{MemoryStore: clientstoretest.New(), registerErr: errors.New("write down")}
	h := newLimitedHandlers(store)
	for i := range newClientsPerHour + 1 {
		if rec := registerDirect(h, nil, "198.51.100.7", "", cliRegistration(20000+i)); rec.Code != http.StatusInternalServerError {
			t.Fatalf("attempt %d: status = %d, want 500", i+1, rec.Code)
		}
	}
	store.registerErr = nil
	if rec := registerDirect(h, nil, "198.51.100.7", "", cliRegistration(20000)); rec.Code != http.StatusCreated {
		t.Errorf("after the failures: status = %d, want 201", rec.Code)
	}
}

// A commit whose outcome is unknown keeps its slot: the client may exist.
func TestOAuthRegister_UnknownCommitKeepsSlot(t *testing.T) {
	store := &brokenStore{MemoryStore: clientstoretest.New(), commitErr: errors.New("connection reset")}
	h := newLimitedHandlers(store)
	for i := range newClientsPerHour {
		if rec := registerDirect(h, nil, "198.51.100.7", "", cliRegistration(20000+i)); rec.Code != http.StatusInternalServerError {
			t.Fatalf("attempt %d: status = %d, want 500", i+1, rec.Code)
		}
	}
	store.commitErr = nil
	if rec := registerDirect(h, nil, "198.51.100.7", "", cliRegistration(30000)); rec.Code != http.StatusTooManyRequests {
		t.Errorf("client over the limit: status = %d, want 429", rec.Code)
	}
}

// A new client from an address with no slot left is refused without a write.
func TestOAuthRegister_OverLimitDoesNotWrite(t *testing.T) {
	store := clientstoretest.New()
	h := newLimitedHandlers(store)
	for i := range newClientsPerHour {
		registerDirect(h, nil, "198.51.100.7", "", cliRegistration(20000+i))
	}
	writes := store.Registers
	for i := range 3 {
		if rec := registerDirect(h, nil, "198.51.100.7", "", cliRegistration(30000+i)); rec.Code != http.StatusTooManyRequests {
			t.Fatalf("client over the limit: status = %d, want 429", rec.Code)
		}
	}
	if store.Registers != writes {
		t.Errorf("store writes by refused registrations = %d, want 0", store.Registers-writes)
	}
}

// A write that certainly stored nothing, after admission, gives its slot back.
func TestOAuthRegister_RolledBackWriteDoesNotSpendLimit(t *testing.T) {
	store := &brokenStore{MemoryStore: clientstoretest.New(), commitErr: fmt.Errorf("commit: %w", clientstore.ErrNotStored)}
	h := newLimitedHandlers(store)
	for i := range newClientsPerHour + 1 {
		if rec := registerDirect(h, nil, "198.51.100.7", "", cliRegistration(20000+i)); rec.Code != http.StatusInternalServerError {
			t.Fatalf("attempt %d: status = %d, want 500", i+1, rec.Code)
		}
	}
	store.commitErr = nil
	for i := range newClientsPerHour {
		if rec := registerDirect(h, nil, "198.51.100.7", "", cliRegistration(30000+i)); rec.Code != http.StatusCreated {
			t.Fatalf("new client %d after the failures: status = %d, want 201", i+1, rec.Code)
		}
	}
	if rec := registerDirect(h, nil, "198.51.100.7", "", cliRegistration(40000)); rec.Code != http.StatusTooManyRequests {
		t.Errorf("client over the limit: status = %d, want 429", rec.Code)
	}
}

// A stored client stays stored, and free to repeat, until GC deletes it.
func TestOAuthRegister_RepeatOfAnIdleClientIsNotNew(t *testing.T) {
	store := clientstoretest.New()
	h := newLimitedHandlers(store)
	for i := range newClientsPerHour {
		registerDirect(h, nil, "198.51.100.7", "", cliRegistration(20000+i))
	}
	store.AgeAll(25 * time.Hour)
	if rec := registerDirect(h, nil, "198.51.100.7", "", cliRegistration(20000)); rec.Code != http.StatusCreated {
		t.Errorf("repeat of an idle stored client over the limit: status = %d, want 201", rec.Code)
	}
}

// Retries during a database outage answer 500 and leave the hourly limit
// untouched for when the database is back.
func TestOAuthRegister_StoreOutageDoesNotSpendLimit(t *testing.T) {
	store := clientstoretest.New()
	h := newLimitedHandlers(store)
	store.Err = errors.New("db down")
	for i := range newClientsPerHour + 1 {
		if rec := registerDirect(h, nil, "198.51.100.7", "", cliRegistration(20000+i)); rec.Code != http.StatusInternalServerError {
			t.Fatalf("attempt %d during the outage: status = %d, want 500", i+1, rec.Code)
		}
	}
	store.Err = nil
	if rec := registerDirect(h, nil, "198.51.100.7", "", cliRegistration(20000)); rec.Code != http.StatusCreated {
		t.Errorf("after the outage: status = %d, want 201", rec.Code)
	}
}

// Behind an ingress that is not a trusted proxy every caller has the
// ingress's address. They must not share one hourly budget.
func TestOAuthRegister_UnidentifiedCallersNotLimitedTogether(t *testing.T) {
	h := newLimitedHandlers(clientstoretest.New())
	for i := range newClientsPerHour + 1 {
		if rec := registerDirect(h, nil, "10.0.0.1", "198.51.100.7", cliRegistration(20000+i)); rec.Code != http.StatusCreated {
			t.Fatalf("new client %d: status = %d, want 201", i+1, rec.Code)
		}
	}
}

func TestNewClientLimitKey(t *testing.T) {
	for _, tc := range []struct{ remote, want string }{
		{"198.51.100.7", "198.51.100.7"},
		{"::ffff:198.51.100.7", "198.51.100.7"},
		{"2001:db8:1:2:3:4:5:6", "2001:db8:1:2::"},
		{"2001:db8:1:2:ffff::1", "2001:db8:1:2::"},
		{"10.42.0.1", ""},
		{"fd00::1", ""},
		{"127.0.0.1", ""},
		{"169.254.0.1", ""},
		{"100.64.0.1", ""},
		{"100.128.0.1", "100.128.0.1"},
	} {
		req := httptest.NewRequest(http.MethodPost, "/oauth/register", nil)
		req.RemoteAddr = net.JoinHostPort(tc.remote, "1234")
		got, ok := newClientLimitKey(req, false)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("newClientLimitKey(%s) = %q, %v; want %q", tc.remote, got, ok, tc.want)
		}
		// Behind a proxy the ones that identify no caller share a bucket.
		want := tc.want
		if want == "" {
			want = unidentifiedKey
		}
		if got, ok := newClientLimitKey(req, true); got != want || !ok {
			t.Errorf("behind a proxy, newClientLimitKey(%s) = %q, %v; want %q", tc.remote, got, ok, want)
		}
	}
}

// takeN takes n slots for key and fails the test if one is refused.
func takeN(t *testing.T, l *newClientLimiter, key string, n int) {
	t.Helper()
	for i := range n {
		if _, ok := l.take(key); !ok {
			t.Fatalf("slot %d of %d refused", i+1, n)
		}
	}
}

// No hour holds more than newClientsPerHour slots, also one that spans two
// clock hours, and each slot comes back exactly an hour after it was taken.
func TestNewClientLimiter_ExactWindow(t *testing.T) {
	l := newRegistrationLimiter()
	start := time.Date(2027, 1, 1, 12, 54, 0, 0, time.UTC)
	now := start
	l.now = func() time.Time { return now }
	takeN(t, l, "a", 1)
	now = start.Add(2 * time.Minute)
	takeN(t, l, "a", newClientsPerHour-1)

	for _, after := range []time.Duration{2 * time.Minute, 6 * time.Minute, 36 * time.Minute, time.Hour - time.Nanosecond} {
		now = start.Add(after)
		if _, ok := l.take("a"); ok || !l.full("a") {
			t.Fatalf("after %s: a slot beyond the limit was free", after)
		}
	}
	now = start.Add(time.Hour)
	takeN(t, l, "a", 1)
	if _, ok := l.take("a"); ok {
		t.Error("more than the one expired slot came back")
	}

	// An address that stopped registering is forgotten.
	now = start.Add(3 * time.Hour)
	takeN(t, l, "b", 1)
	if len(l.taken) != 1 {
		t.Errorf("addresses kept = %d, want 1", len(l.taken))
	}
}

// A slot is given back in the window it was taken in: releasing an old one
// after a newer one was taken leaves the newer one counted for its own hour.
func TestNewClientLimiter_ReleaseReturnsThatSlot(t *testing.T) {
	l := newRegistrationLimiter()
	start := time.Date(2027, 1, 1, 12, 59, 59, 0, time.UTC)
	now := start
	l.now = func() time.Time { return now }
	old, _ := l.take("a")
	now = start.Add(2 * time.Second)
	takeN(t, l, "a", 1)
	l.release("a", old)
	l.release("a", old) // a second release gives nothing more

	now = start.Add(time.Hour)
	takeN(t, l, "a", newClientsPerHour-1)
	if _, ok := l.take("a"); ok {
		t.Error("the newer slot was given back instead of the released one")
	}
}

// The store write runs under the request's context.
func TestOAuthRegister_GoneCallerStoresNothing(t *testing.T) {
	store := clientstoretest.New()
	h := newLimitedHandlers(store)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(cliRegistration(20000))).WithContext(ctx)
	rec := httptest.NewRecorder()
	h.handleOAuthRegister(rec, req)
	if rec.Code != http.StatusInternalServerError || store.Len() != 0 {
		t.Errorf("status = %d, stored = %d, want 500 and 0", rec.Code, store.Len())
	}
}
