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
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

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
	clientMetaMiddleware(trusted)(http.HandlerFunc(h.handleOAuthRegister)).ServeHTTP(rec, req)
	return rec
}

func newLimitedHandlers(store *clientstoretest.MemoryStore) *Handlers {
	return &Handlers{opts: Options{OAuthServer: newPortalOAuth(store)}, newClients: newClientLimiter()}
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
	} {
		req := httptest.NewRequest(http.MethodPost, "/oauth/register", nil)
		req.RemoteAddr = net.JoinHostPort(tc.remote, "1234")
		got, ok := newClientLimitKey(req)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("newClientLimitKey(%s) = %q, %v; want %q", tc.remote, got, ok, tc.want)
		}
	}
}
