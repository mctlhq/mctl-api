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

package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mctlhq/mctl-api/internal/api"
	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/collab"
	"github.com/mctlhq/mctl-api/internal/gitops"
	mctlmcp "github.com/mctlhq/mctl-api/internal/mcp"
)

const (
	bootBase   = "https://api.example"
	bootSecret = "boot-secret"
)

// bootPrn is a fresh principal id for every test process, so the per-user
// project limit of a database that earlier runs wrote to cannot fail a rerun.
var bootPrn = bootNewPrn()

func bootNewPrn() string {
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	b := make([]byte, 26)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return "prn_" + string(b)
}

// bootRoles makes bootPrn the owner of tenant "ta".
type bootRoles struct{}

func (bootRoles) TryNamespacesForPrincipal(string) (gitops.PrincipalMembership, bool, error) {
	return gitops.PrincipalMembership{}, false, nil
}

func (bootRoles) LoadPrincipalMembership() {}

func (m bootRoles) LoadedMemberRolesForPrincipal(ns, prn string) ([][]string, error) {
	return m.MemberRolesForPrincipal(ns, prn)
}

func (bootRoles) MemberRolesForPrincipal(ns, prn string) ([][]string, error) {
	if ns == "ta" && prn == bootPrn {
		return [][]string{{"owner"}}, nil
	}
	return nil, nil
}

type bootNoAdmins struct{}

func (bootNoAdmins) PrincipalTenants(string) ([]string, []string, error) { return nil, nil, nil }

// bootRouter builds the router the way main.go does: the readiness decision
// comes from configureConnect, the store and the Connect MCP handler are
// handed to api.NewRouter through the same Options fields.
func bootRouter(t *testing.T, in connectInputs) (*httptest.Server, *auth.OAuthServer, *api.ConnectRoutes) {
	t.Helper()
	t.Setenv("AUTH_REQUIRED", "true")
	o := auth.NewOAuthServer(bootBase, "gh-client", "gh-secret", []byte(bootSecret), []string{"https://claude.ai/api/mcp/auth_callback"}, auth.NewGitHubValidator(nil))
	o.PrincipalMode = in.PrincipalMode
	pa := &auth.PrincipalAuthz{Members: bootNoAdmins{}, Admins: map[string]bool{}}
	mw := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			u, err := o.ValidateJWT(tok)
			if err != nil {
				http.Error(w, err.Error(), http.StatusUnauthorized)
				return
			}
			_ = pa.Apply(u)
			next.ServeHTTP(w, r.WithContext(auth.WithToken(auth.WithUser(r.Context(), u), tok)))
		})
	}
	var router http.Handler
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { router.ServeHTTP(w, r) }))
	t.Cleanup(ts.Close)
	mcpSrv := mctlmcp.NewServer(ts.URL, "")
	routes, store, err := configureConnect(o, nil, mcpSrv.NewConnectStreamableHTTPHandler(), in)
	if err != nil {
		t.Fatal(err)
	}
	router = api.NewRouter(api.Options{
		OAuthServer: o, AuthMiddleware: mw, AuditLog: audit.NewLogger(),
		TenantAuthzMode: api.TenantAuthzPrincipal, PrincipalMembership: bootRoles{},
		Connect: routes, CollabStore: store,
	})
	return ts, o, routes
}

func bootToken(t *testing.T) string {
	t.Helper()
	enc := base64.RawURLEncoding
	hdr, _ := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	body, _ := json.Marshal(map[string]any{"iss": bootBase, "sub": bootPrn, "pid": bootPrn, "aud": []string{auth.ConnectResource},
		"groups": []string{}, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()})
	in := enc.EncodeToString(hdr) + "." + enc.EncodeToString(body)
	mac := hmac.New(sha256.New, []byte(bootSecret))
	mac.Write([]byte(in))
	return in + "." + enc.EncodeToString(mac.Sum(nil))
}

func bootConnectStatus(t *testing.T, ts *httptest.Server, path string) int {
	t.Helper()
	req, _ := http.NewRequest("GET", ts.URL+path, nil)
	req.Host = auth.ConnectHost
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestConnectBootDarkByDefault(t *testing.T) {
	ts, o, routes := bootRouter(t, connectInputs{})
	if routes.Ready || o.ConnectReady {
		t.Fatal("connect ready with an empty environment")
	}
	if got := bootConnectStatus(t, ts, "/.well-known/oauth-protected-resource"); got != http.StatusServiceUnavailable {
		t.Fatalf("connect host = %d, want 503", got)
	}
	if got := bootConnectStatus(t, ts, "/api/v1/collab/projects"); got != http.StatusServiceUnavailable {
		t.Fatalf("collab route = %d, want 503", got)
	}
}

func TestConnectBootNotPrincipalMode(t *testing.T) {
	ts, _, routes := bootRouter(t, connectInputs{Enabled: true, Store: &fakeCollabStore{}})
	if routes.Ready {
		t.Fatal("connect ready outside principal mode")
	}
	if got := bootConnectStatus(t, ts, "/api/v1/collab/projects"); got != http.StatusServiceUnavailable {
		t.Fatalf("collab route = %d, want 503", got)
	}
}

func TestConnectBootStoreFailure(t *testing.T) {
	ts, _, routes := bootRouter(t, connectInputs{Enabled: true, PrincipalMode: true, StoreErr: errors.New("dial failed")})
	if routes.Ready {
		t.Fatal("connect ready with a failed store")
	}
	if got := bootConnectStatus(t, ts, "/api/v1/collab/projects"); got != http.StatusServiceUnavailable {
		t.Fatalf("collab route = %d, want 503", got)
	}
}

func bootCall(t *testing.T, ts *httptest.Server, tok, tool string, args map[string]any) string {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}})
	req, _ := http.NewRequest("POST", ts.URL+"/mcp", strings.NewReader(string(body)))
	req.Host = auth.ConnectHost
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(b), `"isError":true`) {
		t.Fatalf("%s = %d %s", tool, resp.StatusCode, b)
	}
	return string(b)
}

// The M1 end-to-end anchor: a Connect MCP tool reaches the collaboration REST
// handler over the loopback and returns the store's data.
func TestConnectBootToolToREST(t *testing.T) {
	conn := os.Getenv("TEST_DATABASE_URL")
	if conn == "" {
		if os.Getenv("COLLAB_E2E_REQUIRE_DB") == "1" {
			t.Fatal("TEST_DATABASE_URL not set and COLLAB_E2E_REQUIRE_DB=1")
		}
		t.Skip("TEST_DATABASE_URL not set; skipping Postgres-backed boot test")
	}
	store, err := collab.NewStore(context.Background(), conn, collab.WithOwnerRoleReader(bootRoles{}))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(store.Close)
	ts, o, routes := bootRouter(t, connectInputs{Enabled: true, PrincipalMode: true, Store: store})
	if !routes.Ready || !o.ConnectReady {
		t.Fatal("connect not ready with every input present")
	}
	tok := bootToken(t)
	title := "boot-" + time.Now().Format("150405.000000")
	bootCall(t, ts, tok, "mctl_create_collab_project", map[string]any{"tenant": "ta", "title": title})
	if out := bootCall(t, ts, tok, "mctl_list_collab_projects", map[string]any{}); !strings.Contains(out, title) {
		t.Fatalf("created project %q not in the list: %s", title, out)
	}
}
