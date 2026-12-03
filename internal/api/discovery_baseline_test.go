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
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mctlhq/mctl-api/internal/auth"
)

// Golden baseline of the discovery documents and 401 hints of the main host
// and of the Glovo basket host. Recorded at the pinned SHA before the Connect
// endpoint (mctl-api#1236) changed anything, so it proves they stay
// byte-for-byte unchanged. Regenerate only deliberately:
// UPDATE_DISCOVERY_BASELINE=1 go test ./internal/api -run TestDiscoveryBaseline.

type baselineDecisions struct{ GlovoApprovalDecisions }
type baselinePayloads struct{ GlovoBasketPayloads }

func TestDiscoveryBaseline(t *testing.T) {
	t.Setenv("AUTH_REQUIRED", "true")
	const base = "https://api.example"
	o := auth.NewOAuthServer(base, "gh-client", "gh-secret", []byte("test-secret"),
		[]string{testClientRedirect}, auth.NewGitHubValidator(nil))
	mw := auth.Middleware(nil, nil, nil, o)
	router := NewRouter(Options{
		OAuthServer:    o,
		AuthMiddleware: mw,
		mcpHandler:     http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
		GlovoBasket: &GlovoBasketRoutes{Host: basketHost, Resource: "https://glovo.mctl.ai/mcp",
			MCP:       http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
			Decisions: baselineDecisions{}, Payloads: baselinePayloads{}},
	})
	cases := []struct{ name, host, method, path, bearer string }{
		{"main_prm_root", "api.example", "GET", "/.well-known/oauth-protected-resource", ""},
		{"main_prm_mcp", "api.example", "GET", "/.well-known/oauth-protected-resource/mcp", ""},
		{"main_as_meta", "api.example", "GET", "/.well-known/oauth-authorization-server", ""},
		{"main_mcp_401", "api.example", "POST", "/mcp", ""},
		{"main_mcp_401_bad_bearer", "api.example", "POST", "/mcp", "garbage"},
		{"main_api_401", "api.example", "GET", "/api/v1/whoami", ""},
		{"basket_prm_root", basketHost, "GET", "/.well-known/oauth-protected-resource", ""},
		{"basket_prm_mcp", basketHost, "GET", "/.well-known/oauth-protected-resource/mcp", ""},
		{"basket_mcp_401", basketHost, "POST", "/mcp", ""},
		{"basket_mcp_401_bad_bearer", basketHost, "POST", "/mcp", "garbage"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := httptest.NewRequest(c.method, c.path, strings.NewReader("{}"))
			req.Host = c.host
			if c.bearer != "" {
				req.Header.Set("Authorization", "Bearer "+c.bearer)
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			got := fmt.Sprintf("status: %d\nWWW-Authenticate: %s\nContent-Type: %s\nCache-Control: %s\n\n%s",
				rec.Code, rec.Header().Get("WWW-Authenticate"), rec.Header().Get("Content-Type"),
				rec.Header().Get("Cache-Control"), rec.Body.String())
			file := filepath.Join("testdata", "discovery", c.name+".golden")
			if os.Getenv("UPDATE_DISCOVERY_BASELINE") == "1" {
				if err := os.WriteFile(file, []byte(got), 0o600); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(filepath.Clean(file))
			if err != nil {
				t.Fatal(err)
			}
			if string(want) != got {
				t.Errorf("discovery output changed\nwant:\n%s\ngot:\n%s", want, got)
			}
		})
	}
}
