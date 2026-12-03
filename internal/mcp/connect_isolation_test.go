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

package mcp_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	mcplib "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/mctlhq/mctl-api/internal/api"
	"github.com/mctlhq/mctl-api/internal/auth"
	mctlmcp "github.com/mctlhq/mctl-api/internal/mcp"
)

const (
	isoBase   = "https://api.example"
	isoSecret = "test-secret"
)

func isoToken(t *testing.T, aud []string) string {
	t.Helper()
	enc := base64.RawURLEncoding
	hdr, _ := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	body, _ := json.Marshal(map[string]any{"iss": isoBase, "sub": "dan", "aud": aud, "groups": []string{},
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()})
	in := enc.EncodeToString(hdr) + "." + enc.EncodeToString(body)
	mac := hmac.New(sha256.New, []byte(isoSecret))
	mac.Write([]byte(in))
	return in + "." + enc.EncodeToString(mac.Sum(nil))
}

func isoRPC(t *testing.T, base, host, path, token, method string, params any) (int, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	req, err := http.NewRequest("POST", base+path, strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// T14: the Connect registry is isolated from the main one, and a Connect tool
// reaches the Connect router by a real loopback round trip with the Connect
// Host and no DNS.
func TestConnectRegistryIsolationAndLoopback(t *testing.T) {
	t.Setenv("AUTH_REQUIRED", "true")
	o := auth.NewOAuthServer(isoBase, "gh-client", "gh-secret", []byte(isoSecret), []string{"https://claude.ai/api/mcp/auth_callback"}, auth.NewGitHubValidator(nil))
	o.ConnectReady = true
	mw := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			u, err := o.ValidateJWT(tok)
			if err != nil {
				http.Error(w, err.Error(), http.StatusUnauthorized)
				return
			}
			ctx := auth.WithToken(auth.WithUser(r.Context(), u), tok)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}

	var collabCalls, stubRuns int
	collab := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		collabCalls++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"collab": "pong", "host": r.Host})
	})
	// The Server's loopback target is the test server itself, which serves the
	// real router once the Server (and so the Connect handler) exists.
	var router http.Handler
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { router.ServeHTTP(w, r) }))
	defer ts.Close()
	srv := mctlmcp.NewServer(ts.URL, "")
	srv.SetConnectExtraTools(func() []server.ServerTool {
		tool := mcplib.NewTool("connect_stub_ping")
		return []server.ServerTool{{Tool: tool, Handler: func(ctx context.Context, _ mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
			stubRuns++
			body, err := srv.ConnectRequest(ctx, "GET", "/api/v1/collab/ping")
			if err != nil {
				return mcplib.NewToolResultError(err.Error()), nil
			}
			return mcplib.NewToolResultText(string(body)), nil
		}}}
	})
	router = api.NewRouter(api.Options{OAuthServer: o, AuthMiddleware: mw,
		Connect: &api.ConnectRoutes{Ready: true, Collab: collab, MCP: srv.NewConnectStreamableHTTPHandler()}})

	connectTok := isoToken(t, []string{auth.ConnectResource})
	defaultTok := isoToken(t, []string{isoBase})

	call := map[string]any{"name": "connect_stub_ping", "arguments": map[string]any{}}
	code, body := isoRPC(t, ts.URL, auth.ConnectHost, "/mcp", connectTok, "tools/call", call)
	if code != http.StatusOK || !strings.Contains(body, "pong") || !strings.Contains(body, `\"host\":\"connect.mctl.ai\"`) {
		t.Fatalf("connect token tool call = %d %s", code, body)
	}
	if collabCalls != 1 {
		t.Fatalf("collab calls = %d, want 1", collabCalls)
	}
	// A default-audience token is refused at the HTTP gate.
	if code, body := isoRPC(t, ts.URL, auth.ConnectHost, "/mcp", defaultTok, "tools/call", call); code != http.StatusForbidden || !strings.Contains(body, "collab_audience_refused") {
		t.Fatalf("default token on connect /mcp = %d %s", code, body)
	}
	// And so is a spoofed Host with a wrong audience, on the main router.
	if code, _ := isoRPC(t, ts.URL, "api.example", "/mcp", connectTok, "tools/call", call); code == http.StatusOK {
		t.Fatalf("connect token on the main host reached a tool: %d", code)
	}
	// A call not made with the Connect Host never reaches the collab surface.
	req, _ := http.NewRequest("GET", ts.URL+"/api/v1/collab/ping", nil)
	req.Host = "api.example"
	req.Header.Set("Authorization", "Bearer "+connectTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound || collabCalls != 1 {
		t.Fatalf("collab route on a non-Connect host = %d (calls %d)", resp.StatusCode, collabCalls)
	}

	// The registry checks the audience again: reached without the HTTP gate, a
	// default-audience caller is refused.
	reg := srv.NewConnectMCPServer()
	msg, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": call})
	du, err := o.ValidateJWT(defaultTok)
	if err != nil {
		t.Fatal(err)
	}
	resMsg := reg.HandleMessage(auth.WithToken(auth.WithUser(context.Background(), du), defaultTok), msg)
	if out, _ := json.Marshal(resMsg); !strings.Contains(string(out), "collab_audience_refused") || stubRuns != 1 {
		t.Fatalf("registry without the HTTP gate: %s (tool runs %d)", out, stubRuns)
	}
	cu, err := o.ValidateJWT(connectTok)
	if err != nil {
		t.Fatal(err)
	}
	if out, _ := json.Marshal(reg.HandleMessage(auth.WithToken(auth.WithUser(context.Background(), cu), connectTok), msg)); strings.Contains(string(out), "collab_audience_refused") {
		t.Fatalf("connect caller refused by the registry: %s", out)
	}

	// No tool is shared: the production Connect registry holds the eleven collaboration tools, the main
	// registry lists no Connect stub tool and the Connect registry no main tool.
	if got := toolNames(mctlmcp.NewServer("", "").NewConnectMCPServer().ListTools()); !sameSet(got, collabToolNames) {
		t.Fatalf("production Connect registry lists %v, want exactly %v", got, collabToolNames)
	}
	mainTools := srv.NewMCPServer().ListTools()
	if _, ok := mainTools["connect_stub_ping"]; ok {
		t.Fatal("the main registry lists a Connect tool")
	}
	for name := range reg.ListTools() {
		if _, ok := mainTools[name]; ok {
			t.Fatalf("the Connect registry lists main tool %s", name)
		}
	}
}
