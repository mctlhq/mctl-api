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

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	mcplib "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/mctlhq/mctl-api/internal/auth"
)

// errConnectAudience is the refusal of a Connect-registry call whose caller
// does not hold a Connect-audience token.
var errConnectAudience = errors.New("collab_audience_refused: this token's audience is not the Connect resource")

// connectAudienceMiddleware checks the Connect audience again inside the
// Connect registry, so a registry reached without the HTTP gate still refuses
// another audience.
func connectAudienceMiddleware(next server.ToolHandlerFunc) server.ToolHandlerFunc {
	return func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		if u := auth.UserFromContext(ctx); u == nil || !u.IsConnectAudience() {
			return nil, errConnectAudience
		}
		return next(ctx, req)
	}
}

// NewConnectMCPServer creates the isolated Agent Connect registry
// (mctl-api#1236). It registers the eleven collaboration tools and never a
// tool of the main registry; it does not replace the main registry's server handle.
func (s *Server) NewConnectMCPServer() *server.MCPServer {
	srv := server.NewMCPServer(
		"mctl-connect",
		"0.1.0",
		server.WithToolCapabilities(true),
		// The audience check is outermost, so a refused call runs nothing.
		server.WithToolHandlerMiddleware(connectAudienceMiddleware),
		server.WithToolHandlerMiddleware(s.tracingMiddleware),
		server.WithToolHandlerMiddleware(recoverToolPanic),
	)
	srv.AddTools(s.collabTools()...)
	if s.connectExtraTools != nil {
		srv.AddTools(s.connectExtraTools()...)
	}
	return srv
}

// NewConnectStreamableHTTPHandler serves the Connect registry over the
// stateless Streamable HTTP transport, with the same context function as the
// main handler.
func (s *Server) NewConnectStreamableHTTPHandler() http.Handler {
	return server.NewStreamableHTTPServer(
		s.NewConnectMCPServer(),
		server.WithStateLess(true),
		// The host wrapper in front (api.withConnectHost) already accepts only
		// the reserved Connect host, so the transport's loopback Host check,
		// which would reject it on a loopback connection, adds nothing.
		server.WithDisableLocalhostProtection(true),
		server.WithHTTPContextFunc(func(ctx context.Context, r *http.Request) context.Context {
			return r.Context()
		}),
	)
}

// errConnectNoToken is the refusal of a Connect loopback call with no caller token.
var errConnectNoToken = errors.New("collab_token_missing: no caller token")

// connectHTTPClient is the loopback client of the Connect tools: the shared
// transport and timeout, but a redirect is never followed.
func (s *Server) connectHTTPClient() *http.Client {
	return &http.Client{
		Transport: s.httpClient.Transport,
		Timeout:   s.httpClient.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// connectCall calls the REST API of this process on behalf of the caller,
// with Host set to the Connect host so the Connect router answers. The target
// is the fixed loopback apiURL; no public DNS is resolved. The bearer is the
// caller's own token and nothing else: there is no fallback to apiToken.
func (s *Server) connectCall(ctx context.Context, method, path string, body any) ([]byte, error) {
	tok := auth.TokenFromContext(ctx)
	if tok == "" {
		return nil, errConnectNoToken
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("encoding request: %w", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.apiURL+path, reader)
	if err != nil {
		return nil, errors.New("building request failed")
	}
	req.Host = auth.ConnectHost
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.connectHTTPClient().Do(req)
	if err != nil {
		return nil, errors.New("request failed")
	}
	defer resp.Body.Close() //nolint:errcheck
	out, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, errors.New("reading response failed")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var apiErr struct {
			Error string `json:"error"`
			Code  string `json:"code"`
		}
		if json.Unmarshal(out, &apiErr) == nil && apiErr.Code != "" {
			return nil, fmt.Errorf("%s: %s", apiErr.Code, apiErr.Error)
		}
		snippet := out
		if len(snippet) > 200 {
			snippet = snippet[:200]
		}
		return nil, fmt.Errorf("http_%d: %s", resp.StatusCode, snippet)
	}
	return out, nil
}

// connectRequest is connectCall without a body.
func (s *Server) connectRequest(ctx context.Context, method, path string) ([]byte, error) {
	return s.connectCall(ctx, method, path, nil)
}
