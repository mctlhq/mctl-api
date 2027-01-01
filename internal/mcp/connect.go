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
	"time"

	mcplib "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/mctlhq/mctl-api/internal/accesslog"
	"github.com/mctlhq/mctl-api/internal/auth"
)

// ConnectCallTimeout is the longest one Connect loopback call may take. It
// stays below the Connect request timeout and the server WriteTimeout. The
// WriteTimeout also covers what happened before the call, so a call ends
// earlier when the request's answer-by time (WithConnectAnswerBy) comes first.
// Either way a slow call ends with an answer that says the outcome is unknown
// instead of a dropped connection.
const ConnectCallTimeout = 20 * time.Second

type connectAnswerByKey struct{}

// WithConnectAnswerBy records the time by which the Connect loopback calls made
// for a request must have ended, so that its answer can still be written.
func WithConnectAnswerBy(ctx context.Context, t time.Time) context.Context {
	return context.WithValue(ctx, connectAnswerByKey{}, t)
}

// ConnectAnswerBy is the time recorded by WithConnectAnswerBy.
func ConnectAnswerBy(ctx context.Context) (time.Time, bool) {
	t, ok := ctx.Value(connectAnswerByKey{}).(time.Time)
	return t, ok
}

// connectResponseLimit is the largest loopback response a Connect tool relays.
const connectResponseLimit = 4 << 20

var (
	// errConnectTimeout is not a refusal: the API may or may not have applied
	// the request.
	errConnectTimeout = errors.New("collab_transport_timeout: no complete answer from the collaboration API in time; " +
		"the outcome is unknown, so read the current state before retrying")
	// errConnectTooLarge replaces a response that would otherwise be cut off.
	errConnectTooLarge = errors.New("collab_response_too_large: the collaboration API response exceeds 4 MiB and was not returned")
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

// EnableConnectSnapshots adds the published-snapshot tools (mctl-api#1231) to
// the Connect registry. It is wiring: calling it after a Connect registry was
// built panics, as that registry would silently lack the tools.
func (s *Server) EnableConnectSnapshots() {
	s.enableConnect("EnableConnectSnapshots", &s.connectSnapshots)
}

// EnableConnectInbox adds the question-inbox tools (mctl-api#1232) to the
// Connect registry, with the same rule as EnableConnectSnapshots.
func (s *Server) EnableConnectInbox() {
	s.enableConnect("EnableConnectInbox", &s.connectInbox)
}

func (s *Server) enableConnect(name string, feature *bool) {
	s.connectMu.Lock()
	defer s.connectMu.Unlock()
	if s.connectBuilt {
		panic("mcp: " + name + " called after the Connect registry was built") // wiring error
	}
	*feature = true
}

// sealConnectFeatures reads the switches and closes them for good.
func (s *Server) sealConnectFeatures() (snapshots, inbox bool) {
	s.connectMu.Lock()
	defer s.connectMu.Unlock()
	s.connectBuilt = true
	return s.connectSnapshots, s.connectInbox
}

// NewConnectMCPServer creates the isolated Agent Connect registry
// (mctl-api#1236). It registers the eleven collaboration tools, plus those of
// each enabled feature, and never a tool of the main registry; it does not
// replace the main registry's server handle.
func (s *Server) NewConnectMCPServer() *server.MCPServer {
	snapshots, inbox := s.sealConnectFeatures()
	srv := server.NewMCPServer(
		"mctl-connect",
		"0.1.0",
		server.WithToolCapabilities(true),
		// Outermost: every call is recorded, refused ones included.
		server.WithToolHandlerMiddleware(accesslog.ToolMiddleware("mctl-connect")),
		// The audience check is next, so a refused call runs nothing.
		server.WithToolHandlerMiddleware(connectAudienceMiddleware),
		server.WithToolHandlerMiddleware(s.tracingMiddleware),
		server.WithToolHandlerMiddleware(recoverToolPanic),
	)
	srv.AddTools(s.collabTools(inbox)...)
	if snapshots {
		srv.AddTools(s.collabSnapshotTools()...)
	}
	if inbox {
		srv.AddTools(s.collabInboxTools()...)
	}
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
//
// The call has its own deadline, and a response over the limit is an error:
// neither is ever reported as a shorter answer or as a refusal.
func (s *Server) connectCall(ctx context.Context, method, path string, body any) ([]byte, error) {
	tok := auth.TokenFromContext(ctx)
	if tok == "" {
		return nil, errConnectNoToken
	}
	deadline := time.Now().Add(s.connectTimeout)
	if by, ok := ConnectAnswerBy(ctx); ok && by.Before(deadline) {
		deadline = by
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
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
		return nil, connectTransportError(ctx, "request failed")
	}
	defer resp.Body.Close() //nolint:errcheck
	// One byte past the limit tells a response that fits from one that was cut.
	out, err := io.ReadAll(io.LimitReader(resp.Body, connectResponseLimit+1))
	if err != nil {
		return nil, connectTransportError(ctx, "reading response failed")
	}
	if len(out) > connectResponseLimit {
		return nil, errConnectTooLarge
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

// connectTransportError names a failed exchange: past the deadline it is
// errConnectTimeout, anything else keeps its fixed message.
func connectTransportError(ctx context.Context, msg string) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return errConnectTimeout
	}
	return errors.New(msg)
}

// connectRequest is connectCall without a body.
func (s *Server) connectRequest(ctx context.Context, method, path string) ([]byte, error) {
	return s.connectCall(ctx, method, path, nil)
}
