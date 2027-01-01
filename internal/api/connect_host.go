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
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/httprate"

	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/jcs"
	mctlmcp "github.com/mctlhq/mctl-api/internal/mcp"
)

// ConnectRequestTimeout is the context deadline of an authenticated Connect
// request. The Connect tools' loopback deadline stays below it.
const ConnectRequestTimeout = 30 * time.Second

// Bounds of one POST /mcp on the Connect host. A caller's body is held and
// decoded several times on its way to the REST route, so its size alone does
// not bound what it costs: the number of JSON values is bounded too, and only a
// few large bodies are worked on at once.
const (
	connectMCPBodyLimit = 2 << 20
	// connectMCPMaxValues is far above any tool call (the largest, a stage of
	// 20 documents or a reply with 20 citations, has a few hundred values).
	connectMCPMaxValues = 10_000
	// A body over connectMCPLargeBody needs one of connectMCPLargeSlots,
	// which the whole process shares, until it has been answered.
	connectMCPLargeBody  = 128 << 10
	connectMCPLargeSlots = 2
)

// connectAnswerBudget is how long after the request reached the Connect router
// a tool's loopback call must have ended. The server's WriteTimeout runs from
// the end of the request headers, so authentication and a slow upload use the
// same time; the rest of ServerWriteTimeout is left for writing the answer.
const connectAnswerBudget = ServerWriteTimeout - 3*time.Second

// ConnectRoutes is the Agent Connect surface (mctl-api#1230, slice #1236). It
// is dark: the reserved host connect.mctl.ai is always served by the Connect
// wrapper and never by the main router, and answers 503 connect_unavailable
// while Ready is false (and for a nil ConnectRoutes). Later slices mount their
// handlers into the slots below.
type ConnectRoutes struct {
	// Ready opens the Connect host. cmd/api passes the same value to
	// OAuthServer.ConnectReady.
	Ready bool
	// UIEnabled opens /collab/* when Pages is set.
	UIEnabled bool
	// MCP is the Connect MCP endpoint (mcp.NewConnectStreamableHTTPHandler).
	MCP http.Handler
	// Collab serves /api/v1/collab/*; nil answers 404.
	Collab http.Handler
	// Pages serves /collab/*; nil answers 404.
	Pages http.Handler
	// AnswerBudget replaces connectAnswerBudget when positive (tests).
	AnswerBudget time.Duration
}

// connectHostRouter serves through the Connect host wrapper and still exposes
// the main chi router (chi.Walk, Find), as NewRouter always has.
type connectHostRouter struct {
	chiRoutes
	serve http.Handler
}

type chiRoutes = chi.Router

func (c *connectHostRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.serve.ServeHTTP(w, r)
}

func (c *ConnectRoutes) ready() bool { return c != nil && c.Ready }

// isCollabPath is a collaboration path, which no host but Connect serves.
func isCollabPath(p string) bool {
	return p == "/api/v1/collab" || strings.HasPrefix(p, "/api/v1/collab/") ||
		p == "/collab" || strings.HasPrefix(p, "/collab/")
}

// withConnectHost is the outermost wrapper. Host only selects which router
// answers; authorization is decided from the verified token.
func (h *Handlers) withConnectHost(main http.Handler) http.Handler {
	var connect http.Handler
	if h.opts.Connect.ready() {
		connect = h.connectRouter()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isConnect, ok := auth.NormalizeConnectHost(r.Host)
		switch {
		case isConnect && !ok:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "connect_host_invalid"})
		case isConnect && connect == nil:
			connectUnavailable(w)
		case isConnect:
			connect.ServeHTTP(w, r)
		case isCollabPath(r.URL.Path):
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		default:
			main.ServeHTTP(w, r)
		}
	})
}

func connectUnavailable(w http.ResponseWriter) {
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "connect_unavailable"})
}

func (h *Handlers) connectRouter() http.Handler {
	opts := h.opts
	c := opts.Connect
	budget := c.AnswerBudget
	if budget <= 0 {
		budget = connectAnswerBudget
	}
	r := chi.NewRouter()
	// First, so that the time the other middleware takes counts.
	r.Use(connectAnswerBy(budget))
	r.Use(middleware.RequestID)
	r.Use(clientMetaMiddleware(opts.proxyTrust()))
	r.Use(middleware.Recoverer)
	r.Use(securityHeaders())
	r.Use(metricsMiddleware())
	// Connect tools call the collaboration routes back over loopback, so the
	// per-IP budget would be one bucket shared by every user. Loopback peers
	// are not counted here (as on the main router); the collaboration routes
	// carry their own per-user limit.
	r.Use(skipLoopbackRateLimit(httprate.Limit(120, time.Minute, httprate.WithKeyFuncs(keyByTrustedIP))))
	r.Get("/.well-known/oauth-protected-resource", h.handleConnectResourceMeta)
	r.Get("/.well-known/oauth-protected-resource/mcp", h.handleConnectResourceMeta)
	authed := func(r chi.Router) {
		r.Use(connectBearerRequired)
		r.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				next.ServeHTTP(w, req.WithContext(auth.WithResourceMetadataURL(req.Context(), auth.ConnectMetadataURL)))
			})
		})
		if opts.AuthMiddleware != nil {
			r.Use(opts.AuthMiddleware)
		}
		r.Use(accessLog(listenerConnect))
		r.Use(connectHostAudienceGate)
		r.Use(middleware.Timeout(ConnectRequestTimeout))
	}
	r.Group(func(r chi.Router) {
		authed(r)
		var mcpH, mcpPost http.Handler
		if c.MCP == nil {
			mcpH = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { connectUnavailable(w) })
			mcpPost = mcpH
		} else {
			mcpH, mcpPost = c.MCP, connectMCPRawInput(c.MCP)
		}
		r.Post("/mcp", mcpPost.ServeHTTP)
		r.Get("/mcp", mcpH.ServeHTTP)
		r.Delete("/mcp", mcpH.ServeHTTP)
		collab := c.Collab
		if collab == nil {
			collab = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			})
		}
		r.Handle("/api/v1/collab", collab)
		r.Handle("/api/v1/collab/*", collab)
	})
	if c.UIEnabled && c.Pages != nil {
		r.Handle("/collab", c.Pages)
		r.Handle("/collab/*", c.Pages)
	}
	r.NotFound(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	})
	return r
}

// connectAnswerBy records until when the Connect tools of this request may wait
// for their loopback call. It is not a deadline of the request itself, so the
// answer that reports a missed one can still be written.
func connectAnswerBy(budget time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(mctlmcp.WithConnectAnswerBy(r.Context(), time.Now().Add(budget))))
		})
	}
}

// connectMCPRawInput checks the raw bytes of a POST /mcp before any decoder
// sees them. mcp-go decodes with encoding/json, which silently replaces
// invalid UTF-8 and lone surrogates with U+FFFD, and the Connect tools then
// re-marshal the altered text; it also reports a failed body read as a JSON-RPC
// parse error. So the body is read here under its limit, refused unless it is
// strict JSON, and handed on byte for byte.
//
// The check is jcs.Validate: the verdict of jcs.Canonicalize without its tree
// and output. A large body is read past connectMCPLargeBody, checked and
// served only while it holds a slot; with none free it is 503 collab_busy and
// nothing of it has been applied.
func connectMCPRawInput(next http.Handler) http.Handler {
	slots := make(chan struct{}, connectMCPLargeSlots)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := http.MaxBytesReader(w, r.Body, connectMCPBodyLimit)
		var buf bytes.Buffer
		_, err := buf.ReadFrom(io.LimitReader(body, connectMCPLargeBody+1))
		if err == nil && buf.Len() > connectMCPLargeBody {
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			default:
				w.Header().Set("Retry-After", "1")
				writeErrorCode(w, http.StatusServiceUnavailable, collabCodeBusy,
					"too many large requests are in progress; this one was not applied, retry shortly", nil)
				return
			}
			// Sized once for the limit: growing by doubling allocates the
			// body several times over.
			buf.Grow(connectMCPBodyLimit - buf.Len() + bytes.MinRead)
			_, err = buf.ReadFrom(body)
		}
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErrorCode(w, http.StatusRequestEntityTooLarge, "collab_content_too_large",
				"the request body exceeds 2 MiB", nil)
			return
		}
		if err != nil {
			// A partial body is not a shorter body.
			writeErrorCode(w, http.StatusBadRequest, collabCodeInvalid, "the request body could not be read", nil)
			return
		}
		raw := buf.Bytes()
		// The jcs errors are fixed reasons and carry none of the input.
		err = jcs.Validate(raw, connectMCPMaxValues)
		if errors.Is(err, jcs.ErrTooManyValues) {
			writeErrorCode(w, http.StatusRequestEntityTooLarge, "collab_content_too_large",
				"the request body has more than 10000 JSON values", nil)
			return
		}
		if err != nil {
			writeErrorCode(w, http.StatusBadRequest, collabCodeInvalid,
				"the request body is not strict JSON: "+err.Error(), nil)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		r.ContentLength = int64(len(raw))
		next.ServeHTTP(w, r)
	})
}

// handleConnectResourceMeta is the RFC 9728 document of the Connect host,
// identical at the root and the /mcp alias. It is built from constants and
// the one existing issuer, never from the request.
func (h *Handlers) handleConnectResourceMeta(w http.ResponseWriter, _ *http.Request) {
	if h.opts.OAuthServer == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_ = json.NewEncoder(w).Encode(ProtectedResourceMeta{
		Resource:             auth.ConnectResource,
		AuthorizationServers: []string{h.opts.OAuthServer.BaseURL},
		ScopesSupported:      []string{oauthScope},
	})
}

// connectBearerRequired answers a request without a bearer with the 401 that
// points the client at the Connect metadata.
func connectBearerRequired(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a := r.Header.Get("Authorization"); len(a) < 8 || !strings.EqualFold(a[:7], "bearer ") || strings.TrimSpace(a[7:]) == "" {
			w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+auth.ConnectMetadataURL+`"`)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthenticated"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// connectHostAudienceGate is the Connect router's counterpart of
// connectAudienceGate: only a token whose audience is exactly the Connect
// resource passes. The decision is the verified token's, never the Host's.
func connectHostAudienceGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u := auth.UserFromContext(r.Context()); u == nil || !u.IsConnectAudience() {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error":             "collab_audience_refused",
				"error_description": "this token's audience is not the Connect resource",
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}
