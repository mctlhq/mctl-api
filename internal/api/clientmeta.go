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
	"fmt"
	"net"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
)

const maxUserAgentLen = 512

type clientMetaKey struct{}

// ClientMeta is the request identity recorded on audit events.
type ClientMeta struct {
	IP        string
	UserAgent string
	RequestID string
}

// ParseTrustedProxyCIDRs parses a comma-separated list of CIDRs or bare IPs
// (bare IPv4 becomes /32, IPv6 /128). Empty input yields a nil list, which
// means X-Forwarded-For is never trusted.
func ParseTrustedProxyCIDRs(raw string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if !strings.Contains(part, "/") {
			ip := net.ParseIP(part)
			if ip == nil {
				return nil, fmt.Errorf("trusted proxy CIDR %q: not an IP or CIDR", part)
			}
			if ip.To4() != nil {
				part += "/32"
			} else {
				part += "/128"
			}
		}
		_, n, err := net.ParseCIDR(part)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

func clientMetaMiddleware(trusted []*net.IPNet) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			meta := ClientMeta{
				IP:        clientIP(r, trusted),
				UserAgent: truncateUA(r.UserAgent()),
				RequestID: middleware.GetReqID(r.Context()),
			}
			ctx := context.WithValue(r.Context(), clientMetaKey{}, meta)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// ClientMetaFromContext returns the meta resolved by clientMetaMiddleware:
// the client IP, taken from X-Forwarded-For only when the transport peer is a
// trusted proxy, plus the user agent and request ID.
func ClientMetaFromContext(ctx context.Context) (ClientMeta, bool) {
	m, ok := ctx.Value(clientMetaKey{}).(ClientMeta)
	return m, ok
}

// keyByTrustedIP keys rate limits by the IP captured before chi's RealIP
// rewrite and validated against TrustedProxyCIDRs.
//
// It replaces httprate.KeyByRealIP, which reads r.RemoteAddr — the field
// RealIP fills from the leftmost X-Forwarded-For entry. That entry is supplied
// by the client, not by the ingress, so any caller could mint a fresh rate
// limit bucket per request simply by varying the header, defeating the limit
// entirely on the unauthenticated OAuth routes.
func keyByTrustedIP(r *http.Request) (string, error) {
	if m, ok := ClientMetaFromContext(r.Context()); ok && m.IP != "" {
		return m.IP, nil
	}
	// clientMetaMiddleware did not run — a route mounted outside the chain, or
	// a unit test. Fall back to the transport peer rather than "", which would
	// collapse every such request into a single shared bucket.
	return remoteHost(r.RemoteAddr), nil
}

func clientIP(r *http.Request, trusted []*net.IPNet) string {
	host := remoteHost(r.RemoteAddr)
	ip := net.ParseIP(host)
	if ip != nil && isTrustedProxy(ip, trusted) {
		if xff := forwardedClientIP(r.Header.Get("X-Forwarded-For"), trusted); xff != "" {
			return xff
		}
	}
	if ip != nil {
		return ip.String()
	}
	return host
}

func remoteHost(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

func forwardedClientIP(xff string, trusted []*net.IPNet) string {
	if xff == "" {
		return ""
	}
	parts := strings.Split(xff, ",")
	// Walk right-to-left: each proxy appends the connecting peer. Traefik is
	// the only trusted hop, so the rightmost non-trusted IP is the client.
	// Leftmost entries are attacker-supplied and must not be recorded.
	for i := len(parts) - 1; i >= 0; i-- {
		ip := net.ParseIP(strings.TrimSpace(parts[i]))
		if ip == nil || isTrustedProxy(ip, trusted) {
			continue
		}
		return ip.String()
	}
	return ""
}

func isTrustedProxy(ip net.IP, trusted []*net.IPNet) bool {
	for _, n := range trusted {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func truncateUA(ua string) string {
	ua = strings.TrimSpace(ua)
	for len(ua) > maxUserAgentLen {
		_, size := utf8.DecodeLastRuneInString(ua)
		if size <= 0 {
			break
		}
		ua = ua[:len(ua)-size]
	}
	return ua
}

func (h *Handlers) logAudit(r *http.Request, entry audit.Entry) {
	ctx := context.Background()
	if r != nil {
		ctx = r.Context()
	}
	h.logAuditCtx(ctx, entry)
}

// logAuditCtx is logAudit for a caller that has the request's context but
// not the request, such as an MCP tool middleware.
func (h *Handlers) logAuditCtx(ctx context.Context, entry audit.Entry) {
	if h.opts.AuditLog == nil {
		return
	}
	stampAudit(ctx, &entry)
	h.opts.AuditLog.Log(entry)
}

// logAuditBatch is logAudit for the several rows of one request, written
// together under one bound.
func (h *Handlers) logAuditBatch(r *http.Request, entries []audit.Entry) {
	if h.opts.AuditLog == nil {
		return
	}
	for i := range entries {
		stampAudit(r.Context(), &entries[i])
	}
	h.opts.AuditLog.LogBatch(r.Context(), entries)
}

// stampAudit adds to entry what ctx says about the request and its caller.
func stampAudit(ctx context.Context, entry *audit.Entry) {
	if m, ok := ClientMetaFromContext(ctx); ok {
		entry.ClientIP = m.IP
		entry.UserAgent = m.UserAgent
		entry.RequestID = m.RequestID
	}
	// The entry is about the authenticated caller (a relayed request's
	// context user is the linked human, carrying the surface as its via
	// principal). An entry naming anyone else keeps what it was given.
	if u := auth.UserFromContext(ctx); u != nil && u.ID == entry.UserID {
		if entry.PrincipalID == "" {
			entry.PrincipalID = u.PrincipalID()
			entry.ViaPrincipalID = u.ViaPrincipalID()
		}
		if entry.ViaExecutionID == "" {
			entry.ViaExecutionID = u.ExecutionID()
		}
	}
}
