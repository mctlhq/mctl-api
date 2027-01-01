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
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/mctlhq/mctl-api/internal/accesslog"
	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/secretscan"
)

const maxUserAgentLen = 512

// ClientMeta is the request identity recorded on access records and audit
// events.
type ClientMeta = accesslog.ClientMeta

// ParseTrustedProxyCIDRs parses a comma-separated list of CIDRs or bare IPs
// (bare IPv4 becomes /32, IPv6 /128). Empty input yields a nil list.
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

// proxyUnconfirmedKey marks a request whose address was resolved while some
// trusted proxy name was unconfirmed.
type proxyUnconfirmedKey struct{}

func proxyUnconfirmed(ctx context.Context) bool {
	v, _ := ctx.Value(proxyUnconfirmedKey{}).(bool)
	return v
}

func clientMetaMiddleware(trust ProxyTrust) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// One view of the proxy names for the whole request: a refresh
			// must not change what is known between resolving the address
			// and judging it.
			trust := trust
			trust.Hosts = trust.Hosts.snapshot()
			var meta ClientMeta
			if fwd, ok := accesslog.Forwarded(r); ok && isLoopbackRemote(r) {
				// An MCP tool's loopback call: the origin is the outer
				// request's.
				meta = fwd
			} else {
				meta = ClientMeta{
					IP:        clientIP(r, trust),
					UserAgent: truncateUA(withoutCredential(r, r.UserAgent())),
					RequestID: accesslog.SafeRequestID(withoutCredential(r, middleware.GetReqID(r.Context()))),
				}
			}
			ctx := accesslog.WithClientMeta(r.Context(), meta)
			if trust.Hosts.Unconfirmed() {
				ctx = context.WithValue(ctx, proxyUnconfirmedKey{}, true)
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// ClientMetaFromContext returns the meta resolved by clientMetaMiddleware:
// the client IP (see clientIP), the user agent and the request ID.
func ClientMetaFromContext(ctx context.Context) (ClientMeta, bool) {
	return accesslog.ClientMetaFrom(ctx)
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

// cfConnectingIP is the header Cloudflare sets to the address of the client
// that connected to it, overwriting anything the client sent.
const cfConnectingIP = "Cf-Connecting-Ip"

// clientIP is the address of the client of r. It believes a header only for
// the hop that wrote it:
//
//   - the transport peer, unless it is a trusted proxy;
//   - else the rightmost X-Forwarded-For entry that is not itself a trusted
//     proxy, which is the address the proxy saw connect;
//   - and only when that address is inside the trusted edge ranges, the
//     single Cf-Connecting-Ip value the edge set.
//
// A request that reaches the proxy without passing the edge therefore cannot
// name its own address with either header.
func clientIP(r *http.Request, trust ProxyTrust) string {
	host := remoteHost(r.RemoteAddr)
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if !trust.isProxy(ip) {
		return ip.String()
	}
	hop := forwardedHop(strings.Join(r.Header.Values("X-Forwarded-For"), ","), trust)
	if hop == nil {
		return ip.String()
	}
	if ipIn(trust.Edge, hop) {
		if v := r.Header.Values(cfConnectingIP); len(v) == 1 {
			if client := net.ParseIP(strings.TrimSpace(v[0])); client != nil {
				return client.String()
			}
		}
	}
	return hop.String()
}

func remoteHost(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

// forwardedHop walks X-Forwarded-For right to left: each proxy appends the
// peer that connected to it, so the rightmost entry that is not a trusted
// proxy is the last one a trusted party wrote. Entries to its left are
// supplied by the client and are never read. An address in the edge ranges is
// the edge even when a proxy range holds it too. An entry that is not an
// address ends the walk: what is left of it cannot be attributed to a proxy.
func forwardedHop(xff string, trust ProxyTrust) net.IP {
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		ip := net.ParseIP(strings.TrimSpace(parts[i]))
		if ip == nil {
			return nil
		}
		if trust.isProxy(ip) && !ipIn(trust.Edge, ip) {
			continue
		}
		return ip
	}
	return nil
}

func ipIn(nets []*net.IPNet, ip net.IP) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// agentRunTokenShape is the one credential format of this service that
// secretscan does not know. A whole token (32 random bytes, 43 base64url
// characters) is matched wherever it stands, even glued to other text. A
// shorter piece of one is matched only at a word boundary, which keeps words
// such as "smart_client-..." readable.
var agentRunTokenShape = regexp.MustCompile(auth.AgentRunTokenPrefix + `[A-Za-z0-9_-]{43}|\b` + auth.AgentRunTokenPrefix + `[A-Za-z0-9_-]{20,}`)

// minCredentialLen keeps a trivially short Authorization value from matching
// ordinary text; no credential AuthMiddleware accepts is that short.
const minCredentialLen = 8

// withoutCredential replaces a value that repeats the request's bearer token or
// holds something shaped like a credential: the user agent and the request id
// are the caller's own text, and both are written to the access log and to
// audit records. It looks at the whole value, before any truncation could leave
// a part of a token behind. A secret of no known shape that is not the
// request's own token cannot be told from ordinary text.
func withoutCredential(r *http.Request, v string) string {
	token := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if len(token) >= minCredentialLen && strings.Contains(v, token) {
		return "redacted"
	}
	if _, found := secretscan.Scan([]byte(v)); found || agentRunTokenShape.MatchString(v) {
		return "redacted"
	}
	return v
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
