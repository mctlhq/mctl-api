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

package auth

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// Agent Connect (mctl-api#1230, slice M1b #1236). The Connect endpoint is a
// second MCP surface on a reserved host with its own RFC 8707 resource. The
// values are code constants, never settings: no environment variable can
// move them.
const (
	// ConnectHost is the reserved host of the Connect endpoint.
	ConnectHost = "connect.mctl.ai"
	// ConnectBaseURL is the canonical origin of the Connect endpoint.
	ConnectBaseURL = "https://connect.mctl.ai"
	// ConnectResource is the RFC 8707 resource of the Connect MCP endpoint.
	// The Connect access audience equals it.
	ConnectResource = "https://connect.mctl.ai/mcp"
	// ConnectMetadataURL is the protected-resource metadata of the Connect
	// MCP endpoint, named by its 401 challenge.
	ConnectMetadataURL = "https://connect.mctl.ai/.well-known/oauth-protected-resource/mcp"
)

// ErrConnectNotReady: the Connect resource was requested while Connect is
// not ready. It is an invalid_target, so nothing is minted.
var ErrConnectNotReady = fmt.Errorf("%w: connect resource not ready", ErrInvalidTarget)

// NormalizeConnectHost classifies a Host header value. isConnect reports
// that the hostname is the reserved Connect host; ok is false when that value
// is malformed for the reserved host: a port other than 443, an empty port, a
// trailing dot or an unparsable value. Matching is case-insensitive and an
// explicit :443 is stripped. Every other host is (false, true). It depends on
// no setting.
func NormalizeConnectHost(raw string) (isConnect bool, ok bool) {
	h := strings.ToLower(strings.TrimSpace(raw))
	host, port, hasPort := h, "", false
	if strings.Contains(h, ":") {
		if strings.HasPrefix(h, "[") {
			// A bracketed IPv6 literal is never the reserved host.
			return false, true
		}
		hh, pp, err := net.SplitHostPort(h)
		if err != nil {
			// A colon the parser cannot split: malformed only when it
			// still looks like the reserved host.
			base, _, _ := strings.Cut(h, ":")
			if strings.TrimSuffix(base, ".") == ConnectHost {
				return true, false
			}
			return false, true
		}
		host, port, hasPort = hh, pp, true
	}
	if strings.TrimSuffix(host, ".") != ConnectHost {
		return false, true
	}
	if host != ConnectHost {
		return true, false
	}
	if hasPort && port != "443" {
		return true, false
	}
	return true, true
}

// connectNames reports whether the value names the Connect resource or host.
func connectNames(v string) bool {
	if v == "" {
		return false
	}
	if normalizeIssuer(v) == normalizeIssuer(ConnectResource) {
		return true
	}
	u, err := url.Parse(strings.TrimSpace(v))
	if err != nil {
		return strings.Contains(strings.ToLower(v), ConnectHost)
	}
	return strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), ConnectHost)
}

// ValidateConnectCollisions refuses a configuration in which another
// resource, the access audience or the base URL equals the Connect resource
// or names the Connect host.
func (s *OAuthServer) ValidateConnectCollisions() error {
	check := func(name, v string) error {
		if connectNames(v) {
			return fmt.Errorf("%s %q equals the Connect resource or names the Connect host %s", name, v, ConnectHost)
		}
		return nil
	}
	for _, c := range []struct{ name, v string }{
		{"BaseURL", s.BaseURL},
		{"BaseURL /mcp endpoint", strings.TrimSuffix(s.BaseURL, "/") + "/mcp"},
		{"access audience", s.accessAudience()},
		{"OAUTH_SUPPORT_RESOURCE", s.SupportResource},
		{"GLOVO_MCP_RESOURCE", s.GlovoResource},
		{"GLOVO_LINK_RESOURCE", s.GlovoLinkResource},
	} {
		if err := check(c.name, c.v); err != nil {
			return err
		}
	}
	for _, d := range s.DownstreamResources {
		if err := check("OAUTH_MCP_RESOURCES entry", d.Resource); err != nil {
			return err
		}
	}
	return nil
}

type resourceMetadataKey struct{}

// WithResourceMetadataURL makes the shared auth middleware's 401 name url as
// its resource_metadata hint instead of the main host's document. Without the
// value the 401 is unchanged.
func WithResourceMetadataURL(ctx context.Context, url string) context.Context {
	return context.WithValue(ctx, resourceMetadataKey{}, url)
}

func resourceMetadataURLFromContext(ctx context.Context) string {
	v, _ := ctx.Value(resourceMetadataKey{}).(string)
	return v
}
