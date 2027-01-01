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
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// maxOAuthClientNameLen bounds client_name, in characters. RFC 7591 does
	// not, and the name is stored and later shown on consent pages and in
	// logs. MCP clients use short product names.
	maxOAuthClientNameLen = 256
	// maxOAuthRedirectURIs bounds how many callbacks one registration may
	// carry. MCP clients send a handful at most.
	maxOAuthRedirectURIs = 10
	// maxOAuthRedirectURILen bounds one callback, in bytes. The request body
	// is already capped; this keeps one URI from taking that whole budget.
	maxOAuthRedirectURILen = 2048
)

// validateOAuthRegistrationMetadata returns an RFC 7591 error_description
// when the registration metadata is outside the bounds this server stores,
// or "" when it is acceptable. client_name remains optional.
func validateOAuthRegistrationMetadata(name string, uris []string) string {
	if utf8.RuneCountInString(name) > maxOAuthClientNameLen {
		return "client_name is too long"
	}
	if strings.ContainsFunc(name, isControlOrFormat) {
		return "client_name contains invalid characters"
	}
	if len(uris) > maxOAuthRedirectURIs {
		return "too many redirect_uris"
	}
	for _, uri := range uris {
		if len(uri) > maxOAuthRedirectURILen {
			return "redirect_uri is too long"
		}
	}
	return ""
}

// isControlOrFormat matches control characters (category Cc) and format
// characters (Cf), which include the bidirectional overrides that can make a
// name display as something else.
func isControlOrFormat(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
}

// registrationCallerAttrs are the log attributes that say who sent a
// registration request: the client IP resolved by clientMetaMiddleware and
// the user agent, which is caller-supplied and so is stripped of control and
// format characters and clipped.
func registrationCallerAttrs(r *http.Request) []any {
	ip, ua := remoteHost(r.RemoteAddr), r.UserAgent()
	if m, ok := ClientMetaFromContext(r.Context()); ok {
		ip, ua = m.IP, m.UserAgent
	}
	ua = strings.Map(func(c rune) rune {
		if isControlOrFormat(c) {
			return -1
		}
		return c
	}, strings.ToValidUTF8(ua, ""))
	return []any{"client_ip", truncateEchoedValue(ip), "user_agent", truncateUA(ua)}
}

// redirectHosts returns the distinct hosts of uris, without ports, sorted and
// comma-joined, for the registration audit row. The host is enough to tell a
// loopback registration from an allowlisted callback; the path and query stay
// out of the durable record. A URI with no host contributes "invalid".
func redirectHosts(uris []string) string {
	seen := map[string]bool{}
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			seen["invalid"] = true
			continue
		}
		seen[strings.ToLower(truncateEchoedValue(u.Hostname()))] = true
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	slices.Sort(out)
	return strings.Join(out, ",")
}
