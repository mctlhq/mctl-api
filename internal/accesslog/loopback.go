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

package accesslog

import (
	"crypto/rand"
	"crypto/subtle"
	"net"
	"net/http"
)

// An MCP tool reaches the REST API over loopback. These headers carry the
// outer request's origin across that hop, so the REST access record and the
// audit event name the real client and not 127.0.0.1. They are believed only
// with the per-process secret: nothing outside this process can produce it.
const (
	headerSecret    = "X-Mctl-Loopback-Secret" //nolint:gosec // header name, not a credential
	headerClientIP  = "X-Mctl-Loopback-Client-Ip"
	headerUserAgent = "X-Mctl-Loopback-User-Agent"
	headerRequestID = "X-Mctl-Loopback-Request-Id"
)

var loopbackSecret = rand.Text()

// ForwardLoopback stamps req with the client meta of its context. A request
// whose target is not loopback is left alone, so the secret never leaves the
// process, and so is one that followed a redirect to another scheme, host or
// port, where something other than this API may be listening.
func ForwardLoopback(req *http.Request) {
	m, ok := ClientMetaFrom(req.Context())
	if !ok || !isLoopbackHost(req.URL.Hostname()) || redirectedAway(req) {
		return
	}
	req.Header.Set(headerSecret, loopbackSecret)
	req.Header.Set(headerClientIP, m.IP)
	req.Header.Set(headerUserAgent, m.UserAgent)
	req.Header.Set(headerRequestID, m.RequestID)
}

// redirectedAway reports whether req is a redirect that no longer goes to the
// scheme, host and port of the request first sent, or whose origin cannot be
// told.
func redirectedAway(req *http.Request) bool {
	first := req
	for first.Response != nil {
		if first = first.Response.Request; first == nil {
			return true
		}
	}
	return first.URL.Scheme != req.URL.Scheme || first.URL.Host != req.URL.Host
}

// Forwarded returns the client meta ForwardLoopback put on r. The caller must
// also require a loopback transport peer.
func Forwarded(r *http.Request) (ClientMeta, bool) {
	got := r.Header.Get(headerSecret)
	if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(loopbackSecret)) != 1 {
		return ClientMeta{}, false
	}
	return ClientMeta{
		IP:        r.Header.Get(headerClientIP),
		UserAgent: r.Header.Get(headerUserAgent),
		RequestID: r.Header.Get(headerRequestID),
		Loopback:  true,
	}, true
}

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
