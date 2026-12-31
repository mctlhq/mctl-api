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
	"net"
	"net/http"
	"time"

	"github.com/go-chi/httprate"
)

// newClientsPerHour caps how many NEW dynamic clients one address may create
// per hour, per process. The per-minute limit on the route is sized for a
// desktop client that fans out across processes on a cold start, so on its own
// it allows 1800 registrations an hour, sustained. This leaves room for
// several such starts in an hour and for a platform that registers many
// connectors from few addresses.
const newClientsPerHour = 60

func newClientLimiter() *httprate.RateLimiter {
	return httprate.NewRateLimiter(newClientsPerHour, time.Hour,
		// The route's per-minute limiter already reports X-RateLimit-*.
		httprate.WithResponseHeaders(httprate.ResponseHeaders{RetryAfter: "Retry-After"}))
}

// newClientLimitKey returns the bucket r's new registrations count against.
// ok is false when the address does not identify one caller: a private,
// loopback or unparseable address is an in-cluster peer or an ingress that is
// not a trusted proxy, and an hourly budget shared by everyone behind it would
// let one caller lock the others out for an hour. The per-minute limit still
// covers those requests. An IPv6 caller is counted by /64, the smallest block
// normally assigned to one subscriber.
func newClientLimitKey(r *http.Request) (key string, ok bool) {
	addr, err := keyByTrustedIP(r)
	if err != nil {
		return "", false
	}
	ip := net.ParseIP(addr)
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return "", false
	}
	if ip.To4() == nil {
		ip = ip.Mask(net.CIDRMask(64, 128))
	}
	return ip.String(), true
}

// newClientLimited reports whether r may not create another client, and
// counts it if it may.
func (h *Handlers) newClientLimited(w http.ResponseWriter, r *http.Request) bool {
	key, ok := newClientLimitKey(r)
	return ok && h.newClients.OnLimit(w, r, key)
}
