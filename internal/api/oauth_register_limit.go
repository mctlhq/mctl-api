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
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/httprate"
	"golang.org/x/sync/singleflight"

	"github.com/mctlhq/mctl-api/internal/auth"
)

// newClientsPerHour caps how many NEW dynamic clients one address may create
// per hour, per process. The per-minute limit on the route is sized for a
// desktop client that fans out across processes on a cold start, so on its own
// it allows 1800 registrations an hour, sustained. This leaves room for
// several such starts in an hour and for a platform that registers many
// connectors from few addresses.
const newClientsPerHour = 60

// newClientsRetryAfter is the Retry-After, in seconds, of a refused one.
var newClientsRetryAfter = strconv.Itoa(int(time.Hour.Seconds()))

// registrationLimiter applies newClientsPerHour. inFlight makes concurrent
// registrations of the same client from one address one registration, so a
// client that fans out across processes spends one slot, not one per process.
type registrationLimiter struct {
	rate     *httprate.RateLimiter
	inFlight singleflight.Group
}

func newRegistrationLimiter() *registrationLimiter {
	return &registrationLimiter{rate: httprate.NewRateLimiter(newClientsPerHour, time.Hour,
		// No headers: the route's per-minute limiter reports X-RateLimit-*,
		// and the handler sets Retry-After.
		httprate.WithResponseHeaders(httprate.ResponseHeaders{}))}
}

// sharedAddressSpace is 100.64.0.0/10 (RFC 6598): carrier NAT, and the
// in-cluster range of some networks. Like a private address, it does not
// identify a caller.
var sharedAddressSpace = &net.IPNet{IP: net.IPv4(100, 64, 0, 0).To4(), Mask: net.CIDRMask(10, 32)}

// newClientLimitKey returns the bucket r's new registrations count against.
// ok is false when the address does not identify one caller: a private,
// shared, loopback or unparseable address is an in-cluster peer or an ingress that is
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
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || sharedAddressSpace.Contains(ip) {
		return "", false
	}
	if ip.To4() == nil {
		ip = ip.Mask(net.CIDRMask(64, 128))
	}
	return ip.String(), true
}

// registerDynamicClient registers the client unless r's address has already
// created newClientsPerHour of them; limited reports that refusal. Only a
// registration that would create a client counts: a repeat of a stored one
// adds no row, and platforms that register the same client for every user do
// so from a few shared addresses.
func (h *Handlers) registerDynamicClient(w http.ResponseWriter, r *http.Request, name string, redirectURIs []string) (client auth.RegisteredClient, limited bool, err error) {
	o := h.opts.OAuthServer
	key, counted := newClientLimitKey(r)
	if !counted {
		client, err = o.RegisterDynamicClient(name, redirectURIs)
		return client, false, err
	}
	register := func() (auth.RegisteredClient, bool, error) {
		creates, err := o.CreatesDynamicClient(context.WithoutCancel(r.Context()), name, redirectURIs)
		if err != nil {
			// Not counted: retries during a database outage must not use up
			// the hour that follows it, nor may a stored client be refused.
			// The registration below reports the outage itself.
			slog.Warn("oauth: new-client limit skipped", "error", err)
		} else if creates && h.newClients.rate.OnLimit(w, r, key) {
			return auth.RegisteredClient{}, true, nil
		}
		c, err := o.RegisterDynamicClient(name, redirectURIs)
		return c, false, err
	}
	id, stable := o.DynamicClientID(name, redirectURIs)
	if !stable {
		return register()
	}
	type outcome struct {
		client  auth.RegisteredClient
		limited bool
	}
	v, err, _ := h.newClients.inFlight.Do(key+" "+id, func() (any, error) {
		c, limited, err := register()
		return outcome{c, limited}, err
	})
	out, _ := v.(outcome)
	return out.client, out.limited, err
}
