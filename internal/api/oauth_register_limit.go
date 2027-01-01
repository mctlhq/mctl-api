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
	"errors"
	"net"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/auth/clientstore"
)

// newClientsPerHour caps how many NEW dynamic clients one address may create
// per hour, per process. The per-minute limit on the route is sized for a
// desktop client that fans out across processes on a cold start, so on its own
// it allows 1800 registrations an hour, sustained. This leaves room for
// several such starts in an hour and for a platform that registers many
// connectors from few addresses.
const newClientsPerHour = 60

// newClientsPerHourUnidentified caps the one bucket that stands in for all
// callers who cannot be told apart behind a proxy (see newClientLimitKey). It
// is shared, so it is larger than one caller's.
const newClientsPerHourUnidentified = 5 * newClientsPerHour

// unidentifiedKey is that bucket. It is not an address, so it cannot collide
// with a caller's.
const unidentifiedKey = "unidentified"

// newClientLimit is the number of slots of key.
func newClientLimit(key string) int {
	if key == unidentifiedKey {
		return newClientsPerHourUnidentified
	}
	return newClientsPerHour
}

// newClientsRetryAfter is the Retry-After, in seconds, of a refused one.
var newClientsRetryAfter = strconv.Itoa(int(time.Hour.Seconds()))

// newClientLimiter applies newClientLimit as an exact sliding window: it
// keeps the time of every slot taken in the last hour, so no hour, wherever it
// starts, holds more than that many of them. That is at most that many
// entries for each address that created a client recently.
type newClientLimiter struct {
	mu     sync.Mutex
	now    func() time.Time
	taken  map[string][]newClientSlot // oldest first
	lastID uint64
	swept  time.Time
}

type newClientSlot struct {
	id uint64
	at time.Time
}

func newRegistrationLimiter() *newClientLimiter {
	return &newClientLimiter{now: time.Now, taken: map[string][]newClientSlot{}}
}

// take takes a slot for key and returns its id, which is never zero. ok is
// false, and nothing is taken, when key has none left.
func (l *newClientLimiter) take(key string) (id uint64, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	// Addresses that stopped registering are forgotten.
	if now.Sub(l.swept) >= time.Hour {
		for k := range l.taken {
			l.expire(k, now)
		}
		l.swept = now
	}
	slots := l.expire(key, now)
	if len(slots) >= newClientLimit(key) {
		return 0, false
	}
	l.lastID++
	l.taken[key] = append(slots, newClientSlot{id: l.lastID, at: now})
	return l.lastID, true
}

// full reports whether take would refuse key. It takes nothing.
func (l *newClientLimiter) full(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.expire(key, l.now())) >= newClientLimit(key)
}

// release gives back the slot take returned as id, and no other. It does
// nothing when that slot has already left the window.
func (l *newClientLimiter) release(key string, id uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.keep(key, slices.DeleteFunc(l.taken[key], func(s newClientSlot) bool { return s.id == id }))
}

// expire drops key's slots that are an hour old and returns the rest. l.mu
// must be held.
func (l *newClientLimiter) expire(key string, now time.Time) []newClientSlot {
	slots := l.taken[key]
	old := 0
	for old < len(slots) && now.Sub(slots[old].at) >= time.Hour {
		old++
	}
	return l.keep(key, slots[old:])
}

// keep stores key's slots, dropping the entry when there are none. l.mu must
// be held.
func (l *newClientLimiter) keep(key string, slots []newClientSlot) []newClientSlot {
	if len(slots) == 0 {
		delete(l.taken, key)
		return nil
	}
	l.taken[key] = slots
	return slots
}

// sharedAddressSpace is 100.64.0.0/10 (RFC 6598): carrier NAT, and the
// in-cluster range of some networks. Like a private address, it does not
// identify a caller.
var sharedAddressSpace = &net.IPNet{IP: net.IPv4(100, 64, 0, 0).To4(), Mask: net.CIDRMask(10, 32)}

// newClientLimitKey returns the bucket r's new registrations count against.
// ok is false when they count against none. A private, shared, loopback,
// link-local or unparseable address does not identify one caller: it is an
// in-cluster peer or an ingress that is not recognised as a proxy. An IPv6
// caller is counted by /64, the smallest block normally assigned to one
// subscriber.
//
// With no proxy declared, such an address is not counted: every caller may be
// behind it, and an hourly budget shared by all of them would let one lock the
// others out for an hour. The per-minute limit still covers those requests.
//
// With a proxy declared (behindProxy), callers are expected to arrive with
// their own addresses, and one that does not may be any public caller behind
// an ingress the configuration does not recognise yet or any more: a failed
// or not yet repeated lookup, a replaced pod, a stale range. Those count
// against one bounded bucket instead of against nothing.
func newClientLimitKey(r *http.Request, behindProxy bool) (key string, ok bool) {
	addr, err := keyByTrustedIP(r)
	if err != nil {
		return "", false
	}
	ip := net.ParseIP(addr)
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || sharedAddressSpace.Contains(ip) {
		if behindProxy {
			return unidentifiedKey, true
		}
		return "", false
	}
	if ip.To4() == nil {
		ip = ip.Mask(net.CIDRMask(64, 128))
	}
	return ip.String(), true
}

// registerDynamicClient registers the client unless r's bucket (see
// newClientLimitKey) has no slot left; limited reports that refusal. The limit
// is applied by the write itself and only to a registration that creates a
// client: a repeat of a stored one adds no row, and platforms that register
// the same client for every user do so from a few shared addresses.
//
// An address with no slot left is refused before the store is written to,
// when the client is known to be missing. If that cannot be read, the write
// decides.
//
// A slot taken for a write that certainly stored nothing is given back. It
// stays taken when the outcome is unknown: the client may have been created.
func (h *Handlers) registerDynamicClient(r *http.Request, name string, redirectURIs []string) (client auth.RegisteredClient, limited bool, err error) {
	var admit func() bool
	var slot uint64 // zero while none is taken
	key, counted := newClientLimitKey(r, h.opts.proxyTrust().declared())
	if counted {
		if h.newClients.full(key) && h.opts.OAuthServer.DynamicClientMissing(r.Context(), name, redirectURIs) {
			return client, true, nil
		}
		admit = func() (ok bool) {
			slot, ok = h.newClients.take(key)
			return ok
		}
	}
	client, err = h.opts.OAuthServer.RegisterDynamicClientWithin(r.Context(), name, redirectURIs, admit)
	if errors.Is(err, clientstore.ErrNotAdmitted) {
		return client, true, nil
	}
	if slot != 0 && errors.Is(err, clientstore.ErrNotStored) {
		h.newClients.release(key, slot)
	}
	return client, false, err
}
