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
	"errors"
	"log/slog"
	"maps"
	"net"
	"strings"
	"sync"
	"time"
)

// ProxyTrust says which addresses may speak for a client: the ingress, by
// static range or by resolved name, and the CDN edge in front of it.
type ProxyTrust struct {
	CIDRs []*net.IPNet
	Hosts *ProxyHosts
	Edge  []*net.IPNet
}

func (o Options) proxyTrust() ProxyTrust {
	return ProxyTrust{CIDRs: o.TrustedProxyCIDRs, Hosts: o.TrustedProxyHosts, Edge: o.TrustedEdgeCIDRs}
}

func (t ProxyTrust) isProxy(ip net.IP) bool {
	return ipIn(t.CIDRs, ip) || t.Hosts.Contains(ip)
}

const (
	proxyHostsInterval = 10 * time.Second
	// One refresh asks proxyHostsAttempts times, so that a single lost
	// packet does not drop the ingress.
	proxyHostsTimeout  = 2 * time.Second
	proxyHostsAttempts = 2
	// proxyHostsMaxAge bounds how long an answer is trusted when no refresh
	// completes at all.
	proxyHostsMaxAge = 30 * time.Second
)

// ProxyHosts is the set of addresses behind one or more DNS names (a headless
// Service of the ingress), kept current by Run.
type ProxyHosts struct {
	names  []string
	lookup proxyLookup
	now    func() time.Time

	mu      sync.RWMutex
	entries map[proxyHostKey]proxyHostEntry
}

// proxyLookup resolves one address family of a name: network is "ip4" or
// "ip6".
type proxyLookup func(ctx context.Context, network, host string) ([]net.IP, error)

// The families are resolved apart. A combined lookup succeeds with the
// addresses of one when the query for the other fails, which would read a
// failure as "those pods are gone".
var proxyFamilies = []string{"ip4", "ip6"}

type proxyHostKey struct{ name, network string }

type proxyHostEntry struct {
	ips    []net.IP
	seenAt time.Time
	failed bool
}

// NewProxyHosts parses a comma-separated list of fully qualified DNS names
// and resolves them once. An empty list yields nil, which trusts nothing.
//
// Every name is looked up rooted (with a trailing dot). With the resolver's
// search list, a failure on the candidate that does exist can be reported as
// "not found" from a later one, which would read as "those pods are gone".
func NewProxyHosts(ctx context.Context, raw string) *ProxyHosts {
	return newProxyHosts(ctx, raw, net.DefaultResolver.LookupIP, time.Now)
}

func newProxyHosts(ctx context.Context, raw string, lookup proxyLookup, now func() time.Time) *ProxyHosts {
	var names []string
	for _, n := range strings.Split(raw, ",") {
		if n = strings.TrimSuffix(strings.TrimSpace(n), "."); n != "" {
			names = append(names, n+".")
		}
	}
	if len(names) == 0 {
		return nil
	}
	p := &ProxyHosts{names: names, lookup: lookup, now: now, entries: map[proxyHostKey]proxyHostEntry{}}
	p.refresh(ctx)
	for _, name := range p.names {
		if p.answeredEmpty(name) {
			slog.Warn("trusted proxy name has no address; is it fully qualified?", "host", name)
		}
	}
	return p
}

// Run refreshes the addresses until ctx is done.
func (p *ProxyHosts) Run(ctx context.Context) {
	if p == nil {
		return
	}
	t := time.NewTicker(proxyHostsInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.refresh(ctx)
		}
	}
}

// refresh replaces the addresses of every name and family. The resolver's
// "not found" is an answer: the name has no address of that family. Any other
// failure leaves the family unknown, and its earlier addresses stop being
// trusted: a pod address can be given to another pod, which could then write
// the forwarding headers itself. Until a lookup succeeds, a request through
// that ingress is attributed to the ingress pod, as with no trusted proxy, the
// failure is logged, and Unconfirmed bounds new OAuth clients. Lookups run side by side, so one that hangs does not
// delay the others.
func (p *ProxyHosts) refresh(ctx context.Context) {
	var wg sync.WaitGroup
	for _, name := range p.names {
		for _, network := range proxyFamilies {
			wg.Go(func() { p.refreshOne(ctx, proxyHostKey{name, network}) })
		}
	}
	wg.Wait()
}

func (p *ProxyHosts) refreshOne(ctx context.Context, key proxyHostKey) {
	ips, err := p.resolve(ctx, key)

	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.entries[key]
	switch {
	case err != nil:
		if !e.failed {
			slog.Warn("trusted proxy lookup failed; its addresses are not trusted until it succeeds", "host", key.name, "network", key.network, "error", err)
		}
		p.entries[key] = proxyHostEntry{failed: true}
		return
	case e.failed:
		slog.Info("trusted proxy lookup recovered", "host", key.name, "network", key.network)
	case len(e.ips) > 0 && len(ips) == 0:
		slog.Warn("trusted proxy name no longer has an address", "host", key.name, "network", key.network)
	}
	p.entries[key] = proxyHostEntry{ips: ips, seenAt: p.now()}
}

// resolve looks key up, asking again after a failure. "Not found" is returned
// as an empty answer.
func (p *ProxyHosts) resolve(ctx context.Context, key proxyHostKey) (ips []net.IP, err error) {
	for range proxyHostsAttempts {
		lctx, cancel := context.WithTimeout(ctx, proxyHostsTimeout)
		ips, err = p.lookup(lctx, key.network, key.name)
		cancel()
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return nil, nil
		}
		if err == nil {
			return ips, nil
		}
	}
	return nil, err
}

// answeredEmpty reports whether every lookup of name was answered and none
// held an address. A failed lookup is not such an answer.
func (p *ProxyHosts) answeredEmpty(name string) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, network := range proxyFamilies {
		if e := p.entries[proxyHostKey{name, network}]; e.failed || len(e.ips) > 0 {
			return false
		}
	}
	return true
}

// snapshot is a copy that neither a later refresh nor the passing of time
// changes. An entry is replaced, never modified, so a shallow copy will do.
func (p *ProxyHosts) snapshot() *ProxyHosts {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	now := p.now()
	return &ProxyHosts{names: p.names, now: func() time.Time { return now }, entries: maps.Clone(p.entries)}
}

// Unconfirmed reports whether the addresses of some name are not all known: a
// lookup failed or is older than proxyHostsMaxAge, or the name has no address.
// Traffic through that ingress may then not be recognised as proxied. Without
// names there is nothing to confirm.
func (p *ProxyHosts) Unconfirmed() bool {
	if p == nil {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, name := range p.names {
		addresses := 0
		for _, network := range proxyFamilies {
			e := p.entries[proxyHostKey{name, network}]
			if e.failed || p.now().Sub(e.seenAt) > proxyHostsMaxAge {
				return true
			}
			addresses += len(e.ips)
		}
		if addresses == 0 {
			return true
		}
	}
	return false
}

// Contains reports whether ip is a current address of one of the names.
func (p *ProxyHosts) Contains(ip net.IP) bool {
	if p == nil {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, e := range p.entries {
		if p.now().Sub(e.seenAt) > proxyHostsMaxAge {
			continue
		}
		for _, have := range e.ips {
			if have.Equal(ip) {
				return true
			}
		}
	}
	return false
}
