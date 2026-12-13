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
	proxyHostsTimeout  = 3 * time.Second
	// proxyHostsMaxAge bounds how long an address is trusted after the last
	// successful lookup: a failed lookup does not mean the ingress is gone,
	// but a pod address can be given to another pod. It covers a few missed
	// refreshes and no more.
	proxyHostsMaxAge = time.Minute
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

// refresh replaces the addresses of every name and family that answers. The
// resolver's "not found" is an answer: the name has no address of that family.
// Any other failure keeps the last answer, which expires after
// proxyHostsMaxAge. Lookups run side by side, so one that hangs does not delay
// the others past their expiry.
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
	lctx, cancel := context.WithTimeout(ctx, proxyHostsTimeout)
	defer cancel()
	ips, err := p.lookup(lctx, key.network, key.name)
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		ips, err = nil, nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.entries[key]
	if err != nil {
		if !e.failed {
			slog.Warn("trusted proxy lookup failed; keeping the last answer", "host", key.name, "network", key.network, "error", err, "max_age", proxyHostsMaxAge)
		}
		e.failed = true
	} else {
		if e.failed {
			slog.Info("trusted proxy lookup recovered", "host", key.name, "network", key.network)
		}
		e = proxyHostEntry{ips: ips, seenAt: p.now()}
	}
	p.entries[key] = e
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
