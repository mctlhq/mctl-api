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
	"slices"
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

// ProxyDeclared reports whether the deployment's proxy settings say there is a
// proxy in front, from their raw values: a value that does not parse still
// says so.
func ProxyDeclared(rawCIDRs, rawHosts string) bool {
	return strings.TrimSpace(rawCIDRs) != "" || strings.TrimSpace(rawHosts) != ""
}

// proxyDeclared is whether a proxy is configured, whether or not it is
// currently recognised or its setting could be read.
func (o Options) proxyDeclared() bool {
	return o.ProxyDeclared || len(o.TrustedProxyCIDRs) > 0 || o.TrustedProxyHosts != nil
}

// A link-local address is only meaningful on one link, and neither a DNS answer
// nor a forwarded entry says which, so it is never trusted by name.
func (t ProxyTrust) isProxy(ip net.IP) bool {
	return ipIn(t.CIDRs, ip) || !ip.IsLinkLocalUnicast() && t.Hosts.Contains(ip)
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

// ProxyHosts is the set of addresses behind one or more cluster Services (the
// ingress's headless one), kept current by Run.
type ProxyHosts struct {
	positions map[string]int // name -> 1-based place in the setting
	names     []string
	lookup    proxyLookup
	now       func() time.Time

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

// NewProxyHosts parses a comma-separated list of cluster Service names
// and resolves them once. An entry that is not one is logged and left
// out. A list with no name yields nil, which trusts nothing.
//
// Every name is looked up rooted (with a trailing dot). With the resolver's
// search list, a failure on the candidate that does exist can be reported as
// "not found" from a later one, which would read as "those pods are gone".
func NewProxyHosts(ctx context.Context, raw string) *ProxyHosts {
	return newProxyHosts(ctx, raw, net.DefaultResolver.LookupIP, time.Now)
}

func newProxyHosts(ctx context.Context, raw string, lookup proxyLookup, now func() time.Time) *ProxyHosts {
	// One lookup worker per name: two for the same one could finish out of
	// order and put an older answer back.
	var names []string
	// A name is logged as its place in the setting, never as its text: a
	// secret pasted there can be a well-formed name.
	positions := map[string]int{}
	for i, n := range strings.Split(raw, ",") {
		if n = strings.TrimSpace(n); n == "" {
			continue
		}
		// Anything else is never looked up.
		if !isClusterServiceName(n) {
			slog.Error("TRUSTED_PROXY_HOSTS entry is not a cluster Service name (name.namespace.svc.cluster.local) and is ignored; an address or range belongs in TRUSTED_PROXY_CIDRS", "position", i+1)
			continue
		}
		// DNS names are case-insensitive.
		if n = strings.ToLower(strings.TrimSuffix(n, ".")) + "."; !slices.Contains(names, n) {
			names = append(names, n)
			positions[n] = i + 1
		}
	}
	if len(names) == 0 {
		if strings.TrimSpace(raw) != "" {
			slog.Error("TRUSTED_PROXY_HOSTS is set but holds no cluster Service name; no proxy is trusted by name")
		}
		return nil
	}
	p := &ProxyHosts{names: names, positions: positions, lookup: lookup, now: now, entries: map[proxyHostKey]proxyHostEntry{}}
	p.refresh(ctx)
	return p
}

// clusterSuffix ends the name of every Service in the cluster.
const clusterSuffix = ".svc.cluster.local"

// isClusterServiceName reports whether s is the full name of a Service in this
// cluster ("name.namespace.svc.cluster.local", with or without the trailing
// dot). The setting is for the ingress's headless Service, and accepting
// nothing else keeps a value pasted into it by mistake, such as a token, from
// being sent to an outside name server as a query. Labels are 1 to 63 letters,
// digits, "_" or "-" with no "-" at either end, 253 characters in all.
func isClusterServiceName(s string) bool {
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if len(s) > 253 || !strings.HasSuffix(s, clusterSuffix) {
		return false
	}
	labels := strings.Split(strings.TrimSuffix(s, clusterSuffix), ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range []byte(label) {
			if (c < '0' || c > '9') && (c < 'a' || c > 'z') && c != '_' && c != '-' {
				return false
			}
		}
	}
	return true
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

// refresh replaces the addresses of every name and family. A lookup that gives
// no usable answer leaves the family unknown, and its earlier addresses stop
// being trusted: a pod address can be given to another pod, which could then
// write the forwarding headers itself. The resolver's "not found" is one such
// case, as it does not establish absence. Until a lookup succeeds, a request through that ingress
// is attributed to the ingress pod, as with no trusted proxy, and the failure
// is logged once. An IPv4-only name logs it once for IPv6. Lookups run side by
// side, so one that hangs does not delay the others.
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
			slog.Warn("trusted proxy lookup failed; its addresses are not trusted until it succeeds", "position", p.positions[key.name], "network", key.network, "reason", lookupReason(err))
		}
		p.entries[key] = proxyHostEntry{failed: true}
		return
	case e.failed:
		slog.Info("trusted proxy lookup recovered", "position", p.positions[key.name], "network", key.network)
	case len(e.ips) > 0 && len(ips) == 0:
		slog.Warn("trusted proxy lookup no longer returns an address", "position", p.positions[key.name], "network", key.network)
	}
	p.entries[key] = proxyHostEntry{ips: ips, seenAt: p.now()}
}

// resolve looks key up, asking again after a failure, "not found" included.
func (p *ProxyHosts) resolve(ctx context.Context, key proxyHostKey) (ips []net.IP, err error) {
	for range proxyHostsAttempts {
		lctx, cancel := context.WithTimeout(ctx, proxyHostsTimeout)
		ips, err = p.lookup(lctx, key.network, key.name)
		cancel()
		if err == nil {
			return ips, nil
		}
	}
	return nil, err
}

// lookupReason says why a lookup failed without the name, which the error's own
// text repeats.
func lookupReason(err error) string {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return dnsErr.Err
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	return "lookup error"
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
