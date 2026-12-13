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
	// but a pod address can be given to another pod.
	proxyHostsMaxAge = 5 * time.Minute
)

// ProxyHosts is the set of addresses behind one or more DNS names (a headless
// Service of the ingress), kept current by Run.
type ProxyHosts struct {
	names  []string
	lookup func(ctx context.Context, host string) ([]net.IP, error)
	now    func() time.Time

	mu      sync.RWMutex
	entries map[string]proxyHostEntry
}

type proxyHostEntry struct {
	ips    []net.IP
	seenAt time.Time
	failed bool
}

// NewProxyHosts parses a comma-separated list of DNS names and resolves them
// once. An empty list yields nil, which trusts nothing.
func NewProxyHosts(ctx context.Context, raw string) *ProxyHosts {
	return newProxyHosts(ctx, raw, func(ctx context.Context, host string) ([]net.IP, error) {
		return net.DefaultResolver.LookupIP(ctx, "ip", host)
	}, time.Now)
}

func newProxyHosts(ctx context.Context, raw string, lookup func(context.Context, string) ([]net.IP, error), now func() time.Time) *ProxyHosts {
	var names []string
	for _, n := range strings.Split(raw, ",") {
		if n = strings.TrimSpace(n); n != "" {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return nil
	}
	p := &ProxyHosts{names: names, lookup: lookup, now: now, entries: map[string]proxyHostEntry{}}
	p.refresh(ctx)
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

// refresh replaces the addresses of every name that answers. One that does
// not keeps its last answer, which expires after proxyHostsMaxAge.
func (p *ProxyHosts) refresh(ctx context.Context) {
	for _, name := range p.names {
		lctx, cancel := context.WithTimeout(ctx, proxyHostsTimeout)
		ips, err := p.lookup(lctx, name)
		cancel()

		p.mu.Lock()
		e := p.entries[name]
		if err != nil {
			if !e.failed {
				slog.Warn("trusted proxy lookup failed; keeping the last answer", "host", name, "error", err, "max_age", proxyHostsMaxAge)
			}
			e.failed = true
		} else {
			if e.failed {
				slog.Info("trusted proxy lookup recovered", "host", name)
			}
			e = proxyHostEntry{ips: ips, seenAt: p.now()}
		}
		p.entries[name] = e
		p.mu.Unlock()
	}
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
