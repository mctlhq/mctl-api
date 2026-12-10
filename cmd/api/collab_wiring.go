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

package main

import (
	"context"
	"log/slog"
	"time"

	mctlapi "github.com/mctlhq/mctl-api/internal/api"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/auth/flowstore"
	"github.com/mctlhq/mctl-api/internal/collab"
	mctlmcp "github.com/mctlhq/mctl-api/internal/mcp"
)

// collabPurgeInterval is how often snapshot and request content that is due is
// deleted.
const collabPurgeInterval = time.Hour

// collabDeps is what the Agent Connect surface needs of the rest of the
// process.
type collabDeps struct {
	Config config
	Env    collabEnv
	OAuth  *auth.OAuthServer
	Basket *mctlapi.GlovoBasketRoutes
	// MCP builds the Connect MCP handler. Its feature switches are set here,
	// before that, so it must not have built a Connect registry yet.
	MCP        *mctlmcp.Server
	Roles      collab.OwnerRoleReader
	Principals auth.PrincipalResolver
	Authz      *auth.PrincipalAuthz
	Flow       flowstore.Store
	Failures   *storeInitFailures
	// PurgeEvery replaces collabPurgeInterval in tests.
	PurgeEvery time.Duration
}

// collabSurface is the wired Agent Connect surface.
type collabSurface struct {
	routes    *mctlapi.ConnectRoutes
	store     mctlapi.CollabStore
	pages     *mctlapi.CollabPagesOptions
	snapshots collab.SnapshotService
	inbox     collab.InboxService
	close     func()
}

// apply sets the router options of the surface.
func (c *collabSurface) apply(o *mctlapi.Options) {
	o.Connect = c.routes
	o.CollabStore = c.store
	o.CollabPages = c.pages
	o.CollabSnapshots = c.snapshots
	o.CollabInbox = c.inbox
}

// Close stops the purge loop, waits for it and releases the store.
func (c *collabSurface) Close() { c.close() }

// wireCollab builds Agent Connect (mctl-api#1245, #1231, #1232) for main and for
// the boot tests. The order matters, because the Connect MCP registry is fixed when
// its handler is built: the flags; the store with the options of the enabled
// features; the readiness of Connect; the decide pages; whether a feature is
// mounted; what a mounted feature adds to the API, the pages and the registry;
// and only then the handler.
//
// The question inbox rests on published snapshots: it is mounted only if they
// are, and only if its own schema step succeeded; Connect and the snapshots do
// not depend on that step. Only then does the store read snapshots for it and allow the operation
// of asking.
//
// The purge of snapshot and request content runs on ctx whenever the store was
// built, whatever is enabled or ready: turning a flag off must not keep content
// past its retention. It starts once the store has its features, since the
// request purge reads what they set.
func wireCollab(ctx context.Context, d collabDeps) (*collabSurface, error) {
	var store *collab.Store
	var storeErr error
	stop := func() {}
	if d.Env.Enabled {
		opts := []collab.Option{collab.WithOwnerRoleReader(d.Roles)}
		if d.Env.Snapshots {
			opts = append(opts, collab.WithSnapshots())
		}
		if d.Env.Inbox {
			opts = append(opts, collab.WithInbox())
		}
		initCtx, cancel := context.WithTimeout(ctx, storeInitBudget)
		store, storeErr = initStore(initCtx, d.Failures, "collaboration", func(ctx context.Context) (*collab.Store, error) {
			return collab.NewStore(ctx, d.Env.DBURL, opts...)
		})
		cancel()
		if storeErr != nil {
			slog.Error("collaboration store init failed; connect not ready", "error", storeErr)
			store = nil
		}
		if store != nil && store.InboxSchemaError() != nil {
			slog.Error("collab inbox schema failed", "error", store.InboxSchemaError())
		}
	}

	in := connectInputs{
		Enabled:       d.Env.Enabled,
		PrincipalMode: d.Config.tenantAuthzMode() == mctlapi.TenantAuthzPrincipal && d.Principals != nil,
		StoreErr:      storeErr,
	}
	// A nil store must stay a nil interface.
	var pageStore mctlapi.CollabPageStore
	if store != nil {
		in.Store, pageStore = store, store
	}
	ready, reason := deriveConnectReady(in)
	pages := collabPagesOptions(d.Config, d.Env, ready, d.Principals, d.Authz, d.Flow, pageStore)

	out := &collabSurface{pages: pages}
	// unmountable is why no feature that has a decide page can be mounted.
	var unmountable string
	switch {
	case !ready:
		unmountable = "connect is not ready: " + reason
	case !d.Env.UIEnabled:
		unmountable = "COLLAB_UI_ENABLED not true"
	case pages == nil:
		unmountable = "the decide pages are not configured; see \"collab decide pages disabled\""
	}
	if d.Env.Snapshots {
		if unmountable != "" {
			logSnapshotsNotMounted(unmountable)
		} else {
			out.snapshots = store
			pages.Publications = store
			d.MCP.EnableConnectSnapshots()
			slog.Info("collab snapshots mounted")
		}
	}
	if d.Env.Inbox {
		switch {
		case !d.Env.Snapshots:
			logInboxNotMounted("COLLAB_SNAPSHOTS_ENABLED not true")
		case unmountable != "":
			logInboxNotMounted(unmountable)
		case store.InboxSchemaError() != nil:
			logInboxNotMounted("the inbox schema step failed; see \"collab inbox schema failed\"")
		default:
			store.SetSnapshotGate(collab.PublishedSnapshotGate())
			store.EnableAskOperation()
			out.inbox = store
			pages.Replies = store
			d.MCP.EnableConnectInbox()
			slog.Info("collab inbox mounted")
		}
	}

	if store != nil {
		every := d.PurgeEvery
		if every <= 0 {
			every = collabPurgeInterval
		}
		stopPurge := startCollabPurge(ctx, store, every)
		stop = func() {
			stopPurge()
			store.Close()
		}
	}
	out.close = stop

	routes, connectStore, err := configureConnect(d.OAuth, d.Basket, d.MCP.NewConnectStreamableHTTPHandler(), in)
	if err != nil {
		stop()
		return nil, err
	}
	out.routes, out.store = connectWithPages(routes, pages), connectStore
	return out, nil
}

// logSnapshotsNotMounted is the one line of a snapshot flag that is on without
// effect on the surface.
func logSnapshotsNotMounted(reason string) {
	slog.Error("collab snapshots not mounted", "reason", reason)
}

// logInboxNotMounted is the same line of the inbox flag.
func logInboxNotMounted(reason string) {
	slog.Error("collab inbox not mounted", "reason", reason)
}

// collabPurger is what the purge loop needs of the store.
type collabPurger interface {
	PurgeSnapshotContent(ctx context.Context) (int64, error)
	PurgeRequestContent(ctx context.Context) (int64, error)
}

// startCollabPurge runs the purge now and then every interval, until ctx ends
// or the returned stop is called. stop returns once the loop has ended.
func startCollabPurge(ctx context.Context, p collabPurger, every time.Duration) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for ctx.Err() == nil {
			purgeCollabOnce(ctx, p)
			select {
			case <-ctx.Done():
			case <-ticker.C:
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

// purgeCollabOnce is one run of both purges. A failure is logged and left to the
// next run: it stops neither the other purge, the process nor the loop. A count
// covers what is known to be committed, also beside a failure.
func purgeCollabOnce(ctx context.Context, p collabPurger) {
	n, err := p.PurgeSnapshotContent(ctx)
	if n > 0 {
		slog.Info("collab snapshot purge deleted content", "snapshots", n)
	}
	// A run cut short by the shutdown is not a failure of a purge.
	if err != nil && ctx.Err() == nil {
		slog.Error("collab snapshot purge failed", "error", err)
	}
	if ctx.Err() != nil {
		return
	}
	n, err = p.PurgeRequestContent(ctx)
	if n > 0 {
		slog.Info("collab request purge deleted content", "requests", n)
	}
	if err != nil && ctx.Err() == nil {
		slog.Error("collab request purge failed", "error", err)
	}
}
