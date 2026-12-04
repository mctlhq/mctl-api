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
	"log/slog"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"

	mctlapi "github.com/mctlhq/mctl-api/internal/api"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/auth/flowstore"
)

// collabEnv is the environment contract of Agent Connect collaboration
// (mctl-api#1245, slice M1e2 of #1230). Everything is dark by default: only
// the exact value "true" turns a flag on.
type collabEnv struct {
	// Enabled is COLLAB_ENABLED: builds the store and may open Connect.
	Enabled bool
	// UIEnabled is COLLAB_UI_ENABLED: mounts the decide pages.
	UIEnabled bool
	// Snapshots is COLLAB_SNAPSHOTS_ENABLED: creates the snapshot tables and,
	// with Connect ready and the decide pages configured, mounts published
	// snapshots (mctl-api#1231).
	Snapshots bool
	// Inbox is COLLAB_INBOX_ENABLED: creates the request table and, with
	// published snapshots mounted, mounts the question inbox (mctl-api#1232).
	Inbox bool
	// DBURL is COLLAB_DB_URL and nothing else. It is empty when the variable
	// is unset or does not parse as a TLS-enforceable postgres URL. There is
	// deliberately no fallback to AUDIT_DB_URL: an explicit but invalid DSN that
	// silently resolved to the audit database would create the collab_* tables
	// there and defeat the isolation the separate database exists for.
	DBURL string
	// SharesAuditDB is true when DBURL and AUDIT_DB_URL name the same host,
	// port and database.
	SharesAuditDB bool
	// UIClientID and UIClientSecret are the ZITADEL web client of the pages.
	// The secret arrives only through the envFromSecret Secret.
	UIClientID     string
	UIClientSecret string
}

func collabEnvFromLookup(lookup func(string) (string, bool)) collabEnv {
	get := func(k string) string {
		v, _ := lookup(k)
		return v
	}
	url := collabDBURL(get("COLLAB_DB_URL"))
	return collabEnv{
		SharesAuditDB:  url != "" && sameDatabase(url, get("AUDIT_DB_URL")),
		Enabled:        get("COLLAB_ENABLED") == "true",
		UIEnabled:      get("COLLAB_UI_ENABLED") == "true",
		Snapshots:      get("COLLAB_SNAPSHOTS_ENABLED") == "true",
		Inbox:          get("COLLAB_INBOX_ENABLED") == "true",
		DBURL:          url,
		UIClientID:     get("COLLAB_UI_CLIENT_ID"),
		UIClientSecret: get("COLLAB_UI_CLIENT_SECRET"),
	}
}

// collabPagesOptions configures the Connect decide pages, or returns nil
// (routes unmounted). It is nil, silently, unless Connect is ready and
// COLLAB_UI_ENABLED is exactly "true"; with any dependency missing it logs
// one line naming each and returns nil.
func collabPagesOptions(cfg config, env collabEnv, ready bool, pr auth.PrincipalResolver, authz *auth.PrincipalAuthz, flow flowstore.Store, store mctlapi.CollabPageStore) *mctlapi.CollabPagesOptions {
	if !env.UIEnabled || !ready {
		return nil
	}
	opts := &mctlapi.CollabPagesOptions{
		ClientID: env.UIClientID, ClientSecret: env.UIClientSecret,
		Principals: pr, Authz: authz, Flow: flow, Store: store,
	}
	var missing []string
	if env.UIClientID == "" || env.UIClientSecret == "" {
		missing = append(missing, "COLLAB_UI_CLIENT_ID and COLLAB_UI_CLIENT_SECRET (both)")
	}
	if pr == nil {
		missing = append(missing, "the principal store")
	}
	if authz == nil {
		missing = append(missing, "TENANT_AUTHZ_MODE=principal")
	}
	if flow == nil {
		missing = append(missing, "the shared OAuth flow store (OAUTH_DB_URL)")
	}
	if store == nil {
		missing = append(missing, "the collaboration store")
	}
	var why string
	opts.ProviderName, opts.Issuer, why = signInProvider(cfg)
	if why != "" {
		missing = append(missing, why)
	}
	if len(missing) > 0 {
		slog.Error("collab decide pages disabled", "missing", strings.Join(missing, "; "))
		return nil
	}
	slog.Info("collab decide pages enabled", "provider", opts.ProviderName, "issuer", opts.Issuer)
	return opts
}

// sameDatabase reports whether two postgres connection strings name the same
// host, port and database, as the driver reads them (so the keyword form and a
// ?host= socket form are compared too). An empty or unparsable string is never
// "the same": a failure to read one side is not evidence that they coincide, so
// it answers false and the caller's own validation of that URL decides.
func sameDatabase(a, b string) bool {
	// ParseConfig("") does not fail: it returns the driver defaults (localhost,
	// PGHOST, PGDATABASE), which could coincide with a real URL.
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	ca, err := pgconn.ParseConfig(a)
	if err != nil {
		return false
	}
	cb, err := pgconn.ParseConfig(b)
	if err != nil {
		return false
	}
	return strings.EqualFold(ca.Host, cb.Host) && ca.Port == cb.Port && ca.Database == cb.Database
}

// collabDBURL validates COLLAB_DB_URL. Anything but a postgres:// or
// postgresql:// URL (whitespace, another scheme, a bare keyword string, an
// unparsable URL) yields "": postgresURL alone would pass a mysql:// URL on
// and turn "   " into the keyword string "sslmode=require", which a driver
// reads as "connect to the local default".
func collabDBURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Host == "" {
		slog.Error("COLLAB_DB_URL is not a valid postgres URL; the collaboration store will not use any other database")
		return ""
	}
	return postgresURL(raw)
}
