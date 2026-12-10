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
	"testing"

	mctlapi "github.com/mctlhq/mctl-api/internal/api"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/auth/flowstore"
	"github.com/mctlhq/mctl-api/internal/collab"
)

// The pages need the concrete store to satisfy their interface.
var _ mctlapi.CollabPageStore = (*collab.Store)(nil)

func lookupMap(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func TestCollabEnvFromLookup(t *testing.T) {
	const pg = "postgres://h/db?sslmode=require"
	for _, v := range []string{"", "TRUE", "1", "yes", "true "} {
		got := collabEnvFromLookup(lookupMap(map[string]string{"COLLAB_ENABLED": v, "COLLAB_UI_ENABLED": v,
			"COLLAB_SNAPSHOTS_ENABLED": v, "COLLAB_INBOX_ENABLED": v}))
		if got.Inbox {
			t.Errorf("COLLAB_INBOX_ENABLED=%q enabled", v)
		}
		if got.Snapshots {
			t.Errorf("COLLAB_SNAPSHOTS_ENABLED=%q enabled", v)
		}
		if got.Enabled {
			t.Errorf("COLLAB_ENABLED=%q enabled", v)
		}
		if got.UIEnabled {
			t.Errorf("COLLAB_UI_ENABLED=%q enabled", v)
		}
	}
	e := collabEnvFromLookup(lookupMap(map[string]string{
		"COLLAB_ENABLED": "true", "COLLAB_UI_ENABLED": "true",
		"COLLAB_DB_URL": pg, "COLLAB_UI_CLIENT_ID": "id", "COLLAB_UI_CLIENT_SECRET": "sec",
	}))
	if !e.Enabled || !e.UIEnabled || e.DBURL != pg || e.UIClientID != "id" || e.UIClientSecret != "sec" {
		t.Fatalf("unexpected env %+v", e)
	}
	if e.Snapshots {
		t.Fatal("snapshots enabled without COLLAB_SNAPSHOTS_ENABLED")
	}
	if !collabEnvFromLookup(lookupMap(map[string]string{"COLLAB_SNAPSHOTS_ENABLED": "true"})).Snapshots {
		t.Fatal("COLLAB_SNAPSHOTS_ENABLED=true not enabled")
	}
	if e.Inbox {
		t.Fatal("inbox enabled without COLLAB_INBOX_ENABLED")
	}
	if got := collabEnvFromLookup(lookupMap(map[string]string{"COLLAB_INBOX_ENABLED": "true"})); !got.Inbox || got.Snapshots {
		t.Fatalf("COLLAB_INBOX_ENABLED=true: %+v", got)
	}
	e = collabEnvFromLookup(lookupMap(map[string]string{"COLLAB_DB_URL": pg, "AUDIT_DB_URL": "postgres://z/other?sslmode=require"}))
	if e.DBURL != pg {
		t.Fatalf("COLLAB_DB_URL must win, got %q", e.DBURL)
	}
}

// An explicit but invalid COLLAB_DB_URL, or none at all, must never resolve to
// AUDIT_DB_URL: the collab_* tables would be created in the audit database
// (mctl-api#1252).
func TestCollabEnvNeverFallsBackToAudit(t *testing.T) {
	const audit = "postgres://h/audit?sslmode=require"
	for name, collabURL := range map[string]string{
		"unset":              "",
		"unparsable":         "postgres://u:pa/ss@h/collab?sslmode=require",
		"not-a-postgres-url": "mysql://h/collab",
		"whitespace-only":    "   ",
	} {
		env := map[string]string{"COLLAB_ENABLED": "true", "AUDIT_DB_URL": audit}
		if collabURL != "" {
			env["COLLAB_DB_URL"] = collabURL
		}
		e := collabEnvFromLookup(lookupMap(env))
		if e.DBURL != "" {
			t.Errorf("%s: DBURL resolved to %q; it must stay empty, never the audit database", name, e.DBURL)
		}
	}
}

// An unset AUDIT_DB_URL must not resolve to the driver defaults: with PGHOST and
// PGDATABASE in the environment an empty string would "equal" a real URL.
func TestCollabEnvEmptyAuditIsNeverTheSame(t *testing.T) {
	t.Setenv("PGHOST", "db.example")
	t.Setenv("PGDATABASE", "x")
	for _, audit := range []string{"", "   "} {
		env := map[string]string{"COLLAB_DB_URL": "postgres://a@db.example:5432/x?sslmode=require", "AUDIT_DB_URL": audit}
		if collabEnvFromLookup(lookupMap(env)).SharesAuditDB {
			t.Errorf("audit %q reported as the same database as the collab URL", audit)
		}
	}
}

func TestCollabEnvSharesAuditDB(t *testing.T) {
	for name, c := range map[string]struct {
		collab, audit string
		want          bool
	}{
		"same db":            {"postgres://a:b@h:5432/x?sslmode=require", "postgres://c:d@h/x?sslmode=require", true},
		"same db other role": {"postgres://a@H/x?sslmode=require", "postgres://z@h:5432/x?sslmode=require", true},
		"other database":     {"postgres://a@h/collab?sslmode=require", "postgres://z@h/audit?sslmode=require", false},
		"other host":         {"postgres://a@h1/x?sslmode=require", "postgres://z@h2/x?sslmode=require", false},
		"other port":         {"postgres://a@h:5433/x?sslmode=require", "postgres://z@h:5432/x?sslmode=require", false},
		"audit unset":        {"postgres://a@h/x?sslmode=require", "", false},
		"audit keyword form": {"postgres://a@h:5432/x?sslmode=require", "host=h port=5432 dbname=x user=z", true},
		"audit socket host":  {"postgres://a@h/x?sslmode=require", "postgres://z@/x?host=/var/run/pg", false},
		"audit padded":       {"postgres://a@h/x?sslmode=require", "  postgres://z@h/x?sslmode=require\n", true},
	} {
		env := map[string]string{"COLLAB_DB_URL": c.collab}
		if c.audit != "" {
			env["AUDIT_DB_URL"] = c.audit
		}
		if got := collabEnvFromLookup(lookupMap(env)).SharesAuditDB; got != c.want {
			t.Errorf("%s: SharesAuditDB = %v, want %v", name, got, c.want)
		}
	}
}

func TestConfigValidateCollabNeedsDB(t *testing.T) {
	if err := (config{CollabEnabled: true}).validate(); err == nil {
		t.Fatal("COLLAB_ENABLED without a database URL was accepted")
	}
	if err := (config{CollabEnabled: true, CollabDBConfigured: true, CollabDBSharesAudit: true}).validate(); err == nil {
		t.Fatal("COLLAB_ENABLED with the audit database as the collab database was accepted")
	}
	if err := (config{CollabEnabled: false, CollabDBSharesAudit: true}).validate(); err != nil {
		t.Fatalf("a dark config must not be refused over the collab database: %v", err)
	}
	if err := (config{CollabEnabled: false}).validate(); err != nil {
		t.Fatalf("dark config refused: %v", err)
	}
}

type fakePageStore struct{ mctlapi.CollabPageStore }

type fakeFlow struct{ flowstore.Store }

type fakeResolver struct{ auth.PrincipalResolver }

func TestCollabPagesOptions(t *testing.T) {
	cfg := config{
		OIDCProvidersRaw:    `[{"name":"zitadel","issuer":"https://id.example","audiences":["api"]}]`,
		ZitadelLinkProvider: "zitadel",
	}
	env := collabEnv{UIEnabled: true, UIClientID: "id", UIClientSecret: "sec"}
	authz := &auth.PrincipalAuthz{}
	full := func(e collabEnv, ready bool) *mctlapi.CollabPagesOptions {
		return collabPagesOptions(cfg, e, ready, fakeResolver{}, authz, fakeFlow{}, fakePageStore{})
	}
	off := env
	off.UIEnabled = false
	if full(off, true) != nil {
		t.Fatal("pages on with the UI flag off although a client, a store and readiness are all present")
	}
	if full(collabEnv{}, true) != nil {
		t.Fatal("pages on with an empty environment")
	}
	if full(env, false) != nil {
		t.Fatal("pages on while connect is not ready")
	}
	if full(collabEnv{UIEnabled: true}, true) != nil {
		t.Fatal("pages on without a client")
	}
	if collabPagesOptions(cfg, env, true, fakeResolver{}, authz, fakeFlow{}, nil) != nil {
		t.Fatal("pages on without a store")
	}
	if o := full(env, true); o == nil || o.ClientID != "id" || o.Issuer != "https://id.example" || o.ProviderName != "zitadel" {
		t.Fatalf("complete options not returned: %+v", o)
	}
}
