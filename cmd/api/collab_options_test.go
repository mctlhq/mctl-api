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
		got := collabEnvFromLookup(lookupMap(map[string]string{"COLLAB_ENABLED": v, "COLLAB_UI_ENABLED": v}))
		if got.Enabled {
			t.Errorf("COLLAB_ENABLED=%q enabled", v)
		}
		if got.UIEnabled {
			t.Errorf("COLLAB_UI_ENABLED=%q enabled", v)
		}
	}
	e := collabEnvFromLookup(lookupMap(map[string]string{
		"COLLAB_ENABLED": "true", "COLLAB_UI_ENABLED": "true",
		"AUDIT_DB_URL": pg, "COLLAB_UI_CLIENT_ID": "id", "COLLAB_UI_CLIENT_SECRET": "sec",
	}))
	if !e.Enabled || !e.UIEnabled || e.DBURL != pg || e.UIClientID != "id" || e.UIClientSecret != "sec" {
		t.Fatalf("unexpected env %+v", e)
	}
	e = collabEnvFromLookup(lookupMap(map[string]string{"COLLAB_DB_URL": pg, "AUDIT_DB_URL": "postgres://z/other?sslmode=require"}))
	if e.DBURL != pg {
		t.Fatalf("COLLAB_DB_URL must win, got %q", e.DBURL)
	}
}

func TestConfigValidateCollabNeedsDB(t *testing.T) {
	if err := (config{CollabEnabled: true}).validate(); err == nil {
		t.Fatal("COLLAB_ENABLED without a database URL was accepted")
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
