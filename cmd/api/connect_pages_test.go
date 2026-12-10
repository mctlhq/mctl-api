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
	"net/http"
	"net/http/httptest"
	"testing"

	mctlapi "github.com/mctlhq/mctl-api/internal/api"
	"github.com/mctlhq/mctl-api/internal/auth"
)

// The decide pages must be reachable through the same wiring production uses:
// configureConnect returns ConnectRoutes{Ready: true, MCP: ...} with no
// UIEnabled, collabPagesOptions builds the pages from the environment, and
// connectWithPages joins them. A test that sets UIEnabled by hand (as the
// router tests do) cannot see the case where nothing sets it: with
// COLLAB_UI_ENABLED "true" every /collab/ path answered 404.
func TestCollabPagesAreMountedThroughTheProductionWiring(t *testing.T) {
	cfg := config{
		OIDCProvidersRaw:    `[{"name":"zitadel","issuer":"https://id.example","audiences":["api"]}]`,
		ZitadelLinkProvider: "zitadel",
	}
	authz := &auth.PrincipalAuthz{}
	pagesFor := func(e collabEnv) *mctlapi.CollabPagesOptions {
		return collabPagesOptions(cfg, e, true, fakeResolver{}, authz, fakeFlow{}, fakePageStore{})
	}
	// What cmd/api builds when Connect is ready (configureConnect's return).
	ready := func() *mctlapi.ConnectRoutes {
		return &mctlapi.ConnectRoutes{Ready: true, MCP: http.NotFoundHandler()}
	}
	get := func(pages *mctlapi.CollabPagesOptions, host string) int {
		routes := connectWithPages(ready(), pages)
		req := httptest.NewRequest(http.MethodGet, "/collab/invitations/cinv_00000000000000000000000000", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		mctlapi.NewRouter(mctlapi.Options{TenantAuthzMode: mctlapi.TenantAuthzPrincipal, Connect: routes, CollabPages: pages}).ServeHTTP(rec, req)
		return rec.Code
	}

	on := collabEnv{UIEnabled: true, UIClientID: "id", UIClientSecret: "sec"}
	if got := get(pagesFor(on), "connect.mctl.ai"); got != http.StatusOK {
		t.Fatalf("COLLAB_UI_ENABLED with every dependency: link page answered %d, want 200 (the pages are not mounted)", got)
	}
	if got := get(pagesFor(on), "api.mctl.ai"); got != http.StatusNotFound {
		t.Fatalf("main host answered %d for a decide page, want 404", got)
	}
	off := on
	off.UIEnabled = false
	if got := get(pagesFor(off), "connect.mctl.ai"); got != http.StatusNotFound {
		t.Fatalf("flag off: link page answered %d, want 404", got)
	}
	if got := get(pagesFor(collabEnv{UIEnabled: true}), "connect.mctl.ai"); got != http.StatusNotFound {
		t.Fatalf("flag on but no client credentials: link page answered %d, want 404", got)
	}
}

func TestConnectWithPagesDoesNotMutateItsInput(t *testing.T) {
	in := &mctlapi.ConnectRoutes{Ready: true}
	out := connectWithPages(in, &mctlapi.CollabPagesOptions{})
	if in.UIEnabled {
		t.Fatal("the caller's routes were mutated")
	}
	if out == in || !out.UIEnabled {
		t.Fatalf("pages configured but the copy does not open the pages: %+v", out)
	}
	if got := connectWithPages(in, nil); got != in || got.UIEnabled {
		t.Fatal("nil pages must return the routes untouched")
	}
	if connectWithPages(nil, &mctlapi.CollabPagesOptions{}) != nil {
		t.Fatal("nil routes must stay nil")
	}
}
