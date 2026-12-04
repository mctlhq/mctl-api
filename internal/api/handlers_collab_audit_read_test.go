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

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"testing"

	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
)

// Collaboration rows name no tenant. GET /audit must not take them for platform
// rows: they say who read whose data.
func TestCollabAuditRowsAreReadByParticipantsOnly(t *testing.T) {
	h, _ := newSnapshotHarness(t, newFakeSnapshots())
	// B searches and reads a source: those rows name B as caller and A as
	// owner. A unshares: it names A as caller and owner.
	for _, c := range []struct{ prn, route string }{{collabB, "search"}, {collabB, "read"}, {collabA, "unshare"}} {
		r := snapRouteNamed(c.route)
		decodeSnap(t, h.do(c.prn, r.method, r.path, r.body), http.StatusOK)
	}
	// A row naming C as the recipient, one naming nobody, and two rows of
	// other surfaces, which keep the tenant rule.
	h.log.Log(audit.Entry{Operation: "collab.grant.request", Parameters: map[string]string{"owner_principal": collabA, "recipient_principal": collabC}})
	h.log.Log(audit.Entry{Operation: "collab.snapshot.list"})
	h.log.Log(audit.Entry{Operation: "platform-op", Parameters: map[string]string{"caller_principal": collabA}})
	h.log.Log(audit.Entry{Operation: "deploy-service", Parameters: map[string]string{"tenant_name": "acme"}})

	user := func(prn string) *auth.User {
		return withPrincipal(t, auth.NewGitHubUser("u-"+prn, []string{"someteam"}), prn)
	}
	hh := &Handlers{opts: Options{AuditLog: h.log}}
	for name, c := range map[string]struct {
		user *auth.User
		want []string
	}{
		"caller of a read": {user(collabB), []string{"collab.snapshot.read", "collab.snapshot.search", "platform-op"}},
		"owner": {user(collabA), []string{"collab.grant.request", "collab.snapshot.read", "collab.snapshot.search",
			"collab.snapshot.unshare", "platform-op"}},
		"recipient":    {user(collabC), []string{"collab.grant.request", "platform-op"}},
		"unrelated":    {user(prnOf('E')), []string{"platform-op"}},
		"no principal": {auth.NewGitHubUser("nobody", []string{"someteam"}), []string{"platform-op"}},
		"platform admin": {&auth.User{ID: "root", Groups: []string{"admins"}}, []string{"collab.grant.request",
			"collab.snapshot.list", "collab.snapshot.read", "collab.snapshot.search", "collab.snapshot.unshare", "deploy-service", "platform-op"}},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/audit", nil)
		rec := httptest.NewRecorder()
		hh.ListAudit(rec, req.WithContext(auth.WithUser(req.Context(), c.user)))
		var body struct {
			Items []audit.Entry `json:"items"`
		}
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &body) != nil {
			t.Fatalf("%s = %d %s", name, rec.Code, rec.Body.String())
		}
		got := make([]string, 0, len(body.Items))
		for i := range body.Items {
			got = append(got, body.Items[i].Operation)
		}
		sort.Strings(got)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s sees %v, want %v", name, got, c.want)
		}
	}
}
