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
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/mctlhq/mctl-api/internal/accesslog"
	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/collab"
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

// noCronRuns is an executor with no cron-driven runs.
type noCronRuns struct{ WorkflowExecutor }

func (noCronRuns) ListCronAgentRuns(context.Context, string, string, time.Time) ([]map[string]interface{}, error) {
	return nil, nil
}

// A feed holds the newest rows its reader may see. Collaboration rows hidden
// from a reader take no place in it: otherwise anyone could empty the feeds of
// others, and hidden rows would read as "nothing happened".
func TestHiddenCollabRowsDoNotFillAFeed(t *testing.T) {
	log := audit.NewLogger()
	log.Log(audit.Entry{Operation: "collab.snapshot.read", Parameters: map[string]string{"caller_principal": prnOf('E'), "owner_principal": collabA}})
	log.Log(audit.Entry{Operation: "deploy-service", WorkflowName: "wf-acme", Parameters: map[string]string{"tenant_name": "acme"}})
	log.Log(audit.Entry{Operation: "mctl-agents-daily", WorkflowName: "wf-agents"})
	for range 60 {
		log.Log(audit.Entry{Operation: "collab.snapshot.search", Parameters: map[string]string{"caller_principal": collabC}})
	}
	hh := &Handlers{opts: Options{AuditLog: log, Executor: noCronRuns{}}}

	member := func(prn string) *auth.User {
		return withPrincipal(t, auth.NewGitHubUser("u-"+prn, []string{"acme"}), prn)
	}
	operations := func(handler http.HandlerFunc, u *auth.User) []string {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		handler(rec, req.WithContext(auth.WithUser(req.Context(), u)))
		var body struct {
			Items []struct {
				Operation string `json:"operation"`
			} `json:"items"`
		}
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &body) != nil {
			t.Fatalf("feed = %d %s", rec.Code, rec.Body.String())
		}
		got := []string{}
		for _, it := range body.Items {
			got = append(got, it.Operation)
		}
		return got
	}

	// The owner still sees the row naming them, behind sixty hidden ones.
	if got, want := operations(hh.ListAudit, member(collabA)), []string{"mctl-agents-daily", "deploy-service", "collab.snapshot.read"}; !slices.Equal(got, want) {
		t.Errorf("owner audit = %v, want %v", got, want)
	}
	if got, want := operations(hh.ListAudit, member(prnOf('F'))), []string{"mctl-agents-daily", "deploy-service"}; !slices.Equal(got, want) {
		t.Errorf("unrelated audit = %v, want %v", got, want)
	}
	if got := operations(hh.ListWorkflows, member(prnOf('F'))); !slices.Contains(got, "deploy-service") {
		t.Errorf("workflows = %v, want the tenant row", got)
	}
	admin := &auth.User{ID: "root", Groups: []string{"admins"}}
	// A collaboration row starts no workflow, whoever reads the list.
	if got := operations(hh.ListWorkflows, admin); !slices.Contains(got, "deploy-service") {
		t.Errorf("admin workflows = %v, want the tenant row", got)
	}
	if got, want := operations(hh.ListAgentRuns, admin), []string{"mctl-agents-daily"}; !slices.Equal(got, want) {
		t.Errorf("agent runs = %v, want %v", got, want)
	}
	// An admin may see every row, so the newest ones are collaboration rows.
	if got := operations(hh.ListAudit, admin); len(got) != 50 || got[0] != "collab.snapshot.search" {
		t.Errorf("admin audit = %d %v", len(got), got)
	}
}

// A list releases the metadata of other owners' snapshots, so each owner has a
// row of their own that names them, and that names no other owner's snapshot.
func TestCollabSnapshotListIsAuditedPerOwner(t *testing.T) {
	svc := newFakeSnapshots()
	first, second, third := snapFixture(), snapFixture(), snapFixture()
	first.ID, first.OwnerPrincipal = "csn_first", collabA
	second.ID, second.OwnerPrincipal = "csn_second", collabC
	third.ID, third.OwnerPrincipal = "csn_third", collabA
	svc.list = collab.SnapshotList{Items: []collab.SnapshotRead{{Snapshot: first}, {Snapshot: second}, {Snapshot: third}}, Truncated: true}
	h, _ := newSnapshotHarness(t, svc)
	decodeSnap(t, h.do(collabB, "GET", "/snapshots", ""), http.StatusOK)

	hh := &Handlers{opts: Options{AuditLog: h.log}}
	for owner, want := range map[string]map[string]string{
		collabA: {"caller_principal": collabB, "owner_principal": collabA, "items": "2",
			"snapshot_id_1": "csn_first", "snapshot_id_2": "csn_third"},
		collabC: {"caller_principal": collabB, "owner_principal": collabC, "items": "1",
			"snapshot_id_1": "csn_second"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/audit", nil)
		rec := httptest.NewRecorder()
		u := withPrincipal(t, auth.NewGitHubUser("u-"+owner, []string{"someteam"}), owner)
		hh.ListAudit(rec, req.WithContext(auth.WithUser(req.Context(), u)))
		var body struct {
			Items []audit.Entry `json:"items"`
		}
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &body) != nil {
			t.Fatalf("%s = %d %s", owner, rec.Code, rec.Body.String())
		}
		if len(body.Items) != 1 || body.Items[0].Operation != "collab.snapshot.list" || !reflect.DeepEqual(body.Items[0].Parameters, want) {
			t.Errorf("%s sees %+v, want one list row %v", owner, body.Items, want)
		}
	}
}

// writeCounter records how audit rows reach the log.
type writeCounter struct {
	*audit.Logger
	single  int
	batches [][]audit.Entry
}

func (w *writeCounter) Log(audit.Entry) { w.single++ }

func (w *writeCounter) LogBatch(_ context.Context, entries []audit.Entry) {
	w.batches = append(w.batches, entries)
}

// The rows of one list are one write, whose bound the audit log sets once: a row
// for each of fifty owners written one after the other would each wait for a
// stalled database on its own.
func TestCollabSnapshotListAuditIsOneWrite(t *testing.T) {
	var list collab.SnapshotList
	for _, owner := range []string{collabA, collabC, prnOf('E')} {
		snap := snapFixture()
		snap.OwnerPrincipal = owner
		list.Items = append(list.Items, collab.SnapshotRead{Snapshot: snap})
	}
	log := &writeCounter{Logger: audit.NewLogger()}
	s := &collabSnapshotAPI{collabAPI: &collabAPI{h: &Handlers{opts: Options{AuditLog: log}}}}
	user := withPrincipal(t, auth.NewGitHubUser("u", []string{"someteam"}), collabB)
	ctx := accesslog.WithClientMeta(auth.WithUser(context.Background(), user), ClientMeta{IP: "192.0.2.7", UserAgent: "agent", RequestID: "req"})
	s.auditList(httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx), user, "snapshot.list", list)
	if log.single != 0 || len(log.batches) != 1 || len(log.batches[0]) != 3 {
		t.Fatalf("writes: %d single, batches %v", log.single, log.batches)
	}
	for _, e := range log.batches[0] {
		if e.Operation != "collab.snapshot.list" || e.UserID != user.ID || e.PrincipalID != collabB || e.ClientIP != "192.0.2.7" || e.RequestID != "req" {
			t.Errorf("row is not stamped: %+v", e)
		}
	}
}

// A collaboration row is read by everyone it names. What it says about the
// caller's request, and whether a list was truncated, is not theirs to read.
func TestCollabAuditRequestFactsAreServedToTheCallerOnly(t *testing.T) {
	log := audit.NewLogger()
	ops := []string{"collab.snapshot.get", "collab.snapshot.list", "collab.snapshot.search", "collab.snapshot.read", "collab.grant.request"}
	for _, op := range ops {
		log.Log(audit.Entry{Operation: op, ClientIP: "192.0.2.7", UserAgent: "their-agent", RequestID: "their-request",
			Parameters: map[string]string{"caller_principal": collabB, "owner_principal": collabA, "truncated": "true"}})
	}
	hh := &Handlers{opts: Options{AuditLog: log}}
	read := func(u *auth.User) []audit.Entry {
		t.Helper()
		rec := httptest.NewRecorder()
		hh.ListAudit(rec, httptest.NewRequest(http.MethodGet, "/api/v1/audit", nil).WithContext(auth.WithUser(context.Background(), u)))
		var body struct {
			Items []audit.Entry `json:"items"`
		}
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &body) != nil || len(body.Items) != len(ops) {
			t.Fatalf("feed = %d %s", rec.Code, rec.Body.String())
		}
		return body.Items
	}
	member := func(prn string) *auth.User {
		return withPrincipal(t, auth.NewGitHubUser("u-"+prn, []string{"someteam"}), prn)
	}
	for _, e := range read(member(collabA)) {
		if e.ClientIP != "" || e.UserAgent != "" || e.RequestID != "" {
			t.Errorf("owner is served the caller's request facts: %+v", e)
		}
		// Only a list's truncation reaches beyond the owner's own project.
		if _, has := e.Parameters["truncated"]; has == (e.Operation == "collab.snapshot.list") {
			t.Errorf("owner: truncated on %s = %v", e.Operation, has)
		}
	}
	// The caller and a platform admin read the row as it is stored, after the
	// owner has been served a copy.
	for _, u := range []*auth.User{member(collabB), {ID: "root", Groups: []string{"admins"}}} {
		for _, e := range read(u) {
			if e.ClientIP != "192.0.2.7" || e.UserAgent != "their-agent" || e.RequestID != "their-request" || e.Parameters["truncated"] != "true" {
				t.Errorf("%s: %+v", u.ID, e)
			}
		}
	}
}
