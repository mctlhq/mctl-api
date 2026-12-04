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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/collab"
)

// Boot tests of the question inbox through wireCollab (mctl-api#1232): dark
// with the flag off, whole with it on, and request content purged whatever is
// mounted.

var wiredInboxTools = []string{
	"mctl_ask_collab_question", "mctl_cancel_collab_request", "mctl_claim_collab_request",
	"mctl_get_collab_request", "mctl_list_collab_inbox", "mctl_refuse_collab_request",
	"mctl_stage_collab_reply", "mctl_start_collab_request",
}

var wiredInboxTables = []string{"collab_requests"}

const (
	wiredReplyPage          = "/collab/replies/creq_00000000000000000000000000"
	wiredInboxNotMounted    = "collab inbox not mounted"
	wiredInboxMounted       = "collab inbox mounted"
	wiredRequestPurgeFailed = "collab request purge failed"
)

func inboxRoutesOf(routes []string) int {
	n := 0
	for _, r := range routes {
		if strings.Contains(r, "/requests") || strings.Contains(r, "/collab/inbox") {
			n++
		}
	}
	return n
}

// wiredMember is a project of bootPrn and an active member of it, stored beside
// the booted surface.
func (s *wiredSchema) wiredMember(t *testing.T, st *collab.Store, then time.Time) (collab.Project, string) {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	p, err := st.CreateProject(ctx, bootPrn, "ta", "inbox "+bootNewPrn())
	must(err)
	member := bootNewPrn()
	inv, err := st.RequestInvitation(ctx, p.ID, bootPrn, member, then.Add(time.Hour), "inv-"+member)
	must(err)
	_, err = st.ConfirmInvitation(ctx, inv.ID, bootPrn)
	must(err)
	_, err = st.AcceptInvitation(ctx, inv.ID, member)
	must(err)
	return p, member
}

type seededRequest struct {
	id, projectID, snapshotID, askGrantID string
}

// pendingRequest stores a question asked at then, through a store of its own,
// and leaves the schema with the snapshot and request tables. The publication
// it pins is kept current, so that the snapshot purge leaves the request alone.
func (s *wiredSchema) pendingRequest(t *testing.T, then time.Time) seededRequest {
	t.Helper()
	ctx := context.Background()
	st, err := collab.NewStore(ctx, s.url, collab.WithOwnerRoleReader(bootRoles{}), collab.WithSnapshots(), collab.WithInbox(),
		collab.WithSnapshotGate(collab.PublishedSnapshotGate()), collab.WithClock(func() time.Time { return then }))
	if err != nil {
		t.Fatalf("seed store: %v", err)
	}
	defer st.Close()
	st.EnableAskOperation()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	p, member := s.wiredMember(t, st, then)
	var askGrant string
	for _, op := range []string{collab.OperationQuery, collab.OperationAsk} {
		g, err := st.RequestGrant(ctx, p.ID, bootPrn, member, op, then.Add(29*24*time.Hour), op+member)
		must(err)
		_, err = st.ConfirmGrant(ctx, g.ID, bootPrn)
		must(err)
		askGrant = g.ID
	}
	snap, err := st.StageSnapshot(ctx, collab.StageInput{ProjectID: p.ID, Actor: bootPrn, Audience: []string{member},
		RetainDays: 30, IdempotencyKey: "stage-" + member, Documents: []collab.SourceInput{{Path: "docs/a.md",
			Kind: collab.SourceKindOriginal, Classification: collab.ClassificationInternal, Content: "alpha\n"}}})
	must(err)
	_, err = st.PublishSnapshot(ctx, snap.ID, bootPrn, snap.ManifestDigest)
	must(err)
	r, err := st.Ask(ctx, collab.AskInput{ProjectID: p.ID, Sender: member, Question: "which database?", IdempotencyKey: "ask-" + member})
	must(err)
	// The whole record moves, so that its times still agree with each other.
	const d = `(date_trunc('second', now()) + interval '1 day' - retain_until)`
	s.exec(t, `UPDATE `+s.name+`.collab_snapshots SET created_at = created_at + `+d+`, stage_expires_at = stage_expires_at + `+d+`,
		published_at = published_at + `+d+`, retain_until = retain_until + `+d+` WHERE id = '`+snap.ID+`'`)
	out := seededRequest{id: r.ID, projectID: p.ID, snapshotID: snap.ID, askGrantID: askGrant}
	if got := s.question(t, out.id); got != "pending with a question" {
		t.Fatalf("seeded request is %s", got)
	}
	return out
}

func (s *wiredSchema) question(t *testing.T, requestID string) string {
	t.Helper()
	var out string
	if err := s.admin.QueryRow(context.Background(), `SELECT state || CASE WHEN question IS NULL THEN ' without' ELSE ' with' END ||
		' a question' FROM `+s.name+`.collab_requests WHERE id = $1`, requestID).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// wiredGrantArgs is a request for a grant of op to member.
func wiredGrantArgs(member, op string) map[string]any {
	return map[string]any{"grantee_principal": member, "operation": op,
		"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "idempotency_key": "grant-" + bootNewPrn()}
}

func wiredGrantREST(t *testing.T, ts *httptest.Server, projectID, member, op string) (int, string) {
	t.Helper()
	body, err := json.Marshal(wiredGrantArgs(member, op))
	if err != nil {
		t.Fatal(err)
	}
	return wiredDo(t, ts, auth.ConnectHost, http.MethodPost, "/api/v1/collab/projects/"+projectID+"/grants", string(body))
}

func wiredGrantTool(t *testing.T, ts *httptest.Server, projectID, member, op string) string {
	t.Helper()
	args := wiredGrantArgs(member, op)
	args["project_id"] = projectID
	call, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "mctl_request_collab_grant", "arguments": args}})
	if err != nil {
		t.Fatal(err)
	}
	status, out := wiredDo(t, ts, auth.ConnectHost, http.MethodPost, "/mcp", string(call))
	if status != http.StatusOK {
		t.Fatalf("grant tool = %d %s", status, out)
	}
	return out
}

// wiredOperations is the operations a tool of the Connect registry advertises,
// as a client lists them.
func wiredOperations(t *testing.T, ts *httptest.Server, tool string) []string {
	t.Helper()
	status, body := wiredDo(t, ts, auth.ConnectHost, http.MethodPost, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if i := strings.Index(body, "data:"); i >= 0 && !strings.HasPrefix(body, "{") {
		body, _, _ = strings.Cut(body[i+len("data:"):], "\n")
	}
	var answer struct {
		Result struct {
			Tools []struct {
				Name        string `json:"name"`
				InputSchema struct {
					Properties map[string]struct {
						Enum []string `json:"enum"`
					} `json:"properties"`
				} `json:"inputSchema"`
			} `json:"tools"`
		} `json:"result"`
	}
	if status != http.StatusOK || json.Unmarshal([]byte(body), &answer) != nil {
		t.Fatalf("tools/list = %d %s", status, body)
	}
	for _, listed := range answer.Result.Tools {
		if listed.Name == tool {
			return listed.InputSchema.Properties["operation"].Enum
		}
	}
	t.Fatalf("%s is not listed", tool)
	return nil
}

// wiredGrantsFollow checks that asking can be granted exactly where the inbox
// is mounted. The query operation is the control: the same request for it is
// taken either way.
func wiredGrantsFollow(t *testing.T, db *wiredSchema, ts *httptest.Server, mounted bool) {
	t.Helper()
	// The tools advertise exactly the operations that can be granted here.
	want := []string{collab.OperationQuery}
	if mounted {
		want = append(want, collab.OperationAsk)
	}
	for _, name := range []string{"mctl_check_collab_access", "mctl_request_collab_grant"} {
		if got := wiredOperations(t, ts, name); !slices.Equal(got, want) {
			t.Errorf("%s advertises operations %v, want %v", name, got, want)
		}
	}
	st, err := collab.NewStore(context.Background(), db.url, collab.WithOwnerRoleReader(bootRoles{}))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for op, allowed := range map[string]bool{collab.OperationQuery: true, collab.OperationAsk: mounted} {
		// A member for each way in: a live grant refuses a second one.
		p, member := db.wiredMember(t, st, time.Now())
		status, rest := wiredGrantREST(t, ts, p.ID, member, op)
		p, member = db.wiredMember(t, st, time.Now())
		tool := wiredGrantTool(t, ts, p.ID, member, op)
		taken := status < 300 && !strings.Contains(tool, `"isError":true`) && strings.Contains(tool, "/collab/grants/")
		refused := status == http.StatusUnprocessableEntity && strings.Contains(rest, "collab_operation_not_allowed") &&
			strings.Contains(tool, `"isError":true`) && strings.Contains(tool, "collab_operation_not_allowed")
		if (allowed && !taken) || (!allowed && !refused) {
			t.Errorf("grant of %s (allowed %v) = REST %d %s, tool %s", op, allowed, status, rest, tool)
		}
	}
}

func TestCollabBootInboxOff(t *testing.T) {
	for name, c := range map[string]struct {
		pairs         []string
		tools, tables [][]string
		routes        int
	}{
		"snapshots off": {nil, [][]string{wiredBaseTools}, [][]string{wiredBaseTables}, 14},
		"snapshots on": {[]string{"COLLAB_SNAPSHOTS_ENABLED", "true"}, [][]string{wiredBaseTools, wiredSnapshotTools},
			[][]string{wiredBaseTables, wiredSnapshotTables}, 20},
	} {
		t.Run(name, func(t *testing.T) {
			log := captureLog(t)
			db := newWiredSchema(t)
			ts := wiredBoot(t, wiredEnv(db.url, c.pairs...), wiredBootOptions{})
			wantNames(t, "tools", wiredTools(t, ts), c.tools...)
			if routes := wiredRoutes(t, ts); len(routes) != c.routes || inboxRoutesOf(routes) != 0 {
				t.Errorf("routes = %d %v, want %d and none of the inbox", len(routes), routes, c.routes)
			}
			if status, body := wiredDo(t, ts, auth.ConnectHost, http.MethodGet, wiredReplyPage, ""); status != http.StatusNotFound {
				t.Errorf("reply page = %d %s, want 404", status, body)
			}
			wantNames(t, "tables", db.tables(t), c.tables...)
			wiredGrantsFollow(t, db, ts, false)
			if got := append(log.lines(wiredInboxNotMounted), log.lines(wiredInboxMounted)...); len(got) != 0 {
				t.Errorf("a flag that is off was reported: %v", got)
			}
		})
	}
}

func TestCollabBootInboxOn(t *testing.T) {
	log := captureLog(t)
	db := newWiredSchema(t)
	ts := wiredBoot(t, wiredEnv(db.url, "COLLAB_SNAPSHOTS_ENABLED", "true", "COLLAB_INBOX_ENABLED", "true"),
		wiredBootOptions{purgeEvery: 10 * time.Millisecond})

	tools := wiredTools(t, ts)
	wantNames(t, "tools", tools, wiredBaseTools, wiredSnapshotTools, wiredInboxTools)
	if len(tools) != 25 {
		t.Errorf("tools = %d, want 25", len(tools))
	}
	if routes := wiredRoutes(t, ts); len(routes) != 28 || inboxRoutesOf(routes) != 8 || snapshotRoutesOf(routes) != 6 {
		t.Errorf("routes = %d %v, want 28 with 8 of the inbox", len(routes), routes)
	}
	status, body := wiredDo(t, ts, auth.ConnectHost, http.MethodGet, wiredReplyPage, "")
	if status != http.StatusOK || !strings.Contains(body, "Review an Agent Connect reply") {
		t.Errorf("reply page = %d %s, want 200 with its heading", status, body)
	}
	if status, _ := wiredDo(t, ts, "api.mctl.ai", http.MethodGet, wiredReplyPage, ""); status != http.StatusNotFound {
		t.Errorf("reply page on the main host = %d, want 404", status)
	}
	// A tool reaches the real service over the loopback.
	if out := bootCall(t, ts, bootToken(t), "mctl_list_collab_inbox", map[string]any{}); !strings.Contains(out, `requests`) {
		t.Errorf("inbox tool: %s", out)
	}
	tables := db.tables(t)
	wantNames(t, "tables", tables, wiredBaseTables, wiredSnapshotTables, wiredInboxTables)
	if len(tables) != 8 {
		t.Errorf("tables = %d, want 8", len(tables))
	}
	wiredGrantsFollow(t, db, ts, true)
	if got := log.lines(wiredInboxNotMounted); len(got) != 0 {
		t.Errorf("a mounted inbox reported as not mounted: %v", got)
	}
	if got := log.lines(wiredInboxMounted); len(got) != 1 {
		t.Errorf("mounted lines = %v, want one", got)
	}
	// Time for many runs of both purges over the empty inbox.
	time.Sleep(200 * time.Millisecond)
	if got := append(log.lines(wiredPurgeFailed), log.lines(wiredRequestPurgeFailed)...); len(got) != 0 {
		t.Errorf("purge failed: %v", got)
	}
}

// With the flag on and anything the inbox needs missing, nothing of it is
// mounted, asking cannot be granted and one line says why. The tables follow the
// flag.
func TestCollabBootInboxNotMountable(t *testing.T) {
	cases := map[string]struct {
		pairs  []string
		legacy bool
		ready  bool
		tools  [][]string
		tables [][]string
		reason string
	}{
		"snapshots off": {nil, false, true, [][]string{wiredBaseTools},
			[][]string{wiredBaseTables, wiredInboxTables}, "COLLAB_SNAPSHOTS_ENABLED not true"},
		"pages off": {[]string{"COLLAB_SNAPSHOTS_ENABLED", "true", "COLLAB_UI_ENABLED", "false"}, false, true, [][]string{wiredBaseTools},
			[][]string{wiredBaseTables, wiredSnapshotTables, wiredInboxTables}, "COLLAB_UI_ENABLED not true"},
		"pages without credentials": {[]string{"COLLAB_SNAPSHOTS_ENABLED", "true", "COLLAB_UI_CLIENT_ID", "", "COLLAB_UI_CLIENT_SECRET", ""},
			false, true, [][]string{wiredBaseTools},
			[][]string{wiredBaseTables, wiredSnapshotTables, wiredInboxTables}, "decide pages are not configured"},
		"connect not ready": {[]string{"COLLAB_SNAPSHOTS_ENABLED", "true"}, true, false, nil,
			[][]string{wiredBaseTables, wiredSnapshotTables, wiredInboxTables}, "TENANT_AUTHZ_MODE not principal"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			log := captureLog(t)
			db := newWiredSchema(t)
			env := wiredEnv(db.url, append([]string{"COLLAB_INBOX_ENABLED", "true"}, c.pairs...)...)
			ts := wiredBoot(t, env, wiredBootOptions{legacyAuthz: c.legacy})
			if c.ready {
				wantNames(t, "tools", wiredTools(t, ts), c.tools...)
				if routes := wiredRoutes(t, ts); inboxRoutesOf(routes) != 0 {
					t.Errorf("routes = %d %v, want none of the inbox", len(routes), routes)
				}
				if status, body := wiredDo(t, ts, auth.ConnectHost, http.MethodGet, wiredReplyPage, ""); status != http.StatusNotFound {
					t.Errorf("reply page = %d %s, want 404", status, body)
				}
				wiredGrantsFollow(t, db, ts, false)
			} else if status, body := wiredDo(t, ts, auth.ConnectHost, http.MethodGet, wiredReplyPage, ""); status != http.StatusServiceUnavailable {
				t.Errorf("reply page = %d %s, want 503", status, body)
			}
			wantNames(t, "tables", db.tables(t), c.tables...)
			if got := log.lines(wiredInboxNotMounted); len(got) != 1 || !strings.Contains(got[0], c.reason) {
				t.Errorf("lines = %v, want one naming %q", got, c.reason)
			}
			if got := log.lines(wiredInboxMounted); len(got) != 0 {
				t.Errorf("reported as mounted: %v", got)
			}
		})
	}
	t.Run("collaboration off", func(t *testing.T) {
		log := captureLog(t)
		wiredBoot(t, map[string]string{"COLLAB_SNAPSHOTS_ENABLED": "true", "COLLAB_INBOX_ENABLED": "true"}, wiredBootOptions{})
		if got := log.lines(wiredInboxNotMounted); len(got) != 1 || !strings.Contains(got[0], "COLLAB_ENABLED not true") {
			t.Errorf("lines = %v, want one naming COLLAB_ENABLED", got)
		}
	})
}

// Turning the inbox off, or anything it needs, keeps no request content past its
// retention: the purge runs whenever the store was built.
func TestCollabBootPurgesRequestContentWhateverIsMounted(t *testing.T) {
	on := []string{"COLLAB_SNAPSHOTS_ENABLED", "true", "COLLAB_INBOX_ENABLED", "true"}
	cases := map[string]struct {
		pairs  []string
		legacy bool
	}{
		"both flags off":    {nil, false},
		"inbox flag off":    {[]string{"COLLAB_SNAPSHOTS_ENABLED", "true"}, false},
		"snapshot flag off": {[]string{"COLLAB_INBOX_ENABLED", "true"}, false},
		"pages off":         {append([]string{"COLLAB_UI_ENABLED", "false"}, on...), false},
		"connect not ready": {on, true},
		"mounted":           {on, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			db := newWiredSchema(t)
			// The schema a boot with both flags on leaves behind.
			t.Run("on", func(t *testing.T) { wiredBoot(t, wiredEnv(db.url, on...), wiredBootOptions{}) })
			// Asked 33 days ago and never answered: its retention is over.
			old := db.pendingRequest(t, time.Now().Add(-33*24*time.Hour))
			// The default interval: the first run does not wait for it.
			wiredBoot(t, wiredEnv(db.url, c.pairs...), wiredBootOptions{legacyAuthz: c.legacy})
			waitFor(t, "the old question to be purged", func() bool {
				return strings.HasSuffix(db.question(t, old.id), "without a question")
			})
		})
	}
}

// Only a mounted inbox judges the authority of what it holds: the purge starts
// once the store has the gate and the operation, so its first run already voids
// a request whose grant is gone. An unmounted one keeps it until its time.
func TestCollabBootRequestPurgeFollowsTheMount(t *testing.T) {
	db := newWiredSchema(t)
	on := wiredEnv(db.url, "COLLAB_SNAPSHOTS_ENABLED", "true", "COLLAB_INBOX_ENABLED", "true")
	req := db.pendingRequest(t, time.Now())
	held := db.pendingRequest(t, time.Now()) // nothing about this one changed
	db.exec(t, `UPDATE `+db.name+`.collab_grants SET state = 'revoked', revoked_at = now() WHERE id = '`+req.askGrantID+`'`)
	db.exec(t, `UPDATE `+db.name+`.collab_projects SET authority_revision = authority_revision + 1 WHERE id = '`+req.projectID+`'`)

	t.Run("inbox off", func(t *testing.T) {
		wiredBoot(t, wiredEnv(db.url, "COLLAB_SNAPSHOTS_ENABLED", "true"), wiredBootOptions{purgeEvery: 10 * time.Millisecond})
		time.Sleep(300 * time.Millisecond)
		if got := db.question(t, req.id); got != "pending with a question" {
			t.Errorf("with the inbox off the request is %s", got)
		}
	})
	t.Run("mounted", func(t *testing.T) {
		log := captureLog(t)
		wiredBoot(t, on, wiredBootOptions{})
		waitFor(t, "the lost request to be voided", func() bool { return db.question(t, req.id) == "authority_lost without a question" })
		// Time for the run to end: judging the request that holds needs the
		// gate to read its publication.
		time.Sleep(300 * time.Millisecond)
		if got := log.lines(wiredRequestPurgeFailed); len(got) != 0 {
			t.Errorf("purge failed: %v", got)
		}
		if got := db.question(t, held.id); got != "pending with a question" {
			t.Errorf("the request that holds is %s", got)
		}
	})
}

// A request purge that cannot read says so and is tried again; it neither
// passes for a clean run nor takes Connect down.
func TestCollabBootRequestPurgeReportsAFailedReadAndGoesOn(t *testing.T) {
	log := captureLog(t)
	db := newWiredSchema(t)
	old := db.pendingRequest(t, time.Now().Add(-33*24*time.Hour))
	db.exec(t, `ALTER TABLE `+db.name+`.collab_requests RENAME COLUMN ended_at TO ended_at_away`)
	// A store without the inbox applies no inbox schema, so the column stays away.
	ts := wiredBoot(t, wiredEnv(db.url), wiredBootOptions{purgeEvery: 20 * time.Millisecond})
	waitFor(t, "two failed runs to be logged", func() bool { return len(log.lines(wiredRequestPurgeFailed)) >= 2 })
	if line := log.lines(wiredRequestPurgeFailed)[0]; !strings.Contains(line, `"level":"ERROR"`) {
		t.Errorf("failure line = %s", line)
	}
	if status, _ := wiredDo(t, ts, auth.ConnectHost, http.MethodGet, "/api/v1/collab/projects", ""); status != http.StatusOK {
		t.Errorf("a failing purge took Connect down: %d", status)
	}
	if got := db.question(t, old.id); got != "pending with a question" {
		t.Fatalf("after failed runs the request is %s", got)
	}
	db.exec(t, `ALTER TABLE `+db.name+`.collab_requests RENAME COLUMN ended_at_away TO ended_at`)
	waitFor(t, "a later run to purge", func() bool { return db.question(t, old.id) == "pending without a question" })
}
