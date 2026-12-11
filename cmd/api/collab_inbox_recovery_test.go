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
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/collab"
)

// Recovery through wireCollab: a claim whose answer was lost, and an inbox
// whose schema step fails.

// A claim is committed and its answer never arrives. The same call, to a fresh
// instance of the server over the same database, answers the same request under
// the same fence, and the request was claimed once.
func TestCollabE2ELostClaimAnswerIsRetried(t *testing.T) {
	e := newInboxE2E(t)
	project := e.project(t, inboxE2EAnna, inboxE2EBruno)
	e.grant(t, inboxE2EAnna, project, inboxE2EBruno, collab.OperationAsk)
	e.grant(t, inboxE2EAnna, project, inboxE2EBruno, collab.OperationQuery)
	e.publish(t, inboxE2EAnna, project, inboxE2EBruno, 1, inboxE2EShared)
	r := e.ask(t, inboxE2EBruno, project, "Heron question: claimed once?")
	claim := map[string]any{"request_id": r.ID, "idempotency_key": "lost-claim"}

	header, call := e.toolCall(t, inboxE2EAnna, "mctl_claim_collab_request", claim)
	req, err := http.NewRequest(http.MethodPost, e.ts.URL+"/mcp", strings.NewReader(call))
	if err != nil {
		t.Fatal(err)
	}
	req.Host, req.Header = auth.ConnectHost, header
	e.loseNext.Store(true)
	// A connection of its own: a reused one would have the client send the call
	// again by itself.
	client := &http.Client{Timeout: 40 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	if resp, err := client.Do(req); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("the answer arrived: %d", resp.StatusCode)
	}
	if e.loseNext.Load() {
		t.Fatal("the server never saw the call")
	}
	claimed := func() int {
		return e.count(t, `SELECT count(*) FROM $S.collab_events WHERE kind = 'request_claimed' AND detail->>'request_id' = $1`, r.ID)
	}
	fence := e.count(t, `SELECT claim_fence FROM $S.collab_requests WHERE id = $1 AND state = 'claimed'`, r.ID)
	if n := claimed(); n != 1 {
		t.Fatalf("the lost claim left %d claim events", n)
	}

	e.remount(t)
	var got inboxE2ERequest
	e.ok(t, inboxE2EAnna, "mctl_claim_collab_request", claim, &got)
	if got.ID != r.ID || got.State != collab.RequestStateClaimed || got.ClaimFence != int64(fence) || got.Question != r.Question {
		t.Errorf("retry = %+v, want request %s under fence %d", got, r.ID, fence)
	}
	if n := claimed(); n != 1 {
		t.Errorf("claim events after the retry = %d, want 1", n)
	}
	var started inboxE2ERequest
	e.ok(t, inboxE2EAnna, "mctl_start_collab_request", map[string]any{"request_id": r.ID, "claim_fence": got.ClaimFence}, &started)
	if started.State != collab.RequestStateRunning {
		t.Errorf("start under the retried fence = %+v", started)
	}
}

type bootPublication struct{ projectID, snapshotID string }

// currentPublication stores a publication that is current, and leaves the
// schema with the snapshot tables only.
func (s *wiredSchema) currentPublication(t *testing.T) bootPublication {
	t.Helper()
	ctx := context.Background()
	st, err := collab.NewStore(ctx, s.url, collab.WithOwnerRoleReader(bootRoles{}), collab.WithSnapshots())
	if err != nil {
		t.Fatalf("seed store: %v", err)
	}
	defer st.Close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	p, member := s.wiredMember(t, st, time.Now())
	snap, err := st.StageSnapshot(ctx, collab.StageInput{ProjectID: p.ID, Actor: bootPrn, Audience: []string{member},
		RetainDays: 30, IdempotencyKey: "stage-" + member, Documents: []collab.SourceInput{{Path: "docs/a.md",
			Kind: collab.SourceKindOriginal, Classification: collab.ClassificationInternal, Content: "alpha\n"}}})
	must(err)
	_, err = st.PublishSnapshot(ctx, snap.ID, bootPrn, snap.ManifestDigest)
	must(err)
	return bootPublication{p.ID, snap.ID}
}

// A schema step of the inbox that fails costs the inbox and nothing else:
// Connect and the snapshots are mounted and answer reads, one line says why, and
// the request purge that cannot read says so without taking anything down.
func TestCollabBootInboxSchemaFailureLeavesTheRest(t *testing.T) {
	log := captureLog(t)
	db := newWiredSchema(t)
	// A publication to read, and a request table the inbox schema cannot be
	// applied to: it exists without the columns an index needs.
	st := db.currentPublication(t)
	db.exec(t, `CREATE TABLE `+db.name+`.collab_requests (id TEXT PRIMARY KEY)`)

	ts := wiredBoot(t, wiredEnv(db.url, "COLLAB_SNAPSHOTS_ENABLED", "true", "COLLAB_INBOX_ENABLED", "true"),
		wiredBootOptions{purgeEvery: 20 * time.Millisecond})

	wantNames(t, "tools", wiredTools(t, ts), wiredBaseTools, wiredSnapshotTools)
	if routes := wiredRoutes(t, ts); len(routes) != 20 || inboxRoutesOf(routes) != 0 {
		t.Errorf("routes = %d %v, want 20 and none of the inbox", len(routes), routes)
	}
	for _, path := range []string{"/api/v1/collab/projects", "/api/v1/collab/projects/" + st.projectID + "/snapshot"} {
		if status, body := wiredDo(t, ts, auth.ConnectHost, http.MethodGet, path, ""); status != http.StatusOK || !strings.Contains(body, st.projectID) {
			t.Errorf("GET %s = %d %s", path, status, body)
		}
	}
	if out := bootCall(t, ts, bootToken(t), "mctl_get_collab_snapshot", map[string]any{"project_id": st.projectID}); !strings.Contains(out, st.snapshotID) {
		t.Errorf("snapshot tool: %s", out)
	}
	if status, _ := wiredDo(t, ts, auth.ConnectHost, http.MethodGet, wiredReplyPage, ""); status != http.StatusNotFound {
		t.Errorf("reply page = %d, want 404", status)
	}
	wiredGrantsFollow(t, db, ts, false)
	for msg, want := range map[string]string{"collab inbox schema failed": "create inbox schema", wiredInboxNotMounted: "inbox schema step failed"} {
		if got := log.lines(msg); len(got) != 1 || !strings.Contains(got[0], want) || !strings.Contains(got[0], `"level":"ERROR"`) {
			t.Errorf("%q lines = %v, want one naming %q", msg, got, want)
		}
	}
	if got := append(log.lines(wiredInboxMounted), log.lines("collaboration store init failed; connect not ready")...); len(got) != 0 {
		t.Errorf("lines = %v", got)
	}
	waitFor(t, "the request purge to report what it cannot read", func() bool { return len(log.lines(wiredRequestPurgeFailed)) >= 1 })
	if got := log.lines(wiredPurgeFailed); len(got) != 0 {
		t.Errorf("snapshot purge failed: %v", got)
	}
	// Ending a publication has to void what is pinned to it. It cannot look, so
	// it ends nothing.
	if status, body := wiredDo(t, ts, auth.ConnectHost, http.MethodDelete, "/api/v1/collab/projects/"+st.projectID+"/snapshot", ""); status < 500 {
		t.Errorf("unshare = %d %s, want a failure", status, body)
	}
	if n := db.documents(t, st.snapshotID); n != 1 {
		t.Errorf("documents = %d", n)
	}
}
