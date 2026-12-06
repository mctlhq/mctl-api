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

package collab

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// The rollback steps of the runbook (contract C1) are in the document, and its
// manual delete leaves a project without content in a state the store reads.
func TestPGSnapshotRollbackRunbook(t *testing.T) {
	sql := runbookDelete(t)

	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	published := e.publish(e.stage(p, m))
	staged := e.stage(p, m)
	other, om := e.setup()
	kept := e.publish(e.stage(other, om))
	runRunbookDelete(t, e, sql, p.ID)
	if got := e.allDocuments(p.ID); got != "0" {
		t.Errorf("documents left = %s", got)
	}
	for id, want := range map[string]string{published.ID: SnapshotStateUnshared, staged.ID: SnapshotStateDiscarded, kept.ID: SnapshotStatePublished} {
		if got := e.state(id); got != want {
			t.Errorf("%s = %s, want %s", id, got, want)
		}
	}
	if preview, err := e.s.GetSnapshotPreviewFor(ctx, published.ID, e.owner); err != nil || len(preview.Contents) != 0 {
		t.Errorf("preview after the delete: %+v %v", preview, err)
	}
	if preview, err := e.s.GetSnapshotPreviewFor(ctx, kept.ID, e.owner); err != nil || len(preview.Contents) != 2 {
		t.Errorf("another project: %+v %v", preview, err)
	}
}

// On a database with the inbox the manual delete also ends every request pinned
// to a publication of the project, completed ones included, and deletes its
// question and reply (contract C3).
func TestPGSnapshotRollbackRunbookVoidsPinnedRequests(t *testing.T) {
	sql := runbookDelete(t)
	e := newSnapEnv(t)
	ctx := context.Background()
	gate := &snapGate{current: map[string]SnapshotRef{}, errFor: map[string]error{}, ends: map[string]time.Time{}, docs: map[string]Source{}}
	e.s = e.store(e.params, WithSnapshots(), WithInbox(), WithSnapshotGate(gate))
	e.s.EnableAskOperation()
	inbox := &inboxEnv{testEnv: e.testEnv, gate: gate, params: e.params}
	// shared is a project with a publication, a completed request pinned to it
	// and a pending one.
	shared := func() (p Project, sender, completed, pending string) {
		p, sender = e.setup()
		snap := e.publish(e.stage(p, sender))
		gate.current[p.ID] = SnapshotRef{SnapshotID: snap.ID, Version: snap.Version, ManifestDigest: snap.ManifestDigest}
		content := []byte("one\ntwo\nthree\n")
		gate.docs[snap.ID] = Source{SourceID: SourceID(p.ID, "docs/a.md", ""), Path: "docs/a.md", Kind: SourceKindOriginal,
			Classification: ClassificationInternal, Size: len(content), Lines: 3, ContentSHA256: ContentSHA256(content)}
		inbox.allow(p, sender)
		done, _ := inbox.completed(p, sender)
		return p, sender, done.ID, inbox.ask(p, sender).ID
	}
	p, sender, completed, pending := shared()
	// Content left on a request that should hold none goes too.
	damaged := inbox.ask(p, sender).ID
	e.exec(`UPDATE collab_requests SET state = 'cancelled', ended_at = created_at WHERE id = $1`, damaged)
	_, otherSender, kept, _ := shared()
	if row := inbox.row(completed); row.state != RequestStateCompleted || row.question == nil {
		t.Fatalf("before the delete: %+v", row)
	}

	runRunbookDelete(t, e, sql, p.ID)

	for _, id := range []string{completed, pending} {
		if got := e.scalar(`SELECT state = 'authority_lost' AND ended_at IS NOT NULL AND lease_expires_at IS NULL
			AND claim_key IS NULL AND NOT `+requestHasContentSQL+` FROM collab_requests WHERE id = $1`, id); got != "true" {
			t.Errorf("request %s was not voided: %s", id, e.scalar(`SELECT row_to_json(r) FROM collab_requests r WHERE id = $1`, id))
		}
		if got, err := e.s.RequestStatus(ctx, id, sender); err != nil || got.State != RequestStateAuthorityLost || got.Reply != nil {
			t.Errorf("status of %s: %+v %v", id, got, err)
		}
	}
	if got := e.scalar(`SELECT state || ' ' || `+requestHasContentSQL+`::text FROM collab_requests WHERE id = $1`, damaged); got != "cancelled false" {
		t.Errorf("the damaged request: %s", got)
	}
	if got, err := e.s.RequestStatus(ctx, kept, otherSender); err != nil || got.State != RequestStateCompleted || got.Reply == nil {
		t.Errorf("a request of another project: %+v %v", got, err)
	}
}

// runbookDelete is the manual delete of the rollback section of the runbook,
// after checking that the section says what it has to.
func runbookDelete(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../docs/collaboration.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(raw), "### Rollback of published snapshots\n")
	if !found {
		t.Fatal("the runbook has no rollback section")
	}
	section, _, _ = strings.Cut(section, "\n## ")
	for _, want := range []string{"ROLLOUT_MARKER", "archives", `"archived": true`, "nothing is purged", "owner's approval"} {
		if !strings.Contains(section, want) {
			t.Errorf("the rollback section does not say %q", want)
		}
	}
	_, sql, found := strings.Cut(section, "```sql\n")
	sql, _, closed := strings.Cut(sql, "```")
	if !found || !closed {
		t.Fatal("the rollback section has no manual delete")
	}
	return sql
}

// runRunbookDelete runs it as written, for one project.
func runRunbookDelete(t *testing.T, e *snapEnv, sql, projectID string) {
	t.Helper()
	ctx := context.Background()
	conn, err := e.s.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Conn().PgConn().Exec(ctx, strings.ReplaceAll(sql, "cprj_REPLACE_ME", projectID)).ReadAll(); err != nil {
		t.Fatal(err)
	}
}
