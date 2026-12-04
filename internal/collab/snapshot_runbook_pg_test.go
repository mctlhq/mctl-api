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
)

// The rollback steps of the runbook (contract C1) are in the document, and its
// manual delete leaves a project without content in a state the store reads.
func TestPGSnapshotRollbackRunbook(t *testing.T) {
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

	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	published := e.publish(e.stage(p, m))
	staged := e.stage(p, m)
	other, om := e.setup()
	kept := e.publish(e.stage(other, om))
	conn, err := e.s.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Conn().PgConn().Exec(ctx, strings.ReplaceAll(sql, "cprj_REPLACE_ME", p.ID)).ReadAll(); err != nil {
		t.Fatal(err)
	}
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
