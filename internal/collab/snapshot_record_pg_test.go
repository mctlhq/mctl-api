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
	"testing"
	"time"
)

// A stored column the manifest does not cover, altered on its own, contradicts
// the rest of the record. That is a failed read: no gate answer, status, claim
// or purge may release, void or delete on it.

// answered is a publication with a completed request pinned to it and a pending
// one.
type answered struct {
	*gateEnv
	p                  Project
	sender             string
	snap               Snapshot
	completed, pending Request
}

func newAnswered(t *testing.T) *answered {
	t.Helper()
	e := newGateEnv(t)
	ctx := context.Background()
	p, sender := e.project(e.prn()), ""
	sender = e.member(p)
	e.in.allow(p, sender)
	in := stageInput(p, sender)
	in.RetainDays = 1
	staged, err := e.s.StageSnapshot(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	a := &answered{gateEnv: e, p: p, sender: sender, snap: e.publish(staged)}
	r := e.in.start(e.in.claim(e.in.ask(p, sender)))
	draft, err := e.s.StageReply(ctx, gateReply(p, r))
	if err != nil {
		t.Fatal(err)
	}
	if a.completed, err = e.s.ApproveReply(ctx, r.ID, p.OwnerPrincipal, draft.ReplyDigest); err != nil {
		t.Fatal(err)
	}
	a.pending = e.in.ask(p, sender)
	return a
}

// all is everything the purges and the calls could delete or change.
func (a *answered) all() string {
	a.t.Helper()
	return a.in.dump() + a.snapshotRows(a.p.ID) + a.allDocuments(a.p.ID)
}

// undecided checks that everything judging the sender, the calls on the
// requests and the request purge answer the damage with a mismatch and change
// nothing. Citations are checked against the publication, for no reader.
func (a *answered) undecided() {
	t := a.t
	t.Helper()
	ctx := context.Background()
	before := a.all()
	_, sources, got := a.call(a.p, a.sender, "", a.snap.Ref(), a.clock(), gateCitation(a.p, 1, 1))
	wantGate(t, "the gate", got, ErrDigestMismatch, ErrDigestMismatch, nil)
	if len(sources) != 1 {
		t.Errorf("citations of the publication: %+v", sources)
	}
	for _, id := range []string{a.completed.ID, a.pending.ID} {
		released, err := a.s.RequestStatus(ctx, id, a.sender)
		wantErr(t, err, ErrDigestMismatch)
		if released.Question != "" || released.Reply != nil {
			t.Errorf("a failed read released %+v", released)
		}
	}
	claimed, err := a.s.Claim(ctx, ClaimInput{RequestID: a.pending.ID, Recipient: a.p.OwnerPrincipal, IdempotencyKey: key()})
	wantErr(t, err, ErrDigestMismatch)
	if claimed.Question != "" {
		t.Errorf("a failed read released %+v", claimed)
	}
	read, err := a.s.GetSnapshot(ctx, a.p.ID, a.sender)
	wantErr(t, err, ErrDigestMismatch)
	if !gotAnything(read) {
		n, err := a.s.PurgeRequestContent(ctx)
		wantErr(t, err, ErrDigestMismatch)
		if n != 0 {
			t.Errorf("the request purge deleted the content of %d", n)
		}
	} else {
		t.Errorf("a failed read released %+v", read)
	}
	if after := a.all(); after != before {
		t.Fatalf("a failed read changed the record:\n%s\n%s", before, after)
	}
}

func TestPGAlteredInvitationDecidesNothing(t *testing.T) {
	const entry = `UPDATE collab_snapshots SET audience = jsonb_set(audience, '{0,invitation_id}', to_jsonb($2::text)) WHERE id = $1`
	t.Run("an unknown invitation in the audience", func(t *testing.T) {
		a := newAnswered(t)
		a.exec(entry, a.snap.ID, "cinv_00000000000000000000000000")
		a.undecided()
		_, err := a.s.PurgeSnapshotContent(context.Background())
		if err != nil {
			t.Fatalf("nothing is due: %v", err)
		}
	})
	t.Run("another member's invitation in the audience", func(t *testing.T) {
		a := newAnswered(t)
		other := a.member(a.p)
		a.exec(entry, a.snap.ID, a.scalar(`SELECT invitation_id FROM collab_memberships WHERE project_id = $1 AND principal_id = $2`, a.p.ID, other))
		a.undecided()
	})
	t.Run("another invitation in the membership", func(t *testing.T) {
		a := newAnswered(t)
		other := a.member(a.p)
		a.exec(`UPDATE collab_memberships m SET invitation_id = o.invitation_id FROM collab_memberships o
			WHERE m.project_id = $1 AND m.principal_id = $2 AND o.project_id = $1 AND o.principal_id = $3`, a.p.ID, a.sender, other)
		a.undecided()
	})
	// The other direction: the entry rewritten to the membership of a rejoin
	// would give the publication to a member it never named.
	t.Run("the audience moved to a rejoined member", func(t *testing.T) {
		e := newSnapEnv(t)
		ctx := context.Background()
		p, m, snap := e.shared()
		stage := e.stage(p, m)
		if _, err := e.s.RemoveMember(ctx, p.ID, m, e.owner); err != nil {
			t.Fatal(err)
		}
		e.join(p, m)
		e.grantFor(p, m, OperationQuery, MaxGrantTTL)
		_, err := e.s.GetSnapshot(ctx, p.ID, m)
		wantErr(t, err, ErrSnapshotNotFound)
		_, err = tryPublish(e.s, stage)
		wantErr(t, err, ErrNotMember)
		for _, id := range []string{snap.ID, stage.ID} {
			e.exec(`UPDATE collab_snapshots s SET audience = jsonb_set(audience, '{0,invitation_id}', to_jsonb(m.invitation_id))
				FROM collab_memberships m WHERE s.id = $1 AND m.project_id = s.project_id AND m.principal_id = $2`, id, m)
		}
		got, err := e.s.GetSnapshot(ctx, p.ID, m)
		wantErr(t, err, ErrDigestMismatch)
		if gotAnything(got) {
			t.Fatalf("released %+v", got)
		}
		_, err = tryPublish(e.s, stage)
		wantErr(t, err, ErrDigestMismatch)
		if e.published(p.ID) != snap.ID {
			t.Fatalf("published %s", e.published(p.ID))
		}
	})
}

// A rejoin that happened is still read as one, whatever the clocks of the
// replicas that recorded it say.
func TestPGRejoinIsReadFromTheOrderOfEvents(t *testing.T) {
	a := newAnswered(t)
	ctx := context.Background()
	if _, err := a.s.RemoveMember(ctx, a.p.ID, a.sender, a.p.OwnerPrincipal); err != nil {
		t.Fatal(err)
	}
	a.advance(-time.Hour) // the rejoin is stamped before the stage
	a.join(a.p, a.sender)
	a.advance(time.Hour)
	_, _, got := a.call(a.p, a.sender, "", a.snap.Ref(), a.clock())
	wantGate(t, "rejoined", got, ErrSnapshotNotFound, ErrSnapshotNotFound, nil)
}

func TestPGAlteredSnapshotTimesDecideNothing(t *testing.T) {
	for name, c := range map[string]struct {
		sql     string
		advance time.Duration
		// purge says that the snapshot purge takes the row for due and has to
		// report that it left it alone.
		purge bool
	}{
		// A one day publication moved forward: the day is over, the row says not.
		"retention extended": {sql: `UPDATE collab_snapshots SET retain_until = retain_until + interval '20 days' WHERE id = $1`,
			advance: 25 * time.Hour},
		"retention shortened": {sql: `UPDATE collab_snapshots SET retain_until = published_at + interval '1 microsecond' WHERE id = $1`,
			advance: time.Minute, purge: true},
		"publication moved back": {sql: `UPDATE collab_snapshots SET published_at = published_at - interval '2 days' WHERE id = $1`},
		"publication and retention moved past the stage": {sql: `UPDATE collab_snapshots
			SET published_at = published_at + interval '20 days', retain_until = retain_until + interval '20 days' WHERE id = $1`,
			advance: 25 * time.Hour},
		// Consistent with each other: only the manifest tells.
		"retain days and retention": {sql: `UPDATE collab_snapshots SET retain_days = 2, retain_until = published_at + interval '48 hours' WHERE id = $1`,
			advance: 49 * time.Hour, purge: true},
		"stage expiry":                {sql: `UPDATE collab_snapshots SET stage_expires_at = stage_expires_at + interval '1 day' WHERE id = $1`},
		"ended while live":            {sql: `UPDATE collab_snapshots SET ended_at = published_at WHERE id = $1`},
		"unshared without an end":     {sql: `UPDATE collab_snapshots SET state = 'unshared' WHERE id = $1`},
		"unshared with its documents": {sql: `UPDATE collab_snapshots SET state = 'unshared', ended_at = published_at WHERE id = $1`},
	} {
		t.Run(name, func(t *testing.T) {
			a := newAnswered(t)
			ctx := context.Background()
			a.exec(c.sql, a.snap.ID)
			a.advance(c.advance)
			before := a.all()
			// Reads of a project whose damaged row no longer is the current one
			// answer nothing found; the pinned row is what the requests ask about.
			_, _, got := a.call(a.p, a.sender, "", a.snap.Ref(), a.clock(), gateCitation(a.p, 1, 1))
			if got.check == nil || got.cite == nil {
				t.Fatalf("the gate accepted the row: %+v", got)
			}
			wantErr(t, got.check, ErrDigestMismatch)
			wantErr(t, got.cite, ErrDigestMismatch)
			released, err := a.s.RequestStatus(ctx, a.completed.ID, a.sender)
			wantErr(t, err, ErrDigestMismatch)
			if released.Reply != nil || released.Question != "" {
				t.Errorf("released %+v", released)
			}
			n, err := a.s.PurgeRequestContent(ctx)
			wantErr(t, err, ErrDigestMismatch)
			if n != 0 {
				t.Errorf("the request purge deleted the content of %d", n)
			}
			n, err = a.s.PurgeSnapshotContent(ctx)
			if c.purge {
				wantErr(t, err, ErrDigestMismatch)
			} else if err != nil {
				t.Errorf("snapshot purge: %v", err)
			}
			if n != 0 {
				t.Errorf("the snapshot purge ended %d", n)
			}
			if after := a.all(); after != before {
				t.Fatalf("damage changed the record:\n%s\n%s", before, after)
			}
		})
	}
}

// Rows as their writers leave them pass, through to their purge: published and
// staged at a time with microseconds, superseded, and expired.
func TestPGWrittenRecordsAgree(t *testing.T) {
	a := newAnswered(t)
	ctx := context.Background()
	a.advance(1234567 * time.Nanosecond)
	next := a.publish(a.stage(a.p, a.sender))
	stale := a.stage(a.p, a.sender)
	a.advance(31 * 24 * time.Hour)
	n, err := a.s.PurgeSnapshotContent(ctx)
	if err != nil || n != 2 {
		t.Fatalf("purge of %s and %s: %d %v", next.ID, stale.ID, n, err)
	}
	// The first publication was superseded, the second expired and emptied.
	for _, ref := range []SnapshotRef{a.snap.Ref(), next.Ref()} {
		_, _, got := a.call(a.p, a.sender, "", ref, a.clock())
		wantGate(t, "ended", got, ErrSnapshotNotFound, ErrSnapshotNotFound, ErrSnapshotNotFound)
	}
}

// A stage whose expiry was moved is neither deleted nor listed as if it were
// not there.
func TestPGAlteredStageExpiryDeletesNothing(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	stage := e.stage(p, m)
	e.exec(`UPDATE collab_snapshots SET stage_expires_at = created_at + interval '1 second' WHERE id = $1`, stage.ID)
	e.advance(time.Minute)
	n, err := e.s.PurgeSnapshotContent(ctx)
	wantErr(t, err, ErrDigestMismatch)
	if n != 0 || e.documents(stage.ID) != "2" || e.state(stage.ID) != SnapshotStateStaged {
		t.Fatalf("purge: %d, documents %s", n, e.documents(stage.ID))
	}
	got, err := e.s.GetSnapshot(ctx, p.ID, e.owner)
	wantErr(t, err, ErrDigestMismatch)
	if gotAnything(got) {
		t.Fatalf("released %+v", got)
	}
	_, err = e.s.GetSnapshotPreviewFor(ctx, stage.ID, e.owner)
	wantErr(t, err, ErrDigestMismatch)
	_, err = tryPublish(e.s, stage)
	wantErr(t, err, ErrDigestMismatch)
	// Taking it away stays possible.
	if _, err := e.s.DiscardSnapshot(ctx, stage.ID, e.owner); err != nil {
		t.Fatalf("discard: %v", err)
	}
}

// A publication whose retention was moved back is not left out of the shared
// list as an expired one.
func TestPGAlteredRetentionFailsTheList(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	_, m, snap := e.shared()
	e.exec(`UPDATE collab_snapshots SET retain_until = published_at + interval '1 second' WHERE id = $1`, snap.ID)
	e.advance(time.Minute)
	got, err := e.s.ListSnapshots(ctx, m)
	wantErr(t, err, ErrDigestMismatch)
	if len(got.Items) != 0 {
		t.Fatalf("list: %+v", got)
	}
}

// A row the purge leaves alone does not stop the rows after it.
func TestPGPurgeGoesOnPastAContradiction(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	first := e.stage(p, m)
	e.backlog(first.ID, purgeBatch+5)
	e.exec(`UPDATE collab_snapshots SET stage_expires_at = created_at + interval '1 second' WHERE id = $1`, first.ID)
	e.advance(SnapshotStageTTL)
	n, err := e.s.PurgeSnapshotContent(ctx)
	wantErr(t, err, ErrDigestMismatch)
	if n != purgeBatch+5 || e.documents(first.ID) != "2" {
		t.Fatalf("purge: %d %v, documents of the damaged one %s", n, err, e.documents(first.ID))
	}
}

func TestPGAlteredRequestTimesAreNotPurged(t *testing.T) {
	const old = RequestContentRetention + 24*time.Hour
	for name, set := range map[string]string{
		"ended moved back":          `ended_at = ended_at - interval '40 days'`,
		"deadline moved back":       `state = 'pending', ended_at = NULL, reply_approved_at = NULL, deadline = created_at - interval '40 days'`,
		"open yet ended":            `state = 'pending', ended_at = created_at - interval '40 days', reply_approved_at = NULL`,
		"content in an ended state": `state = 'cancelled', ended_at = created_at - interval '40 days'`,
		"approval after the deadline": `deadline = created_at + interval '5 minutes', ended_at = created_at + interval '1 hour',
			reply_approved_at = created_at + interval '1 hour'`,
	} {
		t.Run(name, func(t *testing.T) {
			a := newAnswered(t)
			ctx := context.Background()
			a.exec(`UPDATE collab_requests SET `+set+` WHERE id = $1`, a.completed.ID)
			if name == "approval after the deadline" {
				a.advance(old)
				// Only the damaged one is looked at.
				a.exec(`DELETE FROM collab_requests WHERE id = $1`, a.pending.ID)
			}
			// The store without the operation deletes by time and archive only.
			dark := a.store(a.params, WithSnapshots(), WithInbox())
			before := a.in.dump()
			n, err := dark.PurgeRequestContent(ctx)
			wantErr(t, err, ErrDigestMismatch)
			if n != 0 || a.in.dump() != before {
				t.Fatalf("purge: %d", n)
			}
		})
	}
}

// archived_at that the history of the project does not account for deletes
// nothing, through either purge or through R.
func TestPGUnrecordedArchiveDeletesNothing(t *testing.T) {
	a := newAnswered(t)
	ctx := context.Background()
	a.exec(`UPDATE collab_projects SET archived_at = created_at WHERE id = $1`, a.p.ID)
	before := a.all()
	for name, s := range map[string]*Store{"with R": a.s, "without": a.store(a.params, WithSnapshots(), WithInbox())} {
		n, err := s.PurgeRequestContent(ctx)
		wantErr(t, err, ErrDigestMismatch)
		m, err := s.PurgeSnapshotContent(ctx)
		wantErr(t, err, ErrDigestMismatch)
		if n != 0 || m != 0 || a.all() != before {
			t.Fatalf("%s: %d %d", name, n, m)
		}
	}
	_, err := a.s.RequestStatus(ctx, a.completed.ID, a.sender)
	wantErr(t, err, ErrDigestMismatch)
	if a.all() != before {
		t.Fatal("status changed the record")
	}
	// An archive that happened still deletes.
	a.exec(`UPDATE collab_projects SET archived_at = NULL WHERE id = $1`, a.p.ID)
	if _, err := a.s.ArchiveProject(ctx, a.p.ID, a.p.OwnerPrincipal); err != nil {
		t.Fatal(err)
	}
	if n, err := a.s.PurgeRequestContent(ctx); err != nil || n != 2 {
		t.Fatalf("purge after the archive: %d %v", n, err)
	}
}

// A newer publication supersedes a pinned one only once it has been read.
func TestPGStaleCitationBehindADamagedPublication(t *testing.T) {
	for name, sql := range map[string]string{
		"missing documents": `DELETE FROM collab_snapshot_documents WHERE snapshot_id = $1`,
		"corrupt content":   `UPDATE collab_snapshot_documents SET content = 'omega'::bytea WHERE snapshot_id = $1`,
	} {
		t.Run(name, func(t *testing.T) {
			e := newGateEnv(t)
			p, reader, first := e.shared()
			second := e.publish(e.stage(p, reader))
			e.exec(sql, second.ID)
			_, sources, got := e.call(p, reader, "", first.Ref(), e.clock(), gateCitation(p, 1, 1))
			wantErr(t, got.cite, ErrDigestMismatch)
			if sources != nil {
				t.Errorf("cited %+v", sources)
			}
			read, err := e.s.ReadSource(context.Background(), ReadInput{ProjectID: p.ID, Caller: reader, SnapshotID: first.ID,
				SourceID: SourceID(p.ID, "docs/a.md", "")})
			wantErr(t, err, ErrDigestMismatch)
			if read.Content != "" {
				t.Errorf("read %+v", read)
			}
		})
	}
}
