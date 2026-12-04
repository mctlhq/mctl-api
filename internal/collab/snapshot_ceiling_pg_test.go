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
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Damage keeps content only up to a ceiling: before it nothing is deleted, past
// it the content goes whatever the row says, and the run says so.
func TestPGDamagedSnapshotContentHasACeiling(t *testing.T) {
	for name, c := range map[string]struct {
		sql string
		// state is the stored state once the content is gone.
		state string
	}{
		"a document column": {`UPDATE collab_snapshot_documents SET revision = 'other' WHERE snapshot_id = $1`, SnapshotStateUnshared},
		"a missing document": {`DELETE FROM collab_snapshot_documents WHERE snapshot_id = $1
			AND source_id = (SELECT min(source_id) FROM collab_snapshot_documents WHERE snapshot_id = $1)`, SnapshotStateUnshared},
		"an unreadable audience":  {`UPDATE collab_snapshots SET audience = '"x"'::jsonb WHERE id = $1`, SnapshotStateUnshared},
		"retention moved forward": {`UPDATE collab_snapshots SET retain_until = retain_until + interval '10 years' WHERE id = $1`, SnapshotStateUnshared},
		"every time moved back": {`UPDATE collab_snapshots SET stage_expires_at = created_at - interval '10 years' WHERE id = $1`,
			SnapshotStateUnshared},
		"ended while live": {`UPDATE collab_snapshots SET ended_at = published_at WHERE id = $1`, SnapshotStateUnshared},
		"unshared with its documents": {`UPDATE collab_snapshots SET state = 'unshared', ended_at = published_at WHERE id = $1`,
			SnapshotStateUnshared},
	} {
		t.Run(name, func(t *testing.T) {
			e := newSnapEnv(t)
			ctx := context.Background()
			_, _, snap := e.shared()
			e.exec(c.sql, snap.ID)
			left := e.documents(snap.ID)
			e.advance(snapshotContentCeiling - time.Second)
			n, _ := e.s.PurgeSnapshotContent(ctx)
			if n != 0 || e.documents(snap.ID) != left {
				t.Fatalf("before the ceiling: %d, documents %s of %s", n, e.documents(snap.ID), left)
			}
			e.advance(time.Minute)
			n, err := e.s.PurgeSnapshotContent(ctx)
			wantErr(t, err, ErrDigestMismatch)
			if n != 1 || e.documents(snap.ID) != "0" || e.state(snap.ID) != c.state || !e.ended(snap.ID) {
				t.Fatalf("past the ceiling: %d %v, documents %s, state %s", n, err, e.documents(snap.ID), e.state(snap.ID))
			}
			if n, err := e.s.PurgeSnapshotContent(ctx); n != 0 || err != nil {
				t.Fatalf("the run after: %d %v", n, err)
			}
		})
	}
	t.Run("a stage whose expiry was moved forward", func(t *testing.T) {
		e := newSnapEnv(t)
		ctx := context.Background()
		p, m := e.setup()
		stage := e.stage(p, m)
		e.exec(`UPDATE collab_snapshots SET stage_expires_at = stage_expires_at + interval '10 years' WHERE id = $1`, stage.ID)
		e.advance(snapshotContentCeiling + time.Minute)
		n, err := e.s.PurgeSnapshotContent(ctx)
		wantErr(t, err, ErrDigestMismatch)
		if n != 1 || e.documents(stage.ID) != "0" || e.state(stage.ID) != SnapshotStateDiscarded {
			t.Fatalf("purge: %d %v, documents %s", n, err, e.documents(stage.ID))
		}
	})
	// One damaged value of the history deletes nothing.
	t.Run("an early event alone", func(t *testing.T) {
		e := newSnapEnv(t)
		ctx := context.Background()
		p, _, snap := e.shared()
		e.exec(`UPDATE collab_events SET created_at = created_at - interval '10 years' WHERE project_id = $1 AND kind = 'snapshot_staged'`, p.ID)
		n, err := e.s.PurgeSnapshotContent(ctx)
		wantErr(t, err, ErrDigestMismatch)
		if n != 0 || e.documents(snap.ID) != "2" || e.state(snap.ID) != SnapshotStatePublished {
			t.Fatalf("purge: %d %v, documents %s", n, err, e.documents(snap.ID))
		}
	})
}

// An archive that nothing accounts for costs the project only itself: what is
// due by its own expiry still goes.
func TestPGUnrecordedArchiveLeavesExpiryWorking(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m, snap := e.shared()
	stage := e.stage(p, m)
	e.exec(`UPDATE collab_projects SET archived_at = created_at WHERE id = $1`, p.ID)
	e.advance(SnapshotStageTTL + time.Minute)
	n, err := e.s.PurgeSnapshotContent(ctx)
	wantErr(t, err, ErrDigestMismatch)
	if n != 1 || e.documents(stage.ID) != "0" || e.documents(snap.ID) != "2" {
		t.Fatalf("purge: %d %v, documents %s and %s", n, err, e.documents(stage.ID), e.documents(snap.ID))
	}
}

// The owner's read of the stages stays on the index of the stages not yet ended,
// however many emptied ones there are.
func TestPGLiveStagesUseTheirIndex(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	stage := e.stage(p, m)
	e.backlog(stage.ID, 3000)
	e.exec(`UPDATE collab_snapshots SET ended_at = stage_expires_at WHERE id <> $1`, stage.ID)
	e.exec(`ANALYZE collab_snapshots`)
	rows, err := e.s.pool.Query(ctx, `EXPLAIN `+liveStagesSQL, p.ID, e.clock())
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(line + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan.String(), "collab_snapshots_live_stages") {
		t.Fatalf("plan:\n%s", plan.String())
	}
}

// Content of a request that contradicts its record goes at the ceiling and not
// before, on a store that runs R and on one that does not.
func TestPGDamagedRequestContentHasACeiling(t *testing.T) {
	for name, c := range map[string]struct {
		set, state string
	}{
		"content in an ended state": {`state = 'cancelled', ended_at = created_at`, RequestStateCancelled},
		"ended moved forward":       {`ended_at = ended_at + interval '10 years'`, RequestStateAuthorityLost},
		"deadline moved forward": {`state = 'pending', ended_at = NULL, reply_approved_at = NULL, deadline = deadline + interval '10 years'`,
			RequestStateAuthorityLost},
	} {
		for _, dark := range []bool{false, true} {
			mode := "with R"
			if dark {
				mode = "without R"
			}
			t.Run(name+" "+mode, func(t *testing.T) {
				a := newAnswered(t)
				ctx := context.Background()
				a.exec(`DELETE FROM collab_requests WHERE id = $1`, a.pending.ID)
				a.exec(`UPDATE collab_requests SET `+c.set+` WHERE id = $1`, a.completed.ID)
				s := a.s
				if dark {
					s = a.store(a.params, WithSnapshots(), WithInbox())
				}
				has := func() string {
					return a.scalar(`SELECT count(*) FROM collab_requests WHERE id = $1 AND `+requestHasContentSQL, a.completed.ID)
				}
				a.advance(requestContentCeiling - time.Hour)
				// By then the publication has expired, so R would void an open
				// or completed request whatever its record: with R only the
				// ceiling itself is asked here.
				if dark {
					n, _ := s.PurgeRequestContent(ctx)
					if n != 0 || has() != "1" {
						t.Fatalf("before the ceiling: %d", n)
					}
				} else if n, _ := s.purgeOverdueRequests(ctx); n != 0 || has() != "1" {
					t.Fatalf("before the ceiling: %d", n)
				}
				a.advance(2 * time.Hour)
				n, err := s.PurgeRequestContent(ctx)
				wantErr(t, err, ErrDigestMismatch)
				state := a.scalar(`SELECT state FROM collab_requests WHERE id = $1`, a.completed.ID)
				if n != 1 || has() != "0" || state != c.state {
					t.Fatalf("past the ceiling: %d %v, state %s", n, err, state)
				}
				if n, err := s.PurgeRequestContent(ctx); n != 0 || err != nil {
					t.Fatalf("the run after: %d %v", n, err)
				}
			})
		}
	}
}

// A request that agrees with itself is deleted by its age, whatever its event
// says.
func TestPGEarlyRequestEventDeletesNothing(t *testing.T) {
	a := newAnswered(t)
	a.exec(`UPDATE collab_events SET created_at = created_at - interval '10 years' WHERE project_id = $1 AND kind = 'request_asked'`, a.p.ID)
	before := a.in.dump()
	if n, err := a.s.PurgeRequestContent(context.Background()); n != 0 || err != nil || a.in.dump() != before {
		t.Fatalf("purge: %d %v", n, err)
	}
}

// Content left on a request that should hold none is deleted with an archived
// project, on a store that runs R too.
func TestPGArchiveDeletesContentOfAnEndedRequest(t *testing.T) {
	a := newAnswered(t)
	ctx := context.Background()
	a.exec(`UPDATE collab_requests SET state = 'cancelled' WHERE id = $1`, a.completed.ID)
	if _, err := a.s.ArchiveProject(ctx, a.p.ID, a.p.OwnerPrincipal); err != nil {
		t.Fatal(err)
	}
	if _, err := a.s.PurgeRequestContent(ctx); err != nil {
		t.Fatal(err)
	}
	if got := a.scalar(`SELECT state || ' ' || `+requestHasContentSQL+`::text FROM collab_requests WHERE id = $1`, a.completed.ID); got != "cancelled false" {
		t.Fatalf("after the purge: %s", got)
	}
}

// jumpOnce makes the next reading of the clock of s run ahead, and no other: a
// clock that was wrong while a purge selected its candidates.
func jumpOnce(s *Store, ahead time.Duration) {
	clock := s.clock
	var jumped atomic.Bool
	s.clock = func() time.Time {
		if jumped.CompareAndSwap(false, true) {
			return clock().Add(ahead)
		}
		return clock()
	}
}

// The ceiling is judged again by the clock of the fence that deletes.
func TestPGCeilingIsJudgedByTheClockOfTheFence(t *testing.T) {
	ctx := context.Background()
	t.Run("a snapshot", func(t *testing.T) {
		e := newSnapEnv(t)
		_, _, snap := e.shared()
		e.exec(`UPDATE collab_snapshots SET retain_until = retain_until + interval '10 years' WHERE id = $1`, snap.ID)
		e.advance(24 * time.Hour)
		jumpOnce(e.s, snapshotContentCeiling)
		if n, err := e.s.purgeOverdue(ctx); n != 0 || err != nil || e.documents(snap.ID) != "2" {
			t.Fatalf("purge: %d %v, documents %s", n, err, e.documents(snap.ID))
		}
	})
	t.Run("a request", func(t *testing.T) {
		a := newAnswered(t)
		a.exec(`UPDATE collab_requests SET ended_at = ended_at + interval '10 years' WHERE id = $1`, a.completed.ID)
		a.advance(24 * time.Hour)
		before := a.in.dump()
		jumpOnce(a.s, requestContentCeiling)
		if n, err := a.s.purgeOverdueRequests(ctx); n != 0 || err != nil || a.in.dump() != before {
			t.Fatalf("purge: %d %v", n, err)
		}
	})
}

// A stored time that is infinite, or so late that nothing can be added to it,
// fails neither the ceiling nor the deletion by age of what is beside it, and the
// ceiling takes its row too.
func TestPGUnboundedSnapshotTimes(t *testing.T) {
	for name, set := range map[string]string{
		"retention without end":   `retain_until = 'infinity'`,
		"publication without end": `published_at = 'infinity'`,
		"expiry before all time":  `stage_expires_at = '-infinity'`,
		"creation without end":    `created_at = 'infinity'`,
		"creation at the end":     `created_at = '294276-12-31 00:00:00+00'`,
		"ended without end":       `ended_at = 'infinity'`,
	} {
		t.Run(name, func(t *testing.T) {
			e := newSnapEnv(t)
			ctx := context.Background()
			p, m, snap := e.shared()
			stage := e.stage(p, m)
			e.exec(`UPDATE collab_snapshots SET `+set+` WHERE id = $1`, snap.ID)
			// Due for the ordinary purge, in the same project and run.
			e.advance(snapshotContentCeiling - time.Hour)
			_, _ = e.s.PurgeSnapshotContent(ctx)
			if e.documents(stage.ID) != "0" || e.documents(snap.ID) != "2" {
				t.Fatalf("before the ceiling: documents %s and %s", e.documents(stage.ID), e.documents(snap.ID))
			}
			e.advance(2 * time.Hour)
			n, err := e.s.PurgeSnapshotContent(ctx)
			wantErr(t, err, ErrDigestMismatch)
			if n != 1 || e.documents(snap.ID) != "0" || e.state(snap.ID) != SnapshotStateUnshared {
				t.Fatalf("past the ceiling: %d %v, documents %s", n, err, e.documents(snap.ID))
			}
		})
	}
}

// As TestPGUnboundedSnapshotTimes, for requests: the damaged one is the
// completed request, and the pending one beside it is aged out as usual.
func TestPGUnboundedRequestTimes(t *testing.T) {
	for name, set := range map[string]string{
		"creation at the end":   `created_at = '294276-12-31 00:00:00+00'`,
		"creation without end":  `created_at = 'infinity', deadline = 'infinity', state = 'pending', ended_at = NULL, reply_approved_at = NULL`,
		"all before all time":   `created_at = '-infinity', deadline = '-infinity', state = 'pending', ended_at = NULL, reply_approved_at = NULL`,
		"ended before all time": `ended_at = '-infinity', reply_approved_at = '-infinity'`,
		"ended without end":     `ended_at = 'infinity'`,
	} {
		t.Run(name, func(t *testing.T) {
			a := newAnswered(t)
			ctx := context.Background()
			// Without R, so that only the deletion by time is asked.
			s := a.store(a.params, WithSnapshots(), WithInbox())
			a.exec(`UPDATE collab_requests SET `+set+` WHERE id = $1`, a.completed.ID)
			has := func(id string) string {
				return a.scalar(`SELECT count(*) FROM collab_requests WHERE id = $1 AND `+requestHasContentSQL, id)
			}
			// The pending request is aged out, the ceiling not reached.
			a.advance(requestContentCeiling - time.Minute - a.s.now().Sub(a.completed.CreatedAt))
			a.exec(`UPDATE collab_requests SET created_at = created_at - interval '40 days', deadline = deadline - interval '40 days'
				WHERE id = $1`, a.pending.ID)
			_, _ = s.PurgeRequestContent(ctx)
			if has(a.pending.ID) != "0" || has(a.completed.ID) != "1" {
				t.Fatalf("before the ceiling: content %s and %s", has(a.pending.ID), has(a.completed.ID))
			}
			a.advance(time.Hour)
			n, err := s.PurgeRequestContent(ctx)
			wantErr(t, err, ErrDigestMismatch)
			if n != 1 || has(a.completed.ID) != "0" {
				t.Fatalf("past the ceiling: %d %v", n, err)
			}
		})
	}
}

// A pinned request whose times cannot be read does not keep its snapshot from
// ending.
func TestPGUnreadableRequestTimeDoesNotKeepASnapshot(t *testing.T) {
	a := newAnswered(t)
	a.exec(`UPDATE collab_requests SET created_at = 'infinity' WHERE id = $1`, a.completed.ID)
	a.advance(25 * time.Hour)
	_, err := a.s.PurgeSnapshotContent(context.Background())
	if err != nil || a.documents(a.snap.ID) != "0" {
		t.Fatalf("purge: %v, documents %s", err, a.documents(a.snap.ID))
	}
	if got := a.scalar(`SELECT state FROM collab_requests WHERE id = $1`, a.completed.ID); got != RequestStateAuthorityLost {
		t.Errorf("the pinned request is %s", got)
	}
}

// Without its event the age of a request comes from the row, and a creation time
// nothing can be added to fails that for no request.
func TestPGUnboundedRequestWithoutItsEvent(t *testing.T) {
	a := newAnswered(t)
	a.exec(`UPDATE collab_requests SET created_at = '294276-12-31 00:00:00+00' WHERE id = $1`, a.completed.ID)
	a.exec(`DELETE FROM collab_events WHERE kind = 'request_asked' AND detail->>'request_id' = $1`, a.completed.ID)
	if n, err := a.s.purgeOverdueRequests(context.Background()); n != 0 || err != nil {
		t.Fatalf("purge: %d %v", n, err)
	}
}
