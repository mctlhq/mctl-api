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
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// purgeActor is the actor of the events the purge appends: no principal acts.
const purgeActor = "system:purge"

// purgeBatch is the most snapshots of a project one fence of the purge ends.
// The fence has the budget of one call, so a backlog ended in one transaction
// could outgrow it and never shrink.
const purgeBatch = 100

// duePredicate selects the snapshots of a project whose content must go: all
// that still hold it once the project is archived, and otherwise expired stages
// and expired publications. $1 is the time, archived the condition under which
// the project is archived.
func duePredicate(archived string) string {
	return `s.state IN ('staged','published') AND s.ended_at IS NULL AND (` + archived + `
		OR (s.state = 'staged' AND s.stage_expires_at <= $1)
		OR (s.state = 'published' AND s.retain_until <= $1))`
}

// PurgeSnapshotContent deletes the documents of expired stages, expired
// publications and archived projects, each project under fences of its own, and
// returns how many snapshots lost their content. An expired row keeps its
// stored state; one of an archived project becomes unshared or discarded.
//
// Nothing is deleted by time on a row that contradicts itself (checkRecord), nor
// by retention on a publication that no longer matches its manifest, which
// covers retain_days: such a row keeps its documents and is reported, until it
// is older than any snapshot may hold content (purgeOverdue). A project is
// archived only if its history says so.
//
// It runs whatever features the store was built with. If the snapshot tables
// were never created there is nothing to do. Any read or write that fails is
// returned: a project that could not be purged does not stop the others, and
// the count covers the committed ones only.
func (s *Store) PurgeSnapshotContent(ctx context.Context) (int64, error) {
	projects, err := s.purgeCandidates(ctx)
	if err != nil {
		return 0, err
	}
	var total int64
	var failed []error
	for _, id := range projects {
		n, err := s.purgeProject(ctx, id)
		total += n
		if err != nil {
			failed = append(failed, fmt.Errorf("collab: purge project %s: %w", id, err))
		}
		if ctx.Err() != nil {
			failed = append(failed, fmt.Errorf("collab: purge: %w", ctx.Err()))
			break
		}
	}
	if ctx.Err() == nil {
		n, err := s.purgeOverdue(ctx)
		total += n
		failed = append(failed, err)
	}
	return total, errors.Join(failed...)
}

// purgeCandidates is an unlocked prefilter; each project is decided again under
// its lock.
func (s *Store) purgeCandidates(ctx context.Context) ([]string, error) {
	var out []string
	wait := fenceSlotWait
	err := s.boundedLookup(ctx, &wait, func(ctx context.Context) error {
		var exists bool
		if err := s.pool.QueryRow(ctx, `SELECT to_regclass('collab_snapshots') IS NOT NULL`).Scan(&exists); err != nil {
			return fmt.Errorf("collab: purge tables: %w", err)
		}
		if !exists {
			return nil
		}
		rows, err := s.pool.Query(ctx, `SELECT DISTINCT s.project_id FROM collab_snapshots s
			JOIN collab_projects p ON p.id = s.project_id
			WHERE `+duePredicate(`p.archived_at IS NOT NULL`)+` ORDER BY s.project_id`, s.now())
		if err != nil {
			return fmt.Errorf("collab: purge candidates: %w", err)
		}
		if out, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return fmt.Errorf("collab: purge candidates: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// purgeProject ends everything due in a project, a batch at a time, in the order
// of the ids. A batch that runs out of the call budget is tried again at a tenth
// of its size, down to one snapshot, so that a slow database still lets the
// backlog shrink. The count covers the batches known to be committed, also when
// a later one fails. A batch that ran out of time at its commit may have
// committed all the same, so the retries go on but the call reports that its
// count may be short. Rows left alone because they contradict their record are
// reported, and the batches after them still run.
func (s *Store) purgeProject(ctx context.Context, projectID string) (int64, error) {
	var total int64
	var failed error
	limit, after := purgeBatch, ""
	for {
		b, err := s.purgeProjectBatch(ctx, projectID, after, limit)
		total += b.ended
		switch {
		case err == nil:
			failed = errors.Join(failed, b.contradicting)
			if b.read < limit {
				return total, failed
			}
			after = b.last
		case limit > 1 && errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil:
			if b.committing {
				failed = errors.Join(failed, fmt.Errorf("collab: purge: a batch may have committed uncounted: %w", err))
			}
			limit = max(1, limit/10)
		default:
			return total, errors.Join(failed, err)
		}
	}
}

// purgedBatch is what one fence of the purge did.
type purgedBatch struct {
	ended int64
	// read is how many due rows the fence read, and last the id of the last.
	read int
	last string
	// contradicting reports the rows it left alone.
	contradicting error
	// committing says that all statements succeeded, so that an error is one of
	// the commit, whose outcome may be unknown.
	committing bool
}

// dueRow reads the due rows of the project after id after.
func dueRows(ctx context.Context, tx pgx.Tx, p *Project, archived bool, now time.Time, after string, limit int) ([]snapshotRow, error) {
	// Not scanSnapshot: an audience that cannot be read must not keep a stage
	// or the content of an archived project past its end.
	rows, err := tx.Query(ctx, `SELECT s.id, s.state, s.retain_days, s.created_at, s.stage_expires_at, s.published_at, s.retain_until
		FROM collab_snapshots s WHERE `+duePredicate(`$3`)+` AND s.project_id = $2 AND s.id > $4 ORDER BY s.id LIMIT $5`,
		now, p.ID, archived, after, limit)
	if err != nil {
		return nil, fmt.Errorf("collab: due snapshots: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (snapshotRow, error) {
		r := snapshotRow{ProjectID: p.ID}
		var created, expires, published, retain pgtype.Timestamptz
		err := row.Scan(&r.ID, &r.State, &r.RetainDays, &created, &expires, &published, &retain)
		r.setPurgeTimes(created, expires, published, retain, pgtype.Timestamptz{})
		return r, err
	})
	if err != nil {
		return nil, fmt.Errorf("collab: due snapshots: %w", err)
	}
	return out, nil
}

// setPurgeTimes takes the times of a row as stored. The column types admit
// -infinity and infinity, which no writer produces and a time.Time cannot hold:
// such a value is left unset and marks the row as contradicting its record, so
// that it fails neither the scan nor, with it, the deletion of other rows.
func (r *snapshotRow) setPurgeTimes(created, expires, published, retain, ended pgtype.Timestamptz) {
	value := func(t pgtype.Timestamptz) *time.Time {
		if !t.Valid {
			return nil
		}
		if t.InfinityModifier != pgtype.Finite {
			r.nonFinite = true
			return nil
		}
		return &t.Time
	}
	if t := value(created); t != nil {
		r.CreatedAt = *t
	}
	if t := value(expires); t != nil {
		r.StageExpiresAt = *t
	}
	r.PublishedAt, r.RetainUntil, r.EndedAt = value(published), value(retain), value(ended)
}

// checkExpiry holds a row that is due by time to its record and, for a
// publication, to the manifest, which covers retain_days. A read that fails is
// returned as it is; ErrDigestMismatch says the row must be left alone.
func checkExpiry(ctx context.Context, tx pgx.Tx, r *snapshotRow) error {
	if err := r.checkRecord(); err != nil {
		return err
	}
	if r.State != SnapshotStatePublished {
		return nil
	}
	full, err := getSnapshot(ctx, tx, r.ProjectID, r.ID)
	if errors.Is(err, errStoredAudience) {
		return ErrDigestMismatch
	}
	if err != nil {
		return err
	}
	sources, err := readSources(ctx, tx, r.ID)
	if err != nil {
		return err
	}
	return full.verifySources(sources)
}

// archiveRecorded confirms from the history of the locked project that it was
// archived, before its content is deleted for that. An archived_at nothing
// accounts for is ErrDigestMismatch.
func archiveRecorded(ctx context.Context, tx pgx.Tx, projectID string) error {
	var recorded bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM collab_events WHERE project_id = $1 AND kind = 'project_archived')`,
		projectID).Scan(&recorded); err != nil {
		return fmt.Errorf("collab: archive history: %w", err)
	}
	if !recorded {
		return fmt.Errorf("collab: project %s is stored as archived without having been archived: %w", projectID, ErrDigestMismatch)
	}
	return nil
}

// purgeProjectBatch ends up to limit due snapshots of a project, those after the
// id after, in one fence.
func (s *Store) purgeProjectBatch(ctx context.Context, projectID, after string, limit int) (b purgedBatch, err error) {
	err = s.withFence(ctx, projectID, fenceBounded, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
		b = purgedBatch{}
		archived := p.ArchivedAt != nil
		// An archive the history does not account for deletes nothing, and
		// costs the project nothing else: what is due by its own expiry goes.
		if archived {
			err := archiveRecorded(ctx, tx, p.ID)
			if errors.Is(err, ErrDigestMismatch) {
				archived = false
				if after == "" {
					b.contradicting = err
				}
			} else if err != nil {
				return err
			}
		}
		due, err := dueRows(ctx, tx, p, archived, now, after, limit)
		if err != nil {
			return err
		}
		var ends []snapshotEnd
		var events []snapshotEvent
		for i := range due {
			r := &due[i]
			b.read, b.last = b.read+1, r.ID
			state := r.State
			switch {
			case archived && r.State == SnapshotStatePublished:
				state = SnapshotStateUnshared
			case archived:
				state = SnapshotStateDiscarded
			default:
				err := checkExpiry(ctx, tx, r)
				if errors.Is(err, ErrDigestMismatch) {
					b.contradicting = errors.Join(b.contradicting,
						fmt.Errorf("collab: purge: snapshot %s contradicts its record and keeps its content: %w", r.ID, err))
					continue
				}
				if err != nil {
					return err
				}
			}
			ends = append(ends, snapshotEnd{r.ID, r.State, state})
			events = append(events, snapshotEvent{eventSnapshotPurged, map[string]any{"snapshot_id": r.ID, "state": state, "archived": archived}})
		}
		if err := s.endSnapshots(ctx, tx, p, ends, now); err != nil {
			return err
		}
		b.ended = int64(len(ends))
		if err := s.appendSnapshotEvents(ctx, tx, p, purgeActor, events); err != nil {
			return err
		}
		b.committing = true
		return nil
	})
	if err != nil {
		return purgedBatch{committing: b.committing}, err
	}
	return b, nil
}

// snapshotContentCeiling is the longest any snapshot may hold content after it
// was staged: the whole stage and the longest retention.
const snapshotContentCeiling = SnapshotStageTTL + MaxSnapshotRetainDays*24*time.Hour

// overdueAgeSQL holds for a snapshot s that was staged at or before $1. The age
// is taken from the staging event, so that no value of the row can put it off;
// only where there is no event, from the latest time of the row.
const overdueAgeSQL = `COALESCE((SELECT min(e.created_at) FROM collab_events e
			WHERE e.project_id = s.project_id AND e.kind = 'snapshot_staged' AND e.detail->>'snapshot_id' = s.id),
		GREATEST(s.created_at, s.stage_expires_at, s.published_at, s.retain_until, s.ended_at)) <= $1`

// overdueSQL selects the snapshots that still hold documents at that age.
const overdueSQL = `SELECT s.project_id, s.id FROM collab_snapshots s
	WHERE s.id IN (SELECT snapshot_id FROM collab_snapshot_documents)
	AND ` + overdueAgeSQL + `
	ORDER BY s.project_id, s.id`

// purgeOverdue is the ceiling on content that damage would otherwise keep for
// ever: a row older than snapshotContentCeiling that contradicts its record, or
// that is ended and still holds documents, loses them and is reported. It runs
// after the ordinary purge, which has taken whatever was due by an agreeing
// record. A row that agrees with itself and says it is not yet due keeps its
// content, so that a damaged event alone deletes nothing, and is reported too.
func (s *Store) purgeOverdue(ctx context.Context) (int64, error) {
	var refs [][2]string
	wait := fenceSlotWait
	err := s.boundedLookup(ctx, &wait, func(ctx context.Context) error {
		var exists bool
		if err := s.pool.QueryRow(ctx, `SELECT to_regclass('collab_snapshots') IS NOT NULL`).Scan(&exists); err != nil {
			return fmt.Errorf("collab: purge tables: %w", err)
		}
		if !exists {
			return nil
		}
		rows, err := s.pool.Query(ctx, overdueSQL, s.now().Add(-snapshotContentCeiling))
		if err != nil {
			return fmt.Errorf("collab: overdue snapshots: %w", err)
		}
		refs, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (ref [2]string, err error) {
			err = row.Scan(&ref[0], &ref[1])
			return ref, err
		})
		if err != nil {
			return fmt.Errorf("collab: overdue snapshots: %w", err)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	var total int64
	var failed []error
	// One fence each: these are damaged rows, not a backlog.
	for _, ref := range refs {
		ended, report, err := s.purgeOverdueSnapshot(ctx, ref[0], ref[1])
		if err != nil {
			failed = append(failed, fmt.Errorf("collab: purge overdue snapshot %s: %w", ref[1], err))
		} else {
			failed = append(failed, report)
			if ended {
				total++
			}
		}
		if ctx.Err() != nil {
			failed = append(failed, fmt.Errorf("collab: purge: %w", ctx.Err()))
			break
		}
	}
	return total, errors.Join(failed...)
}

// purgeOverdueSnapshot decides one overdue snapshot under the project lock.
// report is what the operator has to be told once the fence has committed.
func (s *Store) purgeOverdueSnapshot(ctx context.Context, projectID, id string) (ended bool, report, err error) {
	err = s.withFence(ctx, projectID, fenceBounded, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
		ended, report = false, nil
		// As dueRows: without the audience.
		r := snapshotRow{ID: id, ProjectID: p.ID}
		var created, expires, published, retain, endedAt pgtype.Timestamptz
		// The age again, by the clock of the fence: the one that selected the
		// candidate may have been wrong.
		err := tx.QueryRow(ctx, `SELECT s.state, s.retain_days, s.created_at, s.stage_expires_at, s.published_at, s.retain_until, s.ended_at
			FROM collab_snapshots s WHERE `+overdueAgeSQL+` AND s.id = $2 AND s.project_id = $3
			AND EXISTS (SELECT 1 FROM collab_snapshot_documents d WHERE d.snapshot_id = s.id)`,
			now.Add(-snapshotContentCeiling), id, p.ID).
			Scan(&r.State, &r.RetainDays, &created, &expires, &published, &retain, &endedAt)
		r.setPurgeTimes(created, expires, published, retain, endedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("collab: overdue snapshot: %w", err)
		}
		state, contradicts := r.State, true
		live := r.State == SnapshotStateStaged || r.State == SnapshotStatePublished
		if live && r.EndedAt == nil {
			switch err := checkExpiry(ctx, tx, &r); {
			case err == nil && r.effectiveState(now) != StateExpired:
				report = fmt.Errorf("collab: purge: snapshot %s is older than any retention by its history but not by its record, and keeps its content: %w",
					id, ErrDigestMismatch)
				return nil
			case err == nil:
				contradicts = false
			case !errors.Is(err, ErrDigestMismatch):
				return err
			}
		}
		switch r.State {
		case SnapshotStatePublished:
			state = SnapshotStateUnshared
		case SnapshotStateStaged:
			state = SnapshotStateDiscarded
		}
		if err := s.endSnapshots(ctx, tx, p, []snapshotEnd{{id, r.State, state}}, now); err != nil {
			return err
		}
		if err := s.appendSnapshotEvents(ctx, tx, p, purgeActor, []snapshotEvent{{eventSnapshotPurged,
			map[string]any{"snapshot_id": id, "state": state, "overdue": true}}}); err != nil {
			return err
		}
		ended = true
		if contradicts {
			report = fmt.Errorf("collab: purge: snapshot %s contradicted its record past any retention; its content was deleted: %w",
				id, ErrDigestMismatch)
		}
		return nil
	})
	if err != nil {
		return false, nil, err
	}
	return ended, report, nil
}
