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
// covers retain_days: such a row keeps its documents and is reported. A project
// is archived only if its history says so.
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
func dueRows(ctx context.Context, tx pgx.Tx, p *Project, now time.Time, after string, limit int) ([]snapshotRow, error) {
	// Not scanSnapshot: an audience that cannot be read must not keep a stage
	// or the content of an archived project past its end.
	rows, err := tx.Query(ctx, `SELECT s.id, s.state, s.retain_days, s.created_at, s.stage_expires_at, s.published_at, s.retain_until
		FROM collab_snapshots s WHERE `+duePredicate(`$3`)+` AND s.project_id = $2 AND s.id > $4 ORDER BY s.id LIMIT $5`,
		now, p.ID, p.ArchivedAt != nil, after, limit)
	if err != nil {
		return nil, fmt.Errorf("collab: due snapshots: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (snapshotRow, error) {
		r := snapshotRow{ProjectID: p.ID}
		err := row.Scan(&r.ID, &r.State, &r.RetainDays, &r.CreatedAt, &r.StageExpiresAt, &r.PublishedAt, &r.RetainUntil)
		return r, err
	})
	if err != nil {
		return nil, fmt.Errorf("collab: due snapshots: %w", err)
	}
	return out, nil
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
		due, err := dueRows(ctx, tx, p, now, after, limit)
		if err != nil {
			return err
		}
		if archived && len(due) != 0 {
			if err := archiveRecorded(ctx, tx, p.ID); err != nil {
				return err
			}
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
