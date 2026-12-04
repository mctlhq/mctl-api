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

// purgeProject ends everything due in a project, a batch at a time. A batch
// that runs out of the call budget is tried again at a tenth of its size, down
// to one snapshot, so that a slow database still lets the backlog shrink. The
// count covers the batches known to be committed, also when a later one fails.
// A batch that ran out of time at its commit may have committed all the same,
// so the retries go on but the call reports that its count may be short.
func (s *Store) purgeProject(ctx context.Context, projectID string) (int64, error) {
	var total int64
	var unconfirmed error
	limit := purgeBatch
	for {
		n, committing, err := s.purgeProjectBatch(ctx, projectID, limit)
		total += n
		switch {
		case err == nil && n < int64(limit):
			return total, unconfirmed
		// An ended row is no longer due, so every full batch makes progress.
		case err == nil:
		case limit > 1 && errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil:
			if committing {
				unconfirmed = errors.Join(unconfirmed, fmt.Errorf("collab: purge: a batch may have committed uncounted: %w", err))
			}
			limit = max(1, limit/10)
		default:
			return total, errors.Join(unconfirmed, err)
		}
	}
}

// purgeProjectBatch ends up to limit due snapshots of a project in one fence.
// committing reports that all statements succeeded, so that an error is one of
// the commit, whose outcome may be unknown.
func (s *Store) purgeProjectBatch(ctx context.Context, projectID string, limit int) (n int64, committing bool, err error) {
	err = s.withFence(ctx, projectID, fenceBounded, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
		n, committing = 0, false
		archived := p.ArchivedAt != nil
		refs, err := collectStateRefs(tx.Query(ctx, `SELECT s.id, s.state FROM collab_snapshots s
			WHERE `+duePredicate(`$3`)+` AND s.project_id = $2 ORDER BY s.id LIMIT $4`, now, p.ID, archived, limit))
		if err != nil {
			return err
		}
		ends := make([]snapshotEnd, len(refs))
		events := make([]snapshotEvent, len(refs))
		for i, ref := range refs {
			state := ref.State
			switch {
			case archived && ref.State == SnapshotStatePublished:
				state = SnapshotStateUnshared
			case archived:
				state = SnapshotStateDiscarded
			}
			ends[i] = snapshotEnd{ref.ID, ref.State, state}
			events[i] = snapshotEvent{eventSnapshotPurged, map[string]any{"snapshot_id": ref.ID, "state": state, "archived": archived}}
		}
		if err := s.endSnapshots(ctx, tx, p, ends, now); err != nil {
			return err
		}
		n = int64(len(refs))
		if err := s.appendSnapshotEvents(ctx, tx, p, purgeActor, events); err != nil {
			return err
		}
		committing = true
		return nil
	})
	if err != nil {
		return 0, committing, err
	}
	return n, committing, nil
}
