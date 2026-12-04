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

// requestPurgeBatch bounds the requests one purge fence runs R on, so that a project
// with much content still fits a call budget.
const requestPurgeBatch = 50

// requestClocksAgreeSQL holds for a content-holding request whose state and times
// are ones its writers produce: the deadline within the bounds of an ask from its
// creation (less the microsecond the database may drop), and either open and not
// ended, or completed, ended when its reply was approved and before the
// deadline. A request that holds content in any other shape is damaged, and its
// age says nothing.
const requestClocksAgreeSQL = `COALESCE(
	deadline >= created_at + interval '5 minutes' - interval '1 microsecond' AND deadline <= created_at + interval '72 hours'
	AND ((state IN ('pending','claimed','running','awaiting_approval') AND ended_at IS NULL)
		OR (state = 'completed' AND ended_at = reply_approved_at AND ended_at < deadline)), false)`

// PurgeRequestContent deletes the question, draft and reply of requests: 30
// days after they ended, or after their deadline if they never did, unless their
// record contradicts itself (requestClocksAgreeSQL), which is reported; and for any
// request on which R now fails definitively, which becomes authority_lost. It
// returns how many requests lost content.
//
// A store that does not allow OperationAsk evaluates no R. Besides deleting by
// time it only deletes the content of requests in archived projects: that a
// project is archived is stored, and archiving is how an owner deletes content
// while the inbox is off. No state changes with it.
//
// Where the table was never created there is nothing to do. Anything that cannot
// be read is an error; the purge goes on with what it can and reports both.
func (s *Store) PurgeRequestContent(ctx context.Context) (int64, error) {
	exists, err := s.requestsExist(ctx)
	if err != nil || !exists {
		return 0, err
	}
	total, err := s.purgeAged(ctx)
	if !s.operationAllowed(OperationAsk) {
		archived, archivedErr := s.purgeArchived(ctx)
		return total + archived, errors.Join(err, archivedErr)
	}
	// Where R runs, an archived project fails it, and the request then
	// becomes authority_lost as it loses its content.
	lost, lostErr := s.purgeLost(ctx)
	return total + lost, errors.Join(err, lostErr)
}

func (s *Store) requestsExist(ctx context.Context) (exists bool, err error) {
	wait := fenceSlotWait
	err = s.boundedLookup(ctx, &wait, func(ctx context.Context) error {
		exists, err = requestTableExists(ctx, s.pool)
		return err
	})
	return exists, err
}

// requestTableExists reports whether the inbox schema was ever created. Only a
// NULL to_regclass says it was not.
func requestTableExists(ctx context.Context, q requestQuerier) (bool, error) {
	var exists bool
	if err := q.QueryRow(ctx, `SELECT to_regclass('collab_requests') IS NOT NULL`).Scan(&exists); err != nil {
		return false, fmt.Errorf("collab: look for requests: %w", err)
	}
	return exists, nil
}

// purgeAged deletes the content whose retention ran out. Requests that look
// that old but contradict their record keep it and are reported.
func (s *Store) purgeAged(ctx context.Context) (int64, error) {
	const aged = requestHasContentSQL + ` AND COALESCE(ended_at, deadline) <= $1`
	projects, err := s.requestProjects(ctx, aged, s.now().Add(-RequestContentRetention))
	if err != nil {
		return 0, err
	}
	var contradicting int64
	total, err := s.purgeEach(ctx, projects, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) (int64, error) {
		tag, err := tx.Exec(ctx, `UPDATE collab_requests SET `+deleteRequestContentSQL+`
			WHERE `+aged+` AND project_id = $2 AND `+requestClocksAgreeSQL, now.Add(-RequestContentRetention), p.ID)
		if err != nil {
			return 0, fmt.Errorf("collab: purge aged requests: %w", err)
		}
		var left int64
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM collab_requests WHERE `+aged+` AND project_id = $2`,
			now.Add(-RequestContentRetention), p.ID).Scan(&left); err != nil {
			return 0, fmt.Errorf("collab: count aged requests: %w", err)
		}
		contradicting += left
		return tag.RowsAffected(), nil
	})
	if contradicting != 0 {
		err = errors.Join(err, fmt.Errorf("collab: purge: %d requests contradict their record and keep their content: %w",
			contradicting, ErrDigestMismatch))
	}
	return total, err
}

// purgeArchived deletes the content of every request in an archived project.
func (s *Store) purgeArchived(ctx context.Context) (int64, error) {
	projects, err := s.requestProjects(ctx, requestHasContentSQL+
		` AND project_id IN (SELECT id FROM collab_projects WHERE archived_at IS NOT NULL)`)
	if err != nil {
		return 0, err
	}
	return s.purgeEach(ctx, projects, func(ctx context.Context, tx pgx.Tx, p *Project, _ time.Time) (int64, error) {
		if p.ArchivedAt == nil {
			return 0, nil
		}
		if err := archiveRecorded(ctx, tx, p.ID); err != nil {
			return 0, err
		}
		tag, err := tx.Exec(ctx, `UPDATE collab_requests SET `+deleteRequestContentSQL+`
			WHERE `+requestHasContentSQL+` AND project_id = $1`, p.ID)
		if err != nil {
			return 0, fmt.Errorf("collab: purge archived requests: %w", err)
		}
		return tag.RowsAffected(), nil
	})
}

// purgeEach runs one deletion in a fence of each project and adds up what it
// deleted. A project that fails changes nothing; the others still run.
func (s *Store) purgeEach(ctx context.Context, projects []string,
	del func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) (int64, error)) (int64, error) {
	var total int64
	var errs []error
	for _, projectID := range projects {
		var n int64
		err := s.withFence(ctx, projectID, fenceBounded, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
			var err error
			n, err = del(ctx, tx, p, now)
			return err
		})
		if err != nil {
			errs = append(errs, err)
			continue
		}
		total += n
	}
	return total, errors.Join(errs...)
}

// purgeLost runs R on every request that holds content, a batch per fence. What
// R cannot be decided for is left as it is and reported; the rest, later
// batches and projects included, still runs.
func (s *Store) purgeLost(ctx context.Context) (int64, error) {
	projects, err := s.requestProjects(ctx, requestHasContentSQL+` AND state = ANY($1)`, voidableRequestStates)
	if err != nil {
		return 0, err
	}
	var total int64
	var errs []error
	for _, projectID := range projects {
		for after := ""; ; {
			n, batch, err := s.purgeRange(ctx, projectID, after, "")
			total += n
			if err != nil {
				errs = append(errs, err)
			}
			if len(batch) < requestPurgeBatch {
				break
			}
			after = batch[len(batch)-1].id
		}
	}
	return total, errors.Join(errs...)
}

// purgeRange runs purgeFence on a range of requests until each of them was
// decided or found undecidable. One request R cannot be decided for must not
// keep the content of the others, and its fence changes nothing, so the requests
// ahead of it get a fence of their own and so does the rest, from it on. First
// in a fence, with the whole budget of one, it is reported and left out.
//
// It returns how many requests became authority_lost and what the first fence
// read, which a failure further on does not shorten.
func (s *Store) purgeRange(ctx context.Context, projectID, after, last string) (int64, []requestRow, error) {
	batch, n, undecided, err := s.purgeFence(ctx, projectID, after, last)
	switch {
	case err == nil:
		return n, batch, nil
	// The fence failed otherwise, or the caller is gone.
	case undecided < 0, ctx.Err() != nil:
		return 0, batch, err
	}
	end := batch[len(batch)-1].id
	if undecided == 0 {
		if len(batch) == 1 {
			return 0, batch, err
		}
		rest, _, restErr := s.purgeRange(ctx, projectID, batch[0].id, end)
		return rest, batch, errors.Join(err, restErr)
	}
	split := batch[undecided-1].id
	ahead, _, aheadErr := s.purgeRange(ctx, projectID, after, split)
	rest, _, restErr := s.purgeRange(ctx, projectID, split, end)
	return ahead + rest, batch, errors.Join(aheadErr, restErr)
}

// purgeFence runs R, in one fence, on the first requestPurgeBatch requests of a
// project that hold content and have an id after after and, unless last is
// empty, not after last, and persists the definitive failures. It returns the
// requests it read and how many it voided. undecided is the index of the
// request R could not be decided for, which changes nothing, or -1.
func (s *Store) purgeFence(ctx context.Context, projectID, after, last string) (batch []requestRow, voided int64, undecided int, err error) {
	undecided = -1
	err = s.withFence(ctx, projectID, fenceBounded, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
		batch, voided, undecided = nil, 0, -1
		var err error
		batch, err = queryRequests(ctx, tx, `WHERE project_id = $1 AND id > $2 AND ($3 = '' OR id <= $3) AND state = ANY($4) AND `+
			requestHasContentSQL+` ORDER BY id LIMIT $5`, p.ID, after, last, voidableRequestStates, requestPurgeBatch)
		if err != nil {
			return err
		}
		var ids []string
		for i := range batch {
			_, lost, err := s.requestAuthority(ctx, tx, p, &batch[i], now)
			if err != nil {
				undecided = i
				return err
			}
			if lost {
				ids = append(ids, batch[i].id)
			}
		}
		if err := voidRequests(ctx, tx, p, ids, p.OwnerPrincipal, causeAuthority, now); err != nil {
			return err
		}
		voided = int64(len(ids))
		return nil
	})
	if err != nil {
		voided = 0
	}
	return batch, voided, undecided, err
}
