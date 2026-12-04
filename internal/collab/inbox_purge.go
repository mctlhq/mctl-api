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

// purgeBatch bounds the requests one purge fence runs R on, so that a project
// with much content still fits a call budget.
const purgeBatch = 50

// PurgeRequestContent deletes the question, draft and reply of requests: 30
// days after they ended, or after their deadline if they never did, and for any
// request on which R now fails definitively, which becomes authority_lost. It
// returns how many requests lost content.
//
// A store that does not allow OperationAsk evaluates no R and only deletes by
// time. Where the table was never created there is nothing to do. Anything that
// cannot be read is an error; the purge goes on with what it can and reports
// both.
func (s *Store) PurgeRequestContent(ctx context.Context) (int64, error) {
	exists, err := s.requestsExist(ctx)
	if err != nil || !exists {
		return 0, err
	}
	total, err := s.purgeAged(ctx)
	if !s.operationAllowed(OperationAsk) {
		return total, err
	}
	lost, lostErr := s.purgeLost(ctx)
	return total + lost, errors.Join(err, lostErr)
}

func (s *Store) requestsExist(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	return requestTableExists(ctx, s.pool)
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

// purgeAged deletes the content whose retention ran out.
func (s *Store) purgeAged(ctx context.Context) (int64, error) {
	const aged = requestHasContentSQL + ` AND COALESCE(ended_at, deadline) <= $1`
	projects, err := s.requestProjects(ctx, aged, s.now().Add(-RequestContentRetention))
	if err != nil {
		return 0, err
	}
	var total int64
	var errs []error
	for _, projectID := range projects {
		var n int64
		err := s.withFence(ctx, projectID, fenceBounded, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
			tag, err := tx.Exec(ctx, `UPDATE collab_requests SET `+deleteRequestContentSQL+`
				WHERE `+aged+` AND project_id = $2`, now.Add(-RequestContentRetention), p.ID)
			if err != nil {
				return fmt.Errorf("collab: purge aged requests: %w", err)
			}
			n = tag.RowsAffected()
			return nil
		})
		if err != nil {
			errs = append(errs, err)
			continue
		}
		total += n
	}
	return total, errors.Join(errs...)
}

// purgeLost runs R on every request that holds content, a batch per fence. A
// batch R cannot be decided for changes nothing; later batches still run.
func (s *Store) purgeLost(ctx context.Context) (int64, error) {
	projects, err := s.requestProjects(ctx, requestHasContentSQL+` AND state = ANY($1)`, voidableRequestStates)
	if err != nil {
		return 0, err
	}
	var total int64
	var errs []error
	for _, projectID := range projects {
		for after := ""; ; {
			var batch []requestRow
			var n int
			err := s.withFence(ctx, projectID, fenceBounded, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
				batch, n = nil, 0
				var err error
				batch, err = queryRequests(ctx, tx, `WHERE project_id = $1 AND id > $2 AND state = ANY($3) AND `+
					requestHasContentSQL+` ORDER BY id LIMIT $4`, p.ID, after, voidableRequestStates, purgeBatch)
				if err != nil {
					return err
				}
				n, _, _, err = s.voidFailing(ctx, tx, p, batch, p.OwnerPrincipal, now)
				return err
			})
			if err != nil {
				errs = append(errs, err)
			} else {
				total += int64(n)
			}
			if len(batch) < purgeBatch {
				break
			}
			after = batch[len(batch)-1].id
		}
	}
	return total, errors.Join(errs...)
}
