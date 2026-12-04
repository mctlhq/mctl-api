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
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// snapshotEnded runs in the transaction that ends a published snapshot
// (supersede, unshare, purge), under the project lock. Every request pinned to
// the snapshot, completed ones included, becomes authority_lost and loses its
// content with it. A store that never had the inbox has no table and nothing
// pinned; a table that cannot be looked for is an error, which fails the
// transaction.
//
// It does not depend on this store allowing OperationAsk: the snapshot is over
// for every replica.
func (s *Store) snapshotEnded(ctx context.Context, tx pgx.Tx, p *Project, snapshotID string, now time.Time) error {
	exists, err := requestTableExists(ctx, tx)
	if err != nil || !exists {
		return err
	}
	// The ids alone: a damaged value of a pinned request, a time that cannot be
	// read for one, must not keep the snapshot from ending.
	rows, err := tx.Query(ctx, `SELECT id FROM collab_requests
		WHERE project_id = $1 AND snapshot_id = $2 AND state = ANY($3) ORDER BY id`, p.ID, snapshotID, voidableRequestStates)
	if err != nil {
		return fmt.Errorf("collab: pinned requests: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("collab: pinned requests: %w", err)
	}
	// The ending has no caller of its own here; it is the owner's project.
	return voidRequests(ctx, tx, p, ids, p.OwnerPrincipal, causeSnapshotEnded, now)
}
