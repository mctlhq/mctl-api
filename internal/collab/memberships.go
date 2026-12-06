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

	"github.com/jackc/pgx/v5"
)

// RemoveMember removes an active member (owner removes, or the member leaves),
// revokes that member's live grants and raises the revision once. It returns
// the revision after.
func (s *Store) RemoveMember(ctx context.Context, projectID, member, actor string) (int64, error) {
	if !projectRe.MatchString(projectID) || !validPrincipal(member) || !validPrincipal(actor) {
		return 0, ErrInvalid
	}
	var rev int64
	err := s.withProjectTx(ctx, projectID, func(ctx context.Context, tx pgx.Tx, p *Project) error {
		if actor != p.OwnerPrincipal && actor != member {
			return ErrNotOwner
		}
		now := s.now()
		tag, err := tx.Exec(ctx, `UPDATE collab_memberships SET state = 'removed', removed_at = $3
			WHERE project_id = $1 AND principal_id = $2 AND state = 'active'`, projectID, member, now)
		if err != nil {
			return fmt.Errorf("collab: remove member: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotMember
		}
		if _, err := tx.Exec(ctx, `UPDATE collab_grants SET state = 'revoked', revoked_at = $3
			WHERE project_id = $1 AND grantee_principal = $2 AND state IN ('pending_owner','active')`, projectID, member, now); err != nil {
			return fmt.Errorf("collab: revoke member grants: %w", err)
		}
		// A stale pending invitation must not let a removed member reinstate
		// themselves without a new owner decision.
		if _, err := tx.Exec(ctx, `UPDATE collab_invitations SET state = 'revoked', decided_at = $3
			WHERE project_id = $1 AND recipient_principal = $2 AND state IN ('pending_owner','pending_recipient')`, projectID, member, now); err != nil {
			return fmt.Errorf("collab: revoke member invitations: %w", err)
		}
		if err := bumpRevision(ctx, tx, p); err != nil {
			return err
		}
		rev = p.AuthorityRevision
		kind := "membership_removed"
		if actor == member {
			kind = "membership_left"
		}
		return s.appendEvent(ctx, tx, p, kind, actor, member, nil)
	})
	if err != nil {
		return 0, err
	}
	return rev, nil
}
