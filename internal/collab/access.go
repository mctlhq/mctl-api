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
	"github.com/mctlhq/mctl-api/internal/operations"
)

// OwnerRoleReader reads the tenant roles a principal holds. It has the shape
// of api.PrincipalMembershipReader so that reader satisfies it structurally.
type OwnerRoleReader interface {
	MemberRolesForPrincipal(tenant, principalID string) ([][]string, error)
}

// Access decides whether callerPrincipal may run operation on the project at
// now. A non-nil error (and a zero Decision) means something it needs could
// not be read; callers must treat that as a refusal.
func (s *Store) Access(ctx context.Context, projectID, callerPrincipal, operation string, now time.Time) (Decision, error) {
	if !IsAllowedOperation(operation) {
		return Decision{Reason: ReasonOperationNotAllowed}, nil
	}
	if !projectRe.MatchString(projectID) || !validPrincipal(callerPrincipal) {
		return Decision{Reason: ReasonProjectNotFound}, nil
	}
	now = now.UTC()

	ctx, cancel, tx, err := s.begin(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return Decision{}, err
	}
	defer cancel()
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	var owner, tenant string
	var rev int64
	var archived *time.Time
	err = tx.QueryRow(ctx, `SELECT owner_principal, owner_tenant, authority_revision, archived_at
		FROM collab_projects WHERE id = $1`, projectID).Scan(&owner, &tenant, &rev, &archived)
	if errors.Is(err, pgx.ErrNoRows) {
		return Decision{Reason: ReasonProjectNotFound}, nil
	}
	if err != nil {
		return Decision{}, fmt.Errorf("collab: access project: %w", err)
	}
	isOwner := callerPrincipal == owner
	if !isOwner {
		var member bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM collab_memberships
			WHERE project_id = $1 AND principal_id = $2 AND state = 'active')`, projectID, callerPrincipal).Scan(&member); err != nil {
			return Decision{}, fmt.Errorf("collab: access membership: %w", err)
		}
		if !member {
			return Decision{Reason: ReasonProjectNotFound}, nil
		}
	}
	if archived != nil {
		return Decision{Reason: ReasonProjectArchived, AuthorityRevision: rev}, nil
	}
	if isOwner {
		return Decision{Reason: ReasonNotMember, AuthorityRevision: rev}, nil
	}
	var grantID, state string
	var expires time.Time
	err = tx.QueryRow(ctx, `SELECT id, state, expires_at FROM collab_grants
		WHERE project_id = $1 AND grantee_principal = $2 AND operation = $3 AND state IN ('pending_owner','active')`,
		projectID, callerPrincipal, operation).Scan(&grantID, &state, &expires)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && state != StateActive) {
		return Decision{Reason: ReasonNoGrant, AuthorityRevision: rev}, nil
	}
	if err != nil {
		return Decision{}, fmt.Errorf("collab: access grant: %w", err)
	}
	expires = expires.UTC()
	if !expires.After(now) {
		return Decision{Reason: ReasonGrantExpired, AuthorityRevision: rev}, nil
	}
	if err := tx.Commit(ctx); err != nil {
		return Decision{}, fmt.Errorf("collab: access commit: %w", err)
	}

	// Owner standing, decided for the stored owner principal with no admin
	// pass, only after the snapshot allows.
	if s.roles == nil {
		return Decision{}, ErrOwnerRoleUnavailable
	}
	scopes, err := s.roles.MemberRolesForPrincipal(tenant, owner)
	if err != nil {
		return Decision{}, fmt.Errorf("%w: %v", ErrOwnerRoleUnavailable, err)
	}
	role, ok := operations.EffectiveTenantRole(scopes)
	if !ok || !role.Satisfies(operations.RoleOwner) {
		return Decision{Reason: ReasonOwnerRoleLost, AuthorityRevision: rev}, nil
	}
	return Decision{Allowed: true, AuthorityRevision: rev, GrantID: grantID, ExpiresAt: expires}, nil
}
