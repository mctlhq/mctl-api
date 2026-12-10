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

// OwnerRoleReader reads the tenant roles a principal holds. *gitops.Reader
// satisfies it.
type OwnerRoleReader interface {
	// MemberRolesForPrincipal may read files. Access uses it, holding
	// nothing.
	MemberRolesForPrincipal(tenant, principalID string) ([][]string, error)
	// LoadPrincipalMembership does whatever reading a following
	// LoadedMemberRolesForPrincipal needs. A bounded fence that finds nothing
	// loaded calls it holding no slot, connection or lock.
	LoadPrincipalMembership()
	// LoadedMemberRolesForPrincipal answers as MemberRolesForPrincipal does
	// but from memory only: no I/O and no waiting. What it would have to read
	// for is an error with a NotLoaded() method that reports true, which makes
	// a bounded fence load and decide again. Fences use it, under the project
	// lock.
	LoadedMemberRolesForPrincipal(tenant, principalID string) ([][]string, error)
}

// roleRead is the OwnerRoleReader method a decision reads the role with.
type roleRead func(r OwnerRoleReader, tenant, principalID string) ([][]string, error)

// Access decides whether callerPrincipal may run operation on the project at
// now. A non-nil error (and a zero Decision) means something it needs could
// not be read; callers must treat that as a refusal.
//
// It takes no lock and reads the owner role after its transaction ends, so the
// answer holds for a point in time only. Anything that releases protected
// content or changes state decides again inside withFence.
func (s *Store) Access(ctx context.Context, projectID, callerPrincipal, operation string, now time.Time) (Decision, error) {
	if d, refused := s.refuseShape(projectID, callerPrincipal, operation); refused {
		return d, nil
	}
	now = now.UTC()

	ctx, cancel, tx, err := s.begin(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return Decision{}, err
	}
	defer cancel()
	defer rollback(ctx, tx)

	p := Project{ID: projectID}
	err = tx.QueryRow(ctx, `SELECT owner_principal, owner_tenant, authority_revision, archived_at
		FROM collab_projects WHERE id = $1`, projectID).Scan(&p.OwnerPrincipal, &p.OwnerTenant, &p.AuthorityRevision, &p.ArchivedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Decision{Reason: ReasonProjectNotFound}, nil
	}
	if err != nil {
		return Decision{}, fmt.Errorf("collab: access project: %w", err)
	}
	d, err := evaluateStored(ctx, tx, &p, callerPrincipal, operation, now)
	if err != nil || !d.Allowed {
		return d, err
	}
	if err := commit(ctx, tx); err != nil {
		return Decision{}, fmt.Errorf("collab: access commit: %w", err)
	}
	return s.applyOwnerRole(&p, d, OwnerRoleReader.MemberRolesForPrincipal)
}

// accessInTx is Access for a caller that already holds the project row lock in
// tx: the same checks, reasons and order, on the locked row. The owner role
// comes from memory only (see OwnerRoleReader).
func (s *Store) accessInTx(ctx context.Context, tx pgx.Tx, p *Project, caller, operation string, now time.Time) (Decision, error) {
	if d, refused := s.refuseShape(p.ID, caller, operation); refused {
		return d, nil
	}
	d, err := evaluateStored(ctx, tx, p, caller, operation, now.UTC())
	if err != nil || !d.Allowed {
		return d, err
	}
	return s.applyOwnerRole(p, d, OwnerRoleReader.LoadedMemberRolesForPrincipal)
}

// refuseShape holds the refusals that need no database read.
func (s *Store) refuseShape(projectID, caller, operation string) (Decision, bool) {
	if !s.operationAllowed(operation) {
		return Decision{Reason: ReasonOperationNotAllowed}, true
	}
	if !projectRe.MatchString(projectID) || !validPrincipal(caller) {
		return Decision{Reason: ReasonProjectNotFound}, true
	}
	return Decision{}, false
}

// evaluateStored decides everything the database knows about an existing
// project row. An allowing Decision is provisional until applyOwnerRole.
func evaluateStored(ctx context.Context, tx pgx.Tx, p *Project, caller, operation string, now time.Time) (Decision, error) {
	rev := p.AuthorityRevision
	isOwner := caller == p.OwnerPrincipal
	if !isOwner {
		var member bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM collab_memberships
			WHERE project_id = $1 AND principal_id = $2 AND state = 'active')`, p.ID, caller).Scan(&member); err != nil {
			return Decision{}, fmt.Errorf("collab: access membership: %w", err)
		}
		if !member {
			return Decision{Reason: ReasonProjectNotFound}, nil
		}
	}
	if p.ArchivedAt != nil {
		return Decision{Reason: ReasonProjectArchived, AuthorityRevision: rev}, nil
	}
	if isOwner {
		return Decision{Reason: ReasonNotMember, AuthorityRevision: rev}, nil
	}
	var grantID, state string
	var expires time.Time
	err := tx.QueryRow(ctx, `SELECT id, state, expires_at FROM collab_grants
		WHERE project_id = $1 AND grantee_principal = $2 AND operation = $3 AND state IN ('pending_owner','active')`,
		p.ID, caller, operation).Scan(&grantID, &state, &expires)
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
	return Decision{Allowed: true, AuthorityRevision: rev, GrantID: grantID, ExpiresAt: expires}, nil
}

// applyOwnerRole confirms a provisional allow against the owner's standing,
// decided for the stored owner principal with no admin pass. Under the project
// lock read must be OwnerRoleReader.LoadedMemberRolesForPrincipal.
func (s *Store) applyOwnerRole(p *Project, allowed Decision, read roleRead) (Decision, error) {
	ok, err := s.ownerHasRole(p.OwnerTenant, p.OwnerPrincipal, read)
	if err != nil {
		return Decision{}, err
	}
	if !ok {
		return Decision{Reason: ReasonOwnerRoleLost, AuthorityRevision: allowed.AuthorityRevision}, nil
	}
	return allowed, nil
}

// roleNotLoaded reports a role that was unavailable only because nothing was
// in memory. A read that failed is not that: loading again would not change it.
func roleNotLoaded(err error) bool {
	var miss interface {
		error
		NotLoaded() bool
	}
	return errors.Is(err, ErrOwnerRoleUnavailable) && errors.As(err, &miss) && miss.NotLoaded()
}

// ownerHasRole reports whether owner currently holds the tenant owner role. An
// unreadable role is ErrOwnerRoleUnavailable, never false.
func (s *Store) ownerHasRole(tenant, owner string, read roleRead) (bool, error) {
	if s.roles == nil {
		return false, ErrOwnerRoleUnavailable
	}
	scopes, err := read(s.roles, tenant, owner)
	if err != nil {
		return false, fmt.Errorf("%w: %w", ErrOwnerRoleUnavailable, err)
	}
	role, ok := operations.EffectiveTenantRole(scopes)
	return ok && role.Satisfies(operations.RoleOwner), nil
}
