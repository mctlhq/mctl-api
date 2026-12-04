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

// ProjectFacts are the project fields a decide page shows to a bound signer.
type ProjectFacts struct {
	ID                string
	Title             string
	OwnerPrincipal    string
	OwnerTenant       string
	AuthorityRevision int64
	Archived          bool
}

// InvitationDetail is an invitation with its project.
type InvitationDetail struct {
	Invitation
	Project ProjectFacts
}

// GrantDetail is a grant with its project.
type GrantDetail struct {
	Grant
	Project ProjectFacts
}

const projFactCols = `p.id, p.title, p.owner_principal, p.owner_tenant, p.authority_revision, p.archived_at IS NOT NULL`

// GetInvitationFor reads one invitation for its inviter or its recipient.
// A malformed id and an unknown id are ErrNotFound; any other signer is
// ErrWrongSigner. Archived is reported as data, never as an error, so only a
// bound signer learns it.
func (s *Store) GetInvitationFor(ctx context.Context, id, signer string) (InvitationDetail, error) {
	if !invRe.MatchString(id) || !prnRe.MatchString(signer) {
		return InvitationDetail{}, ErrNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	now := s.now()
	row := s.pool.QueryRow(ctx, `SELECT i.id, i.project_id, i.inviter_principal, i.recipient_principal, i.state,
  i.expires_at, i.created_at, i.decided_at, i.accepted_at, `+projFactCols+`
  FROM collab_invitations i JOIN collab_projects p ON p.id = i.project_id WHERE i.id = $1`, id)
	var d InvitationDetail
	var exp, created time.Time
	err := row.Scan(&d.ID, &d.ProjectID, &d.InviterPrincipal, &d.RecipientPrincipal, &d.State,
		&exp, &created, &d.DecidedAt, &d.AcceptedAt,
		&d.Project.ID, &d.Project.Title, &d.Project.OwnerPrincipal, &d.Project.OwnerTenant,
		&d.Project.AuthorityRevision, &d.Project.Archived)
	if errors.Is(err, pgx.ErrNoRows) {
		return InvitationDetail{}, ErrNotFound
	}
	if err != nil {
		return InvitationDetail{}, fmt.Errorf("collab: get invitation: %w", err)
	}
	if signer != d.InviterPrincipal && signer != d.RecipientPrincipal {
		return InvitationDetail{}, ErrWrongSigner
	}
	d.ExpiresAt, d.CreatedAt = exp.UTC(), created.UTC()
	d.DecidedAt, d.AcceptedAt = utcTime(d.DecidedAt), utcTime(d.AcceptedAt)
	d.EffectiveState = effective(d.State, d.ExpiresAt, now, StatePendingOwner, StatePendingRecipient)
	return d, nil
}

// GetGrantFor reads one grant for the owner of its project. Any other signer
// is ErrWrongSigner; archived is reported as data.
func (s *Store) GetGrantFor(ctx context.Context, id, signer string) (GrantDetail, error) {
	if !grantRe.MatchString(id) || !prnRe.MatchString(signer) {
		return GrantDetail{}, ErrNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	now := s.now()
	row := s.pool.QueryRow(ctx, `SELECT g.id, g.project_id, g.grantee_principal, g.operation, g.state, g.expires_at,
  g.granted_by, g.activated_revision, g.created_at, g.activated_at, g.revoked_at, `+projFactCols+`
  FROM collab_grants g JOIN collab_projects p ON p.id = g.project_id WHERE g.id = $1`, id)
	var d GrantDetail
	var exp, created time.Time
	err := row.Scan(&d.ID, &d.ProjectID, &d.GranteePrincipal, &d.Operation, &d.State, &exp,
		&d.GrantedBy, &d.ActivatedRevision, &created, &d.ActivatedAt, &d.RevokedAt,
		&d.Project.ID, &d.Project.Title, &d.Project.OwnerPrincipal, &d.Project.OwnerTenant,
		&d.Project.AuthorityRevision, &d.Project.Archived)
	if errors.Is(err, pgx.ErrNoRows) {
		return GrantDetail{}, ErrNotFound
	}
	if err != nil {
		return GrantDetail{}, fmt.Errorf("collab: get grant: %w", err)
	}
	if signer != d.Project.OwnerPrincipal {
		return GrantDetail{}, ErrWrongSigner
	}
	d.ExpiresAt, d.CreatedAt = exp.UTC(), created.UTC()
	d.ActivatedAt, d.RevokedAt = utcTime(d.ActivatedAt), utcTime(d.RevokedAt)
	d.EffectiveState = effective(d.State, d.ExpiresAt, now, StatePendingOwner, StateActive)
	return d, nil
}
