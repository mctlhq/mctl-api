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

const invCols = `id, project_id, inviter_principal, recipient_principal, state, expires_at, created_at, decided_at, accepted_at`

func (s *Store) scanInvitation(row pgx.Row, now time.Time) (Invitation, error) {
	var i Invitation
	if err := row.Scan(&i.ID, &i.ProjectID, &i.InviterPrincipal, &i.RecipientPrincipal, &i.State,
		&i.ExpiresAt, &i.CreatedAt, &i.DecidedAt, &i.AcceptedAt); err != nil {
		return Invitation{}, err
	}
	i.ExpiresAt, i.CreatedAt = i.ExpiresAt.UTC(), i.CreatedAt.UTC()
	i.DecidedAt, i.AcceptedAt = utcTime(i.DecidedAt), utcTime(i.AcceptedAt)
	i.EffectiveState = effective(i.State, i.ExpiresAt, now, StatePendingOwner, StatePendingRecipient)
	return i, nil
}

// projectOfInvitation resolves the project an invitation belongs to without
// locking; the CAS inside the project transaction re-binds it.
func (s *Store) projectOfInvitation(ctx context.Context, id string) (string, error) {
	if !invRe.MatchString(id) {
		return "", ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	var pid string
	err := s.pool.QueryRow(ctx, `SELECT project_id FROM collab_invitations WHERE id = $1`, id).Scan(&pid)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("collab: find invitation: %w", err)
	}
	return pid, nil
}

// RequestInvitation creates a pending_owner invitation. Replays of the same
// (inviter, key) with identical arguments return the stored record.
func (s *Store) RequestInvitation(ctx context.Context, projectID, inviter, recipient string, expiresAt time.Time, key string) (Invitation, error) {
	if !projectRe.MatchString(projectID) || !validPrincipal(inviter) || !validPrincipal(recipient) || !validKey(key) {
		return Invitation{}, ErrInvalid
	}
	expiresAt = expiresAt.UTC().Truncate(time.Microsecond)
	var out Invitation
	err := s.withProjectTx(ctx, projectID, func(ctx context.Context, tx pgx.Tx, p *Project) error {
		now := s.now()
		prev, err := s.scanInvitation(tx.QueryRow(ctx, `SELECT `+invCols+` FROM collab_invitations
			WHERE inviter_principal = $1 AND idempotency_key = $2`, inviter, key), now)
		if err == nil {
			if prev.ProjectID != projectID || prev.RecipientPrincipal != recipient || !prev.ExpiresAt.Equal(expiresAt) {
				return ErrIdempotencyConflict
			}
			prev.Replayed = true
			out = prev
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("collab: idempotency lookup: %w", err)
		}
		if p.OwnerPrincipal != inviter {
			return ErrNotOwner
		}
		if p.ArchivedAt != nil {
			return ErrArchived
		}
		if recipient == inviter {
			return ErrSelfInvitation
		}
		var member bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM collab_memberships
			WHERE project_id = $1 AND principal_id = $2 AND state = 'active')`, projectID, recipient).Scan(&member); err != nil {
			return fmt.Errorf("collab: member lookup: %w", err)
		}
		if member {
			return ErrAlreadyMember
		}
		if !expiresAt.After(now) || expiresAt.After(now.Add(MaxInvitationTTL)) {
			return ErrInvalid
		}
		var pending int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM collab_invitations
			WHERE project_id = $1 AND state IN ('pending_owner','pending_recipient') AND expires_at > $2`, projectID, now).Scan(&pending); err != nil {
			return fmt.Errorf("collab: count pending: %w", err)
		}
		if pending >= MaxPendingInvitationsPerProject {
			return ErrLimitPendingInvitations
		}
		id, err := newID(invitationPrefix, now)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO collab_invitations
			(id, project_id, inviter_principal, recipient_principal, state, expires_at, created_at, idempotency_key)
			VALUES ($1, $2, $3, $4, 'pending_owner', $5, $6, $7)`,
			id, projectID, inviter, recipient, expiresAt, now, key); err != nil {
			if uniqueViolationOn(err, "idempotency_key") {
				return ErrIdempotencyConflict
			}
			return fmt.Errorf("collab: insert invitation: %w", err)
		}
		out = Invitation{ID: id, ProjectID: projectID, InviterPrincipal: inviter, RecipientPrincipal: recipient,
			State: StatePendingOwner, EffectiveState: StatePendingOwner, ExpiresAt: expiresAt, CreatedAt: now}
		return s.appendEvent(ctx, tx, p, "invitation_requested", inviter, recipient, map[string]any{"invitation_id": id})
	})
	if err != nil {
		return Invitation{}, err
	}
	return out, nil
}

// refuseInvitation names why a compare-and-set matched no row, without
// changing anything. A wrong signer is reported before the state so an
// outsider learns nothing about it.
func (s *Store) refuseInvitation(ctx context.Context, tx pgx.Tx, id string, want []string, bound func(Invitation) string, signer string, now time.Time, checkExpiry bool) error {
	inv, err := s.scanInvitation(tx.QueryRow(ctx, `SELECT `+invCols+` FROM collab_invitations WHERE id = $1`, id), now)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("collab: reread invitation: %w", err)
	}
	if bound(inv) != signer {
		return ErrWrongSigner
	}
	if !contains(want, inv.State) {
		return ErrStateConflict
	}
	if checkExpiry && !inv.ExpiresAt.After(now) {
		return ErrExpired
	}
	return ErrStateConflict
}

// archivedRefusal answers a signature against an archived project. Only the
// bound signer learns the project is archived; anyone else gets the same
// ErrWrongSigner as for a live project.
func (s *Store) archivedRefusal(ctx context.Context, tx pgx.Tx, id string, bound func(Invitation) string, signer string, now time.Time) error {
	inv, err := s.scanInvitation(tx.QueryRow(ctx, `SELECT `+invCols+` FROM collab_invitations WHERE id = $1`, id), now)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("collab: reread invitation: %w", err)
	}
	if bound(inv) != signer {
		return ErrWrongSigner
	}
	return ErrArchived
}

func inviterOf(i Invitation) string   { return i.InviterPrincipal }
func recipientOf(i Invitation) string { return i.RecipientPrincipal }

// ConfirmInvitation moves pending_owner to pending_recipient; only the bound
// inviter (the owner) may sign.
func (s *Store) ConfirmInvitation(ctx context.Context, id, signer string) (Invitation, error) {
	if !validPrincipal(signer) {
		return Invitation{}, ErrInvalid
	}
	pid, err := s.projectOfInvitation(ctx, id)
	if err != nil {
		return Invitation{}, err
	}
	var out Invitation
	err = s.withProjectTx(ctx, pid, func(ctx context.Context, tx pgx.Tx, p *Project) error {
		now := s.now()
		if p.ArchivedAt != nil {
			return s.archivedRefusal(ctx, tx, id, inviterOf, signer, now)
		}
		inv, err := s.scanInvitation(tx.QueryRow(ctx, `UPDATE collab_invitations SET state = 'pending_recipient'
			WHERE id = $1 AND project_id = $2 AND state = 'pending_owner' AND inviter_principal = $3 AND expires_at > $4
			RETURNING `+invCols, id, pid, signer, now), now)
		if errors.Is(err, pgx.ErrNoRows) {
			return s.refuseInvitation(ctx, tx, id, []string{StatePendingOwner}, inviterOf, signer, now, true)
		}
		if err != nil {
			return fmt.Errorf("collab: confirm invitation: %w", err)
		}
		out = inv
		return s.appendEvent(ctx, tx, p, "invitation_confirmed", signer, inv.RecipientPrincipal, map[string]any{"invitation_id": id})
	})
	if err != nil {
		return Invitation{}, err
	}
	return out, nil
}

// AcceptInvitation moves pending_recipient to accepted and makes the
// recipient an active member, within the member limit.
func (s *Store) AcceptInvitation(ctx context.Context, id, signer string) (Invitation, error) {
	if !validPrincipal(signer) {
		return Invitation{}, ErrInvalid
	}
	pid, err := s.projectOfInvitation(ctx, id)
	if err != nil {
		return Invitation{}, err
	}
	var out Invitation
	err = s.withProjectTx(ctx, pid, func(ctx context.Context, tx pgx.Tx, p *Project) error {
		now := s.now()
		if p.ArchivedAt != nil {
			return s.archivedRefusal(ctx, tx, id, recipientOf, signer, now)
		}
		inv, err := s.scanInvitation(tx.QueryRow(ctx, `UPDATE collab_invitations
			SET state = 'accepted', decided_at = $4, accepted_at = $4
			WHERE id = $1 AND project_id = $2 AND state = 'pending_recipient' AND recipient_principal = $3 AND expires_at > $4
			RETURNING `+invCols, id, pid, signer, now), now)
		if errors.Is(err, pgx.ErrNoRows) {
			return s.refuseInvitation(ctx, tx, id, []string{StatePendingRecipient}, recipientOf, signer, now, true)
		}
		if err != nil {
			return fmt.Errorf("collab: accept invitation: %w", err)
		}
		// A second pending invitation must not overwrite a live membership;
		// the transaction rolls back and the invitation stays pending.
		var already bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM collab_memberships
			WHERE project_id = $1 AND principal_id = $2 AND state = 'active')`, pid, signer).Scan(&already); err != nil {
			return fmt.Errorf("collab: check membership: %w", err)
		}
		if already {
			return ErrAlreadyMember
		}
		// The limit is checked after the CAS and, on refusal, the whole
		// transaction rolls back, so the invitation stays pending_recipient.
		var active int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM collab_memberships
			WHERE project_id = $1 AND state = 'active' AND principal_id <> $2`, pid, signer).Scan(&active); err != nil {
			return fmt.Errorf("collab: count members: %w", err)
		}
		if active >= MaxActiveMembersPerProject {
			return ErrLimitMembers
		}
		if _, err := tx.Exec(ctx, `INSERT INTO collab_memberships (project_id, principal_id, state, invitation_id, created_at)
			VALUES ($1, $2, 'active', $3, $4)
			ON CONFLICT (project_id, principal_id) DO UPDATE
			SET state = 'active', invitation_id = EXCLUDED.invitation_id, created_at = EXCLUDED.created_at, removed_at = NULL`,
			pid, signer, id, now); err != nil {
			return fmt.Errorf("collab: upsert membership: %w", err)
		}
		out = inv
		return s.appendEvent(ctx, tx, p, "invitation_accepted", signer, signer, map[string]any{"invitation_id": id})
	})
	if err != nil {
		return Invitation{}, err
	}
	return out, nil
}

// DeclineInvitation moves a pending invitation to declined; only the bound
// recipient may sign.
func (s *Store) DeclineInvitation(ctx context.Context, id, signer string) (Invitation, error) {
	if !validPrincipal(signer) {
		return Invitation{}, ErrInvalid
	}
	pid, err := s.projectOfInvitation(ctx, id)
	if err != nil {
		return Invitation{}, err
	}
	var out Invitation
	err = s.withProjectTx(ctx, pid, func(ctx context.Context, tx pgx.Tx, p *Project) error {
		now := s.now()
		inv, err := s.scanInvitation(tx.QueryRow(ctx, `UPDATE collab_invitations SET state = 'declined', decided_at = $4
			WHERE id = $1 AND project_id = $2 AND state IN ('pending_owner','pending_recipient')
			AND recipient_principal = $3 AND expires_at > $4
			RETURNING `+invCols, id, pid, signer, now), now)
		if errors.Is(err, pgx.ErrNoRows) {
			return s.refuseInvitation(ctx, tx, id, []string{StatePendingOwner, StatePendingRecipient}, recipientOf, signer, now, true)
		}
		if err != nil {
			return fmt.Errorf("collab: decline invitation: %w", err)
		}
		out = inv
		return s.appendEvent(ctx, tx, p, "invitation_declined", signer, signer, map[string]any{"invitation_id": id})
	})
	if err != nil {
		return Invitation{}, err
	}
	return out, nil
}

// RevokeInvitation moves a pending invitation to revoked and raises the
// revision. Only the inviter may revoke. It returns the revision after.
func (s *Store) RevokeInvitation(ctx context.Context, id, actor string) (Invitation, int64, error) {
	if !validPrincipal(actor) {
		return Invitation{}, 0, ErrInvalid
	}
	pid, err := s.projectOfInvitation(ctx, id)
	if err != nil {
		return Invitation{}, 0, err
	}
	var out Invitation
	var rev int64
	err = s.withProjectTx(ctx, pid, func(ctx context.Context, tx pgx.Tx, p *Project) error {
		now := s.now()
		inv, err := s.scanInvitation(tx.QueryRow(ctx, `UPDATE collab_invitations SET state = 'revoked', decided_at = $4
			WHERE id = $1 AND project_id = $2 AND state IN ('pending_owner','pending_recipient') AND inviter_principal = $3
			RETURNING `+invCols, id, pid, actor, now), now)
		if errors.Is(err, pgx.ErrNoRows) {
			return s.refuseInvitation(ctx, tx, id, []string{StatePendingOwner, StatePendingRecipient}, inviterOf, actor, now, false)
		}
		if err != nil {
			return fmt.Errorf("collab: revoke invitation: %w", err)
		}
		if err := bumpRevision(ctx, tx, p); err != nil {
			return err
		}
		out, rev = inv, p.AuthorityRevision
		return s.appendEvent(ctx, tx, p, "invitation_revoked", actor, inv.RecipientPrincipal, map[string]any{"invitation_id": id})
	})
	if err != nil {
		return Invitation{}, 0, err
	}
	return out, rev, nil
}

// ListInvitationsFor lists invitations the principal sent, received, or (as
// project owner) owns, newest first.
func (s *Store) ListInvitationsFor(ctx context.Context, principal string) ([]Invitation, error) {
	if !validPrincipal(principal) {
		return nil, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	now := s.now()
	rows, err := s.pool.Query(ctx, `SELECT `+invCols+` FROM collab_invitations i
		WHERE i.inviter_principal = $1 OR i.recipient_principal = $1
		OR EXISTS (SELECT 1 FROM collab_projects p WHERE p.id = i.project_id AND p.owner_principal = $1)
		ORDER BY i.id DESC`, principal)
	if err != nil {
		return nil, fmt.Errorf("collab: list invitations: %w", err)
	}
	defer rows.Close()
	var out []Invitation
	for rows.Next() {
		i, err := s.scanInvitation(rows, now)
		if err != nil {
			return nil, fmt.Errorf("collab: scan invitation: %w", err)
		}
		out = append(out, i)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("collab: list invitations: %w", err)
	}
	return out, nil
}
