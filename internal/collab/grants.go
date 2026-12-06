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

const grantCols = `id, project_id, grantee_principal, operation, state, expires_at, granted_by, activated_revision, created_at, activated_at, revoked_at`

func (s *Store) scanGrant(row pgx.Row, now time.Time) (Grant, error) {
	var g Grant
	if err := row.Scan(&g.ID, &g.ProjectID, &g.GranteePrincipal, &g.Operation, &g.State, &g.ExpiresAt,
		&g.GrantedBy, &g.ActivatedRevision, &g.CreatedAt, &g.ActivatedAt, &g.RevokedAt); err != nil {
		return Grant{}, err
	}
	g.ExpiresAt, g.CreatedAt = g.ExpiresAt.UTC(), g.CreatedAt.UTC()
	g.ActivatedAt, g.RevokedAt = utcTime(g.ActivatedAt), utcTime(g.RevokedAt)
	g.EffectiveState = effective(g.State, g.ExpiresAt, now, StatePendingOwner, StateActive)
	return g, nil
}

func (s *Store) projectOfGrant(ctx context.Context, id string) (string, error) {
	if !grantRe.MatchString(id) {
		return "", ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	var pid string
	err := s.pool.QueryRow(ctx, `SELECT project_id FROM collab_grants WHERE id = $1`, id).Scan(&pid)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("collab: find grant: %w", err)
	}
	return pid, nil
}

// RequestGrant creates a pending_owner grant for an active member. Replays
// of the same (actor, key) with identical arguments return the stored record.
func (s *Store) RequestGrant(ctx context.Context, projectID, actor, grantee, operation string, expiresAt time.Time, key string) (Grant, error) {
	if !projectRe.MatchString(projectID) || !validPrincipal(actor) || !validPrincipal(grantee) || !validKey(key) {
		return Grant{}, ErrInvalid
	}
	if !s.operationAllowed(operation) {
		return Grant{}, ErrOperationNotAllowed
	}
	expiresAt = expiresAt.UTC().Truncate(time.Microsecond)
	var out Grant
	err := s.withProjectTx(ctx, projectID, func(ctx context.Context, tx pgx.Tx, p *Project) error {
		now := s.now()
		prev, err := s.scanGrant(tx.QueryRow(ctx, `SELECT `+grantCols+` FROM collab_grants
			WHERE granted_by = $1 AND idempotency_key = $2`, actor, key), now)
		if err == nil {
			if prev.ProjectID != projectID || prev.GranteePrincipal != grantee || prev.Operation != operation || !prev.ExpiresAt.Equal(expiresAt) {
				return ErrIdempotencyConflict
			}
			prev.Replayed = true
			out = prev
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("collab: idempotency lookup: %w", err)
		}
		if p.OwnerPrincipal != actor {
			return ErrNotOwner
		}
		if p.ArchivedAt != nil {
			return ErrArchived
		}
		if grantee == p.OwnerPrincipal {
			return ErrSelfGrant
		}
		var member bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM collab_memberships
			WHERE project_id = $1 AND principal_id = $2 AND state = 'active')`, projectID, grantee).Scan(&member); err != nil {
			return fmt.Errorf("collab: member lookup: %w", err)
		}
		if !member {
			return ErrNotMember
		}
		if !expiresAt.After(now) || expiresAt.After(now.Add(MaxGrantTTL)) {
			return ErrInvalid
		}
		// An expired live row would block the unique index; retire it first.
		rows, err := tx.Query(ctx, `UPDATE collab_grants SET state = 'revoked', revoked_at = $4
			WHERE project_id = $1 AND grantee_principal = $2 AND operation = $3
			AND state IN ('pending_owner','active') AND expires_at <= $4 RETURNING id`, projectID, grantee, operation, now)
		if err != nil {
			return fmt.Errorf("collab: retire expired grants: %w", err)
		}
		var retired []string
		for rows.Next() {
			var rid string
			if err := rows.Scan(&rid); err != nil {
				rows.Close()
				return fmt.Errorf("collab: scan retired grant: %w", err)
			}
			retired = append(retired, rid)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return fmt.Errorf("collab: retire expired grants: %w", err)
		}
		for _, rid := range retired {
			if err := s.appendEvent(ctx, tx, p, "expired_retired", actor, grantee, map[string]any{"grant_id": rid}); err != nil {
				return err
			}
		}
		id, err := newID(grantPrefix, now)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO collab_grants
			(id, project_id, grantee_principal, operation, state, expires_at, granted_by, idempotency_key, created_at)
			VALUES ($1, $2, $3, $4, 'pending_owner', $5, $6, $7, $8)`,
			id, projectID, grantee, operation, expiresAt, actor, key, now); err != nil {
			if uniqueViolationOn(err, "idempotency_key") {
				return ErrIdempotencyConflict
			}
			if isUniqueViolation(err) {
				return ErrGrantExists
			}
			return fmt.Errorf("collab: insert grant: %w", err)
		}
		out = Grant{ID: id, ProjectID: projectID, GranteePrincipal: grantee, Operation: operation,
			State: StatePendingOwner, EffectiveState: StatePendingOwner, ExpiresAt: expiresAt, GrantedBy: actor, CreatedAt: now}
		return s.appendEvent(ctx, tx, p, "grant_requested", actor, grantee, map[string]any{"grant_id": id, "operation": operation})
	})
	if err != nil {
		return Grant{}, err
	}
	return out, nil
}

// ConfirmGrant activates a pending_owner grant; only the project owner may
// sign, the operation must still be allowed by this store and the grantee must
// still be an active member.
func (s *Store) ConfirmGrant(ctx context.Context, id, signer string) (Grant, error) {
	if !validPrincipal(signer) {
		return Grant{}, ErrInvalid
	}
	pid, err := s.projectOfGrant(ctx, id)
	if err != nil {
		return Grant{}, err
	}
	var out Grant
	err = s.withProjectTx(ctx, pid, func(ctx context.Context, tx pgx.Tx, p *Project) error {
		now := s.now()
		if p.OwnerPrincipal != signer {
			return ErrNotOwner
		}
		if p.ArchivedAt != nil {
			return ErrArchived
		}
		g, err := s.scanGrant(tx.QueryRow(ctx, `UPDATE collab_grants
			SET state = 'active', activated_at = $3, activated_revision = $4
			WHERE id = $1 AND project_id = $2 AND state = 'pending_owner' AND expires_at > $3
			RETURNING `+grantCols, id, pid, now, p.AuthorityRevision), now)
		if errors.Is(err, pgx.ErrNoRows) {
			cur, err := s.scanGrant(tx.QueryRow(ctx, `SELECT `+grantCols+` FROM collab_grants WHERE id = $1`, id), now)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			if err != nil {
				return fmt.Errorf("collab: reread grant: %w", err)
			}
			if cur.State == StatePendingOwner && !cur.ExpiresAt.After(now) {
				return ErrExpired
			}
			return ErrStateConflict
		}
		if err != nil {
			return fmt.Errorf("collab: confirm grant: %w", err)
		}
		if !s.operationAllowed(g.Operation) {
			return ErrOperationNotAllowed // rolls back the activation
		}
		var member bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM collab_memberships
			WHERE project_id = $1 AND principal_id = $2 AND state = 'active')`, pid, g.GranteePrincipal).Scan(&member); err != nil {
			return fmt.Errorf("collab: member lookup: %w", err)
		}
		if !member {
			return ErrNotMember // rolls back the activation
		}
		out = g
		return s.appendEvent(ctx, tx, p, "grant_confirmed", signer, g.GranteePrincipal, map[string]any{"grant_id": id})
	})
	if err != nil {
		return Grant{}, err
	}
	return out, nil
}

// RevokeGrant revokes a live grant and raises the revision. The owner may
// revoke; adminBreakGlass is asserted by the caller layer from a verified
// platform admin and is recorded on the event. It returns the revision after.
func (s *Store) RevokeGrant(ctx context.Context, id, actor string, adminBreakGlass bool) (Grant, int64, error) {
	if !validPrincipal(actor) {
		return Grant{}, 0, ErrInvalid
	}
	pid, err := s.projectOfGrant(ctx, id)
	if err != nil {
		return Grant{}, 0, err
	}
	var out Grant
	var rev int64
	err = s.withProjectTx(ctx, pid, func(ctx context.Context, tx pgx.Tx, p *Project) error {
		now := s.now()
		if actor != p.OwnerPrincipal && !adminBreakGlass {
			return ErrNotOwner
		}
		g, err := s.scanGrant(tx.QueryRow(ctx, `UPDATE collab_grants SET state = 'revoked', revoked_at = $3
			WHERE id = $1 AND project_id = $2 AND state IN ('pending_owner','active')
			RETURNING `+grantCols, id, pid, now), now)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrStateConflict
		}
		if err != nil {
			return fmt.Errorf("collab: revoke grant: %w", err)
		}
		if err := bumpRevision(ctx, tx, p); err != nil {
			return err
		}
		out, rev = g, p.AuthorityRevision
		return s.appendEvent(ctx, tx, p, "grant_revoked", actor, g.GranteePrincipal,
			map[string]any{"grant_id": id, "admin_break_glass": adminBreakGlass})
	})
	if err != nil {
		return Grant{}, 0, err
	}
	return out, rev, nil
}

// ListGrantsFor lists grants the principal holds or (as project owner) has
// issued, newest first.
func (s *Store) ListGrantsFor(ctx context.Context, principal string) ([]Grant, error) {
	if !validPrincipal(principal) {
		return nil, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	now := s.now()
	rows, err := s.pool.Query(ctx, `SELECT `+grantCols+` FROM collab_grants g
		WHERE g.grantee_principal = $1
		OR EXISTS (SELECT 1 FROM collab_projects p WHERE p.id = g.project_id AND p.owner_principal = $1)
		ORDER BY g.id DESC`, principal)
	if err != nil {
		return nil, fmt.Errorf("collab: list grants: %w", err)
	}
	defer rows.Close()
	var out []Grant
	for rows.Next() {
		g, err := s.scanGrant(rows, now)
		if err != nil {
			return nil, fmt.Errorf("collab: scan grant: %w", err)
		}
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("collab: list grants: %w", err)
	}
	return out, nil
}
