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

// Predicate R of contract C9 and what follows from its definitive failure.

// Content columns of a request, as an assignment and as a predicate.
const (
	deleteRequestContentSQL = `question = NULL, reply_outcome = NULL, reply_text = NULL,
		reply_citations = NULL, reply_digest = NULL`
	requestHasContentSQL = `(question IS NOT NULL OR reply_outcome IS NOT NULL OR reply_text IS NOT NULL
		OR reply_citations IS NOT NULL OR reply_digest IS NOT NULL)`
)

// Causes recorded on a request_authority_lost event.
const (
	causeAuthority     = "authority_check"
	causeSnapshotEnded = "snapshot_ended"
	causeRetention     = "retention_ceiling"
)

// requestAuthority evaluates R for a stored request under the lock of its
// project: the sender is still allowed to ask and to query under the recorded
// grants, the authority revision is unchanged, the pinned snapshot is still
// current for the sender and the owner, whose role the access decisions
// include, is still the recorded recipient.
//
// It has three answers and keeps them apart. A nil error with lost false: R
// holds, with the evidence. lost true: a definitive failure, which the caller
// persists. An error: R could not be decided, so the call fails and nothing is
// voided. That includes an unreadable role or snapshot, and a store that does
// not allow OperationAsk: no authority changed there.
//
// One definitive failure is enough, so a read that can fail hides none. What
// the locked rows say (recipient, revision, membership, archive, grants) is
// decided first, and an unreadable owner role still lets the snapshot answer.
// A role that is merely not loaded yet is answered at once instead: the fence
// loads it and decides again, which a gate read that takes the budget of the
// call would prevent.
func (s *Store) requestAuthority(ctx context.Context, tx pgx.Tx, p *Project, r *requestRow, now time.Time) (ev AccessEvidence, lost bool, err error) {
	if p.OwnerPrincipal != r.recipient {
		return AccessEvidence{}, true, nil
	}
	// Ahead of everything the record could show: such a store decides no R.
	if !s.operationAllowed(OperationAsk) {
		return AccessEvidence{}, false, &DeniedError{Reason: ReasonOperationNotAllowed}
	}
	if p.AuthorityRevision != r.revision {
		return AccessEvidence{}, true, nil
	}
	// Archiving raises the revision, and no request is admitted afterwards: an
	// archived project at the recorded revision was never archived.
	if p.ArchivedAt != nil {
		return AccessEvidence{}, false, fmt.Errorf("collab: project is archived at the revision of an open request: %w", ErrDigestMismatch)
	}
	var allowed Decision
	var expires time.Time
	for _, need := range []struct{ operation, grantID string }{
		{OperationAsk, r.askGrantID},
		{OperationQuery, r.queryGrantID},
	} {
		d, refused := s.refuseShape(p.ID, r.sender, need.operation)
		if !refused {
			if d, err = evaluateStored(ctx, tx, p, r.sender, need.operation, now.UTC()); err != nil {
				return AccessEvidence{}, false, err
			}
		}
		if !d.Allowed || d.GrantID != need.grantID {
			return AccessEvidence{}, true, nil
		}
		if expires.IsZero() || d.ExpiresAt.Before(expires) {
			expires = d.ExpiresAt
		}
		allowed = d
	}
	// The one role both access decisions rest on. If it cannot be read, the
	// snapshot is asked all the same.
	role, roleErr := s.applyOwnerRole(p, allowed, OwnerRoleReader.LoadedMemberRolesForPrincipal)
	if roleErr == nil && !role.Allowed {
		return AccessEvidence{}, true, nil
	}
	if roleLoadAhead(ctx, roleErr) {
		return AccessEvidence{}, false, roleErr
	}
	err = s.gate().CheckForReader(ctx, tx, *p, r.sender, r.snapshot, now)
	if errors.Is(err, ErrSnapshotNotFound) || errors.Is(err, ErrSnapshotSuperseded) {
		return AccessEvidence{}, true, nil
	}
	if roleErr != nil {
		return AccessEvidence{}, false, roleErr
	}
	if err != nil {
		return AccessEvidence{}, false, fmt.Errorf("collab: request snapshot: %w", err)
	}
	return AccessEvidence{GrantID: r.askGrantID, AuthorityRevision: p.AuthorityRevision, ExpiresAt: expires}, false, nil
}

// voidRequests persists authority_lost on the named requests of p, deletes
// their content and appends one event each, in one statement so that ending a
// snapshot with many pinned requests stays inside its call budget. Every id
// must be in a voidable state. An authority_lost request is never revived.
func voidRequests(ctx context.Context, tx pgx.Tx, p *Project, ids []string, actor, cause string, now time.Time) error {
	if len(ids) == 0 {
		return nil
	}
	tag, err := tx.Exec(ctx, `WITH ended AS (
			UPDATE collab_requests SET state = 'authority_lost', ended_at = $3, lease_expires_at = NULL,
				claim_key = NULL, `+deleteRequestContentSQL+`
			WHERE project_id = $1::text AND id = ANY($2) AND state = ANY($4)
			RETURNING id, sender_principal, claim_fence)
		INSERT INTO collab_events
			(project_id, seq, kind, actor_principal, owner_principal, recipient_principal, revision_after, detail, created_at)
		SELECT $1::text,
			(SELECT COALESCE(MAX(seq), 0) FROM collab_events WHERE project_id = $1::text) + row_number() OVER (ORDER BY id),
			'request_authority_lost', $5, $6, sender_principal, $7,
			jsonb_build_object('request_id', id, 'claim_fence', claim_fence, 'cause', $8::text), $3
		FROM ended`,
		p.ID, ids, now, voidableRequestStates, actor, p.OwnerPrincipal, p.AuthorityRevision, cause)
	if err != nil {
		return fmt.Errorf("collab: void requests: %w", err)
	}
	if tag.RowsAffected() != int64(len(ids)) {
		return errors.New("collab: requests changed under the project lock")
	}
	return nil
}

// holdAuthority is R for one request a call acts on or releases. A definitive
// failure is persisted here; the caller then has to commit (return nil from
// the fence) and only afterwards answer that the authority is lost.
func (s *Store) holdAuthority(ctx context.Context, tx pgx.Tx, p *Project, r *requestRow, actor string, now time.Time) (AccessEvidence, bool, error) {
	ev, lost, err := s.requestAuthority(ctx, tx, p, r, now)
	if err != nil || !lost {
		return ev, false, err
	}
	if err := voidOne(ctx, tx, p, r, actor, now); err != nil {
		return AccessEvidence{}, false, err
	}
	return AccessEvidence{}, true, nil
}

// voidOne persists a definitive failure of R on a row the caller goes on with.
func voidOne(ctx context.Context, tx pgx.Tx, p *Project, r *requestRow, actor string, now time.Time) error {
	if err := voidRequests(ctx, tx, p, []string{r.id}, actor, causeAuthority, now); err != nil {
		return err
	}
	r.state, r.endedAt, r.question, r.leaseExpiresAt, r.claimKey = RequestStateAuthorityLost, &now, nil, nil, nil
	return nil
}

// voidFailing runs R on every row and persists the definitive failures. It
// returns the rows that hold, with their evidence. One row R cannot be decided
// for fails the whole call.
func (s *Store) voidFailing(ctx context.Context, tx pgx.Tx, p *Project, rows []requestRow, actor string, now time.Time) (held []requestRow, evidence []AccessEvidence, err error) {
	var ids []string
	for i := range rows {
		ev, lost, err := s.requestAuthority(ctx, tx, p, &rows[i], now)
		if err != nil {
			return nil, nil, err
		}
		if lost {
			ids = append(ids, rows[i].id)
			continue
		}
		held, evidence = append(held, rows[i]), append(evidence, ev)
	}
	if err := voidRequests(ctx, tx, p, ids, actor, causeAuthority, now); err != nil {
		return nil, nil, err
	}
	return held, evidence, nil
}

// openRows keeps the rows whose effective state is not terminal.
func openRows(rows []requestRow, now time.Time) []requestRow {
	var out []requestRow
	for i := range rows {
		if isOpenState(rows[i].effective(now)) {
			out = append(out, rows[i])
		}
	}
	return out
}
