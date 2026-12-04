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

// The transitions of a request that follow the ask (contract C9). Those of the
// reply are in inbox_reply.go.

// stepCheck is a precondition of a step that reads through the gate. It runs
// after R held and ahead of the admission lock, at the time R was decided at.
type stepCheck func(ctx context.Context, tx pgx.Tx, p *Project, r *requestRow, now time.Time) error

// step is a bounded fence for a transition R guards. A request that is over by
// its stored state is ErrRequestClosed. Otherwise R runs first: a definitive
// failure is persisted, committed and then answered with ErrAuthorityLost.
// check, if set, and fn run only while R holds and the request has the question
// its state requires; fn sets its result afresh on every run.
//
// A step on a request stored as running may extend the time it stays open, so
// after R it excludes ask admissions (lockRunningStep) and decides at a time
// read after that: the lease, and again what of R time can change
// (lockStillAllowed).
func (s *Store) step(ctx context.Context, requestID, recipient string, check stepCheck,
	fn func(ctx context.Context, tx pgx.Tx, p *Project, r *requestRow, ev AccessEvidence, now time.Time) (Request, error)) (Request, error) {
	var out Request
	var refusal error
	err := s.onRequest(ctx, requestID, recipient, partyRecipient, fenceBounded, func(ctx context.Context, tx pgx.Tx, p *Project, r *requestRow, now time.Time) error {
		out, refusal = Request{}, nil
		if !isOpenState(r.state) && r.state != RequestStateCompleted {
			return ErrRequestClosed
		}
		ev, lost, err := s.holdAuthority(ctx, tx, p, r, recipient, now)
		if err != nil {
			return err
		}
		if !lost {
			if _, err := r.storedQuestion(now); err != nil {
				return err
			}
			if check != nil {
				if err := check(ctx, tx, p, r, now); err != nil {
					return err
				}
			}
		}
		if !lost && r.state == RequestStateRunning {
			now, err = s.lockStillAllowed(ctx, tx, p, r.sender, r.snapshot, ev.ExpiresAt, lockRunningStep)
			var denied *DeniedError
			if lost = errors.As(err, &denied); lost {
				err = voidOne(ctx, tx, p, r, recipient, now)
			}
			if err != nil {
				return err
			}
		}
		if lost {
			refusal = ErrAuthorityLost
			return nil
		}
		out, err = fn(ctx, tx, p, r, ev, now)
		return err
	})
	if err != nil {
		return Request{}, err
	}
	if refusal != nil {
		return Request{}, refusal
	}
	return out, nil
}

// releasingStep is a step whose answer carries the question: the fence also
// establishes how long the pinned snapshot stays, and nothing is answered unless
// the time bounds still hold after the commit (releaseStands).
func (s *Store) releasingStep(ctx context.Context, requestID, recipient string,
	fn func(ctx context.Context, tx pgx.Tx, p *Project, r *requestRow, ev AccessEvidence, now time.Time) (Request, error)) (Request, error) {
	var until time.Time
	ahead := func(ctx context.Context, tx pgx.Tx, p *Project, r *requestRow, _ time.Time) (err error) {
		until, err = s.snapshotAhead(ctx, tx, p, r.sender, r.snapshot)
		return err
	}
	out, err := s.step(ctx, requestID, recipient, ahead, fn)
	if err != nil {
		return Request{}, err
	}
	if err := s.releaseStands(out.Evidence, until); err != nil {
		return Request{}, err
	}
	return out, nil
}

// released is the view of a step that hands the question to the recipient.
func released(r *requestRow, ev AccessEvidence, now time.Time) Request {
	out := r.view(now)
	out.Question, out.Evidence = deref(r.question), ev
	return out
}

// Claim takes a pending request for its recipient: a new claim fence and a
// short lease, and the question. The same key replays the claim while its lease
// is live; once it lapsed any claim is new.
func (s *Store) Claim(ctx context.Context, in ClaimInput) (Request, error) {
	if !validRequestKey(in.IdempotencyKey) {
		return Request{}, ErrInvalid
	}
	return s.releasingStep(ctx, in.RequestID, in.Recipient, func(ctx context.Context, tx pgx.Tx, p *Project, r *requestRow, ev AccessEvidence, now time.Time) (Request, error) {
		switch eff := r.effective(now); eff {
		case RequestStatePending:
		case RequestStateClaimed, RequestStateRunning:
			if deref(r.claimKey) != in.IdempotencyKey {
				return Request{}, ErrRequestClaimed
			}
			out := released(r, ev, now)
			out.Replayed = true
			return out, nil
		case RequestStateAwaitingApproval:
			return Request{}, ErrStateConflict
		default:
			return Request{}, ErrRequestClosed
		}
		others, err := queryRequests(ctx, tx, `WHERE project_id = $1 AND recipient_principal = $2 AND authority_revision = $3
			AND state IN ('claimed','running') AND id <> $4`, p.ID, r.recipient, p.AuthorityRevision, r.id)
		if err != nil {
			return Request{}, err
		}
		active := 0
		for i := range others {
			// A claim whose lease lapsed is pending again.
			if eff := others[i].effective(now); eff == RequestStateClaimed || eff == RequestStateRunning {
				active++
			}
		}
		if active >= MaxActiveClaimsPerRecipient {
			return Request{}, ErrLimitRequests
		}
		next, err := updateRequest(ctx, tx, r, `state = 'claimed', claim_fence = claim_fence + 1, claim_key = $4,
			lease_expires_at = $5, claimed_at = $6, started_at = NULL`,
			in.IdempotencyKey, leaseUntil(now, RequestClaimLease, r.deadline), now)
		if err != nil {
			return Request{}, err
		}
		if err := s.appendEvent(ctx, tx, p, "request_claimed", r.recipient, r.sender,
			map[string]any{"request_id": r.id, "claim_fence": next.claimFence}); err != nil {
			return Request{}, err
		}
		return released(&next, ev, now), nil
	})
}

// StartRequest marks a claimed request as being worked on and extends its
// lease. It is repeated to extend the lease again, always under the fence of
// the live claim.
func (s *Store) StartRequest(ctx context.Context, requestID, recipient string, fence int64) (Request, error) {
	if fence < 1 {
		return Request{}, ErrInvalid
	}
	return s.releasingStep(ctx, requestID, recipient, func(ctx context.Context, tx pgx.Tx, p *Project, r *requestRow, ev AccessEvidence, now time.Time) (Request, error) {
		if err := claimRefusal(r.effective(now), r.claimFence, fence, RequestStateClaimed, RequestStateRunning); err != nil {
			return Request{}, err
		}
		next, err := updateRequest(ctx, tx, r, `state = 'running', lease_expires_at = $4, started_at = COALESCE(started_at, $5)`,
			leaseUntil(now, RequestRunningLease, r.deadline), now)
		if err != nil {
			return Request{}, err
		}
		if r.state != next.state {
			if err := s.appendEvent(ctx, tx, p, "request_started", r.recipient, r.sender,
				map[string]any{"request_id": r.id, "claim_fence": next.claimFence}); err != nil {
				return Request{}, err
			}
		}
		return released(&next, ev, now), nil
	})
}

// RefuseRequest ends an open request on the recipient's word, with one of the
// fixed reasons, and deletes its content.
func (s *Store) RefuseRequest(ctx context.Context, requestID, recipient, reason string) (Request, error) {
	switch reason {
	case RefusalDeclined, RefusalOutOfScope, RefusalUnavailable:
	default:
		return Request{}, ErrInvalid
	}
	return s.end(ctx, requestID, recipient, partyRecipient, RequestStateRefused, &reason)
}

// CancelRequest ends an open request on the sender's word and deletes its
// content.
func (s *Store) CancelRequest(ctx context.Context, requestID, sender string) (Request, error) {
	return s.end(ctx, requestID, sender, partySender, RequestStateCancelled, nil)
}

// end is the de-escalation of a party: it takes content away, so it needs no
// membership, grant, role or snapshot, runs no R and works in an archived
// project. Repeated on the state it produced it replays.
func (s *Store) end(ctx context.Context, requestID, actor string, party requestParty, state string, reason *string) (Request, error) {
	var out Request
	err := s.onRequest(ctx, requestID, actor, party, fenceDeescalate, func(ctx context.Context, tx pgx.Tx, p *Project, r *requestRow, now time.Time) error {
		out = Request{}
		if r.state == state {
			out = r.view(now)
			out.Replayed = true
			return nil
		}
		if !isOpenState(r.effective(now)) {
			return ErrRequestClosed
		}
		next, err := updateRequest(ctx, tx, r, `state = $4, reason = $5, ended_at = $6, lease_expires_at = NULL, claim_key = NULL, `+
			deleteRequestContentSQL, state, reason, now)
		if err != nil {
			return err
		}
		out = next.view(now)
		detail := map[string]any{"request_id": r.id, "claim_fence": r.claimFence}
		if reason != nil {
			detail["reason"] = *reason
		}
		if err := s.appendEvent(ctx, tx, p, "request_"+state, actor, r.sender, detail); err != nil {
			return fmt.Errorf("collab: end request: %w", err)
		}
		return nil
	})
	if err != nil {
		return Request{}, err
	}
	return out, nil
}
