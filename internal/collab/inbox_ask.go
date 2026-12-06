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
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

const askSchema = "mctl.collab.ask.v1"

type askManifest struct {
	Schema     string `json:"schema"`
	ProjectID  string `json:"project_id"`
	SnapshotID string `json:"snapshot_id"`
	Question   string `json:"question"`
	DeadlineNS int64  `json:"deadline_ns"`
}

// askDigest identifies the arguments of an ask for idempotency (contract C13):
// project, requested snapshot id, question and deadline.
func askDigest(in AskInput) (string, error) {
	canon, err := canonicalJSON(askManifest{Schema: askSchema, ProjectID: in.ProjectID, SnapshotID: in.SnapshotID,
		Question: in.Question, DeadlineNS: int64(in.Deadline)})
	if err != nil {
		return "", err
	}
	return ContentSHA256(canon), nil
}

// validRequestKey is a usable idempotency key of a request: the rule of a
// stage key. A zero byte is valid UTF-8 but no text of the database, so
// control characters are refused here.
func validRequestKey(k string) bool {
	return validKey(k) && utf8.ValidString(k) && !strings.ContainsFunc(k, unicode.IsControl)
}

// askShape checks what needs no database and applies the default deadline.
func askShape(in AskInput) (AskInput, error) {
	if in.Deadline == 0 {
		in.Deadline = DefaultRequestDeadline
	}
	switch {
	case !projectRe.MatchString(in.ProjectID), !validPrincipal(in.Sender),
		!validRequestKey(in.IdempotencyKey),
		in.SnapshotID != "" && !csnRe.MatchString(in.SnapshotID),
		in.Question == "", !utf8.ValidString(in.Question),
		in.Deadline < MinRequestDeadline, in.Deadline > MaxRequestDeadline:
		return AskInput{}, ErrInvalid
	case len(in.Question) > MaxQuestionBytes:
		return AskInput{}, ErrContentTooLarge
	}
	return in, nil
}

// Ask asks the owner of a project one question about its current snapshot. The
// sender needs a live query grant and a live ask grant. A replay of the same
// (sender, key) with the same arguments returns the stored request.
//
// Someone with no relation to the project is ErrNotFound at once (askRelation).
//
// Before it counts, it runs R on the sender's open requests of the project and
// voids those that fail definitively; that stays committed even when the ask is
// then refused.
//
// Grants and snapshot are decided when the project is locked, so that an ask
// without them waits for no admission. Once it holds the admission lock, what of
// them time can change is decided again at the one time read there
// (lockStillAllowed). The new request is admitted, counted in its chain and
// stored as of that time. The quotas are not counted again: nothing writes the
// requests of a locked project but this call, and time only ends them or moves
// them out of the day, so a quota that held still holds.
func (s *Store) Ask(ctx context.Context, in AskInput) (Request, error) {
	in, err := askShape(in)
	if err != nil {
		return Request{}, err
	}
	digest, err := askDigest(in)
	if err != nil {
		return Request{}, err
	}
	wait := fenceSlotWait
	if err := s.askRelation(ctx, &wait, in); err != nil {
		return Request{}, err
	}
	var out Request
	var refusal error
	var until time.Time // of a replay that releases the question
	err = s.askFence(ctx, in.ProjectID, in.Sender, wait, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
		out, refusal, until = Request{}, nil, time.Time{}
		prev, err := scanRequest(tx.QueryRow(ctx, `SELECT `+requestCols+` FROM collab_requests
			WHERE sender_principal = $1 AND idempotency_key = $2`, in.Sender, in.IdempotencyKey))
		found := err == nil
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("collab: idempotency lookup: %w", err)
		}
		// A key of this project is answered from the record, whatever the
		// sender may still do: the record is theirs.
		if found && prev.projectID == p.ID {
			if prev.requestDigest != digest {
				return ErrIdempotencyConflict
			}
			out, until, refusal, err = s.replayAsk(ctx, tx, p, &prev, in.Question, now)
			return err
		}
		ask, query, err := s.askGrants(ctx, tx, p, in.Sender, now)
		if err != nil {
			return err
		}
		if found {
			return ErrIdempotencyConflict
		}
		ref, err := s.askSnapshot(ctx, tx, p, in, now)
		if err != nil {
			return err
		}
		// From here on a refusal still commits the requests voided on the way.
		if err := s.admitQuotas(ctx, tx, p, in.Sender, now); errors.Is(err, ErrLimitRequests) {
			refusal = err
			return nil
		} else if err != nil {
			return err
		}
		// The last lock, held to commit. The wait for it may outlive a grant,
		// the owner role or the snapshot, so they hold at the time the chain is
		// read, or the ask is not admitted.
		now, err = s.lockStillAllowed(ctx, tx, p, in.Sender, ref, earlier(ask.ExpiresAt, query.ExpiresAt), lockAskAdmission)
		var hop int
		if err == nil {
			hop, err = s.admitHop(ctx, tx, in.Sender, p.OwnerPrincipal, now)
		}
		if refusesAsk(err) {
			refusal = err
			return nil
		}
		if err != nil {
			return err
		}
		if rule, found := ScreenText(in.Question); found {
			refusal = &ContentError{Index: 0, Rule: rule, Kind: ErrProhibitedContent}
			return nil
		}
		id, err := newID(requestPrefix, now)
		if err != nil {
			return err
		}
		r, err := scanRequest(tx.QueryRow(ctx, `INSERT INTO collab_requests
			(id, project_id, sender_principal, recipient_principal, state, snapshot_id, snapshot_version, manifest_digest,
			 ask_grant_id, query_grant_id, authority_revision, hop, deadline, question, created_at, idempotency_key, request_digest)
			VALUES ($1, $2, $3, $4, 'pending', $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
			RETURNING `+requestCols,
			id, p.ID, in.Sender, p.OwnerPrincipal, ref.SnapshotID, ref.Version, ref.ManifestDigest,
			ask.GrantID, query.GrantID, p.AuthorityRevision, hop, now.Add(in.Deadline), in.Question, now, in.IdempotencyKey, digest))
		if uniqueViolationOn(err, "idempotency_key") {
			return ErrIdempotencyConflict
		}
		if err != nil {
			return fmt.Errorf("collab: insert request: %w", err)
		}
		out = r.view(now)
		out.Question = in.Question
		out.Evidence = AccessEvidence{GrantID: ask.GrantID, AuthorityRevision: p.AuthorityRevision, ExpiresAt: earlier(ask.ExpiresAt, query.ExpiresAt)}
		return s.appendEvent(ctx, tx, p, "request_asked", in.Sender, in.Sender,
			map[string]any{"request_id": id, "snapshot_id": ref.SnapshotID, "hop": hop})
	})
	if err != nil {
		return Request{}, err
	}
	if refusal != nil {
		return Request{}, refusal
	}
	// A new ask answers with the question it was given; a replay releases the
	// stored one.
	if out.Replayed && out.Question != "" {
		if err := s.releaseStands(out.Evidence, until); err != nil {
			return Request{}, err
		}
	}
	return out, nil
}

// askRelation refuses an ask of someone who may learn nothing about the project:
// not its owner, no active member of it and not the sender of a request stored
// in it under this key, who is answered from the record. They get ErrNotFound,
// as for an unknown id, before the ask waits for anything of the project, so
// that a slot or a lock held on it tells them nothing. It reads without a lock;
// the fence decides again.
func (s *Store) askRelation(ctx context.Context, wait *time.Duration, in AskInput) error {
	return s.boundedLookup(ctx, wait, func(ctx context.Context) error {
		var related bool
		if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM collab_projects p WHERE p.id = $1 AND (p.owner_principal = $2
			OR EXISTS (SELECT 1 FROM collab_memberships m WHERE m.project_id = p.id AND m.principal_id = $2 AND m.state = 'active')
			OR EXISTS (SELECT 1 FROM collab_requests r WHERE r.project_id = p.id AND r.sender_principal = $2 AND r.idempotency_key = $3)))`,
			in.ProjectID, in.Sender, in.IdempotencyKey).Scan(&related); err != nil {
			return fmt.Errorf("collab: ask relation: %w", err)
		}
		if !related {
			return ErrNotFound
		}
		return nil
	})
}

func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// replayAsk answers a repeated ask from the stored request. The question is
// released again, so R runs again, it has to be the one asked, and until is how
// long the pinned snapshot is known to stay.
func (s *Store) replayAsk(ctx context.Context, tx pgx.Tx, p *Project, r *requestRow, asked string, now time.Time) (out Request, until time.Time, refusal, err error) {
	switch r.state {
	case RequestStateAuthorityLost:
		out = r.authorityLostView()
	case RequestStateRefused, RequestStateCancelled:
		out = r.view(now)
	default:
		ev, lost, err := s.holdAuthority(ctx, tx, p, r, r.sender, now)
		if err != nil {
			return Request{}, time.Time{}, nil, err
		}
		if lost {
			return Request{}, time.Time{}, ErrAuthorityLost, nil
		}
		question, err := r.storedQuestion(now)
		if err != nil {
			return Request{}, time.Time{}, nil, err
		}
		out = r.view(now)
		out.Question, out.Evidence = question, ev
		if question != "" {
			// The request digests agree, so this is what was stored.
			if question != asked {
				return Request{}, time.Time{}, nil, ErrDigestMismatch
			}
			if until, err = s.snapshotAhead(ctx, tx, p, r.sender, r.snapshot); err != nil {
				return Request{}, time.Time{}, nil, err
			}
		}
	}
	out.Replayed = true
	return out, until, nil, nil
}

// askGrants is the two grants a new ask of sender to the owner of p needs.
func (s *Store) askGrants(ctx context.Context, tx pgx.Tx, p *Project, sender string, now time.Time) (ask, query AccessEvidence, err error) {
	if ask, err = s.requireGrantInTx(ctx, tx, p, sender, OperationAsk, now); err != nil {
		return AccessEvidence{}, AccessEvidence{}, err
	}
	if query, err = s.requireGrantInTx(ctx, tx, p, sender, OperationQuery, now); err != nil {
		return AccessEvidence{}, AccessEvidence{}, err
	}
	return ask, query, nil
}

// askSnapshot is the snapshot a new ask is pinned to.
func (s *Store) askSnapshot(ctx context.Context, tx pgx.Tx, p *Project, in AskInput, now time.Time) (SnapshotRef, error) {
	ref, err := s.gate().ResolveForReader(ctx, tx, *p, in.Sender, in.SnapshotID, now)
	if err != nil {
		return SnapshotRef{}, fmt.Errorf("collab: ask snapshot: %w", err)
	}
	return ref, nil
}

// refusesAsk reports a decision against a new ask at its admission, as opposed
// to a call that could not decide: the chain is full, or a grant or the owner
// role is observed to be gone.
func refusesAsk(err error) bool {
	var denied *DeniedError
	return errors.Is(err, ErrHopLimit) || errors.As(err, &denied)
}

// admitQuotas applies the quotas to a new ask of sender in p.
func (s *Store) admitQuotas(ctx context.Context, tx pgx.Tx, p *Project, sender string, now time.Time) error {
	own, err := queryRequests(ctx, tx, `WHERE project_id = $1 AND sender_principal = $2 AND state = ANY($3) ORDER BY id`,
		p.ID, sender, openRequestStates)
	if err != nil {
		return err
	}
	held, _, err := s.voidFailing(ctx, tx, p, openRows(own, now), sender, now)
	if err != nil {
		return err
	}
	if len(held) >= MaxOpenRequestsPerSender {
		return ErrLimitRequests
	}
	// A request of an earlier revision can never progress again, so it holds
	// no place.
	all, err := queryRequests(ctx, tx, `WHERE project_id = $1 AND authority_revision = $2 AND state = ANY($3)`,
		p.ID, p.AuthorityRevision, openRequestStates)
	if err != nil {
		return err
	}
	if len(openRows(all, now)) >= MaxOpenRequestsPerProject {
		return ErrLimitRequests
	}
	var today int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM collab_requests
		WHERE project_id = $1 AND sender_principal = $2 AND created_at > $3`,
		p.ID, sender, now.Add(-24*time.Hour)).Scan(&today); err != nil {
		return fmt.Errorf("collab: count asks: %w", err)
	}
	if today >= MaxAsksPerSenderPerDay {
		return ErrLimitRequests
	}
	return nil
}

// admitHop applies the hop limit to a new ask from sender to recipient and
// returns the hop to store: two if an open request is addressed to sender, else
// one.
//
// The ask is refused with ErrHopLimit if it would complete a chain of three
// distinct open requests, in any projects, each one's recipient being the next
// one's sender, wherever in the chain it would sit. A mutual pair is a chain of
// two; a third request between the same two principals, in either direction,
// completes a chain of three with it.
//
// The caller holds the admission lock, which the fence keeps until the ask has
// committed, so that no other ask is admitted beside this one: two asks that
// share no principal and no project can still be the two ends of one chain.
// now is read after the lock: what committed while the ask waited for it is
// read with the rest, and has to be judged beside requests that are open now.
//
// The other projects are read without their locks. What commits there beside
// this read keeps a request open or ends it, and no call reopens one that is
// over. A running request is over once its lease ends, so a step that could
// extend one decided just before that takes the same lock in shared mode: it
// has committed before this read, or it reads its clock after this ask and
// finds the lease lapsed as well. That compares the clocks of two calls, which
// replicas have to agree on.
func (s *Store) admitHop(ctx context.Context, tx pgx.Tx, sender, recipient string, now time.Time) (int, error) {
	follows, completes, err := readChain(ctx, tx, sender, recipient, now)
	switch {
	case err != nil:
		return 0, err
	case completes:
		return 0, ErrHopLimit
	case follows:
		return MaxRequestHop, nil
	}
	return 1, nil
}

// chainSQL answers, for a new request from $1 to $2 at $3, whether a request
// that counts leads to $1 and whether the new one would complete a chain of
// three: in its middle, last or first. In the middle, one request from $2 to $1
// is both neighbours and makes no third.
//
// A request counts in a chain if it is effectively open (effectiveState, put as
// a predicate) and recorded under the authority revision its project has now.
// The database answers with one row: quotas are per project, so what a
// principal has open has no bound, and the admission lock is held meanwhile.
const chainSQL = `WITH counted AS NOT MATERIALIZED (
		SELECT r.id, r.sender_principal, r.recipient_principal FROM collab_requests r
		JOIN collab_projects p ON p.id = r.project_id AND p.authority_revision = r.authority_revision
		WHERE r.state IN ('pending','claimed','running','awaiting_approval') AND r.deadline > $3
			AND (r.state <> 'running' OR r.lease_expires_at > $3))
	SELECT
		EXISTS (SELECT 1 FROM counted i WHERE i.recipient_principal = $1),
		EXISTS (SELECT 1 FROM counted i JOIN counted o ON o.id <> i.id
			WHERE i.recipient_principal = $1 AND o.sender_principal = $2)
		OR EXISTS (SELECT 1 FROM counted i JOIN counted b ON b.recipient_principal = i.sender_principal
			WHERE i.recipient_principal = $1)
		OR EXISTS (SELECT 1 FROM counted o JOIN counted a ON a.sender_principal = o.recipient_principal
			WHERE o.sender_principal = $2)`

func readChain(ctx context.Context, q requestQuerier, sender, recipient string, now time.Time) (follows, completes bool, err error) {
	if err := q.QueryRow(ctx, chainSQL, sender, recipient, now).Scan(&follows, &completes); err != nil {
		return false, false, fmt.Errorf("collab: read request chain: %w", err)
	}
	return follows, completes, nil
}
