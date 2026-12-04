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

// validRequestKey is a usable idempotency key of a request. A zero byte is
// valid UTF-8 but no text of the database, so it is refused here.
func validRequestKey(k string) bool {
	return validKey(k) && utf8.ValidString(k) && !strings.ContainsRune(k, 0)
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
// Before it counts, it runs R on the sender's open requests of the project and
// voids those that fail definitively; that stays committed even when the ask is
// then refused.
func (s *Store) Ask(ctx context.Context, in AskInput) (Request, error) {
	in, err := askShape(in)
	if err != nil {
		return Request{}, err
	}
	digest, err := askDigest(in)
	if err != nil {
		return Request{}, err
	}
	var out Request
	var refusal error
	err = s.withAskFence(ctx, in.ProjectID, in.Sender, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
		out, refusal = Request{}, nil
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
			out, refusal, err = s.replayAsk(ctx, tx, p, &prev, now)
			return err
		}
		ask, err := s.requireGrantInTx(ctx, tx, p, in.Sender, OperationAsk, now)
		if err != nil {
			return err
		}
		query, err := s.requireGrantInTx(ctx, tx, p, in.Sender, OperationQuery, now)
		if err != nil {
			return err
		}
		if found {
			return ErrIdempotencyConflict
		}
		ref, err := s.gate().ResolveForReader(ctx, tx, *p, in.Sender, in.SnapshotID, now)
		if err != nil {
			return fmt.Errorf("collab: ask snapshot: %w", err)
		}
		// From here on a refusal still commits the requests voided on the way.
		hop, err := s.admitAsk(ctx, tx, p, in.Sender, now)
		if errors.Is(err, ErrLimitRequests) || errors.Is(err, ErrHopLimit) {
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
	return out, nil
}

func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// replayAsk answers a repeated ask from the stored request. The question is
// released again, so R runs again.
func (s *Store) replayAsk(ctx context.Context, tx pgx.Tx, p *Project, r *requestRow, now time.Time) (out Request, refusal, err error) {
	switch r.state {
	case RequestStateAuthorityLost:
		out = r.authorityLostView()
	case RequestStateRefused, RequestStateCancelled:
		out = r.view(now)
	default:
		ev, lost, err := s.holdAuthority(ctx, tx, p, r, r.sender, now)
		if err != nil {
			return Request{}, nil, err
		}
		if lost {
			return Request{}, ErrAuthorityLost, nil
		}
		out = r.view(now)
		out.Question, out.Evidence = deref(r.question), ev
	}
	out.Replayed = true
	return out, nil, nil
}

// admitAsk applies the quotas and the hop limit to a new ask of sender and
// returns its hop.
func (s *Store) admitAsk(ctx context.Context, tx pgx.Tx, p *Project, sender string, now time.Time) (int, error) {
	own, err := queryRequests(ctx, tx, `WHERE project_id = $1 AND sender_principal = $2 AND state = ANY($3) ORDER BY id`,
		p.ID, sender, openRequestStates)
	if err != nil {
		return 0, err
	}
	_, held, _, err := s.voidFailing(ctx, tx, p, openRows(own, now), sender, now)
	if err != nil {
		return 0, err
	}
	if len(held) >= MaxOpenRequestsPerSender {
		return 0, ErrLimitRequests
	}
	// A request of an earlier revision can never progress again, so it holds
	// no place.
	all, err := queryRequests(ctx, tx, `WHERE project_id = $1 AND authority_revision = $2 AND state = ANY($3)`,
		p.ID, p.AuthorityRevision, openRequestStates)
	if err != nil {
		return 0, err
	}
	if len(openRows(all, now)) >= MaxOpenRequestsPerProject {
		return 0, ErrLimitRequests
	}
	var today int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM collab_requests
		WHERE project_id = $1 AND sender_principal = $2 AND created_at > $3`,
		p.ID, sender, now.Add(-24*time.Hour)).Scan(&today); err != nil {
		return 0, fmt.Errorf("collab: count asks: %w", err)
	}
	if today >= MaxAsksPerSenderPerDay {
		return 0, ErrLimitRequests
	}
	hop, err := askHop(ctx, tx, sender, now)
	if err != nil {
		return 0, err
	}
	if hop > MaxRequestHop {
		return 0, ErrHopLimit
	}
	return hop, nil
}

// askHop is one more than the deepest open request, in any project, whose
// recipient is the new sender, and one if there is none. The other projects are
// read without their locks: the ask locks of the principals serialize every
// ask that could deepen a chain through sender.
func askHop(ctx context.Context, tx pgx.Tx, sender string, now time.Time) (int, error) {
	incoming, err := queryRequests(ctx, tx, `WHERE recipient_principal = $1 AND state = ANY($2)
		AND authority_revision = (SELECT authority_revision FROM collab_projects p WHERE p.id = collab_requests.project_id)`,
		sender, openRequestStates)
	if err != nil {
		return 0, err
	}
	deepest := 0
	open := openRows(incoming, now)
	for i := range open {
		deepest = max(deepest, open[i].hop)
	}
	return deepest + 1, nil
}
