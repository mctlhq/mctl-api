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
	"slices"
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

// admitAsk applies the quotas and the hop limit to a new ask of sender to the
// owner of p and returns its hop.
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
	// Last: what it takes is held to the end of the transaction.
	return admitHop(ctx, tx, sender, p.OwnerPrincipal, now)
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
// It first takes the admission lock, which the fence holds until the ask has
// committed, so that no other ask is admitted beside this one: two asks that
// share no principal and no project can still be the two ends of one chain.
// The other projects are read without their locks. What commits there beside
// this read keeps a request open or ends it, and no call reopens one that is
// over. A running request is over once its lease ends, so a step that could
// extend one decided just before that takes the same lock in shared mode: it
// has committed before this read, or it reads its clock after this ask and
// finds the lease lapsed as well. That compares the clocks of two calls, which
// replicas have to agree on.
func admitHop(ctx context.Context, tx pgx.Tx, sender, recipient string, now time.Time) (int, error) {
	if err := lockAskAdmission(ctx, tx); err != nil {
		return 0, err
	}
	incoming, err := chainRequests(ctx, tx, chainByRecipient, []string{sender}, now)
	if err != nil {
		return 0, err
	}
	outgoing, err := chainRequests(ctx, tx, chainBySender, []string{recipient}, now)
	if err != nil {
		return 0, err
	}
	// The new request in the middle. One open request from recipient to sender
	// is both neighbours of it and makes no third.
	for i := range incoming {
		for j := range outgoing {
			if incoming[i].id != outgoing[j].id {
				return 0, ErrHopLimit
			}
		}
	}
	// The new request last: something leads to what leads to sender.
	if len(incoming) > 0 {
		before, err := chainRequests(ctx, tx, chainByRecipient, principalsOf(incoming, func(r *requestRow) string { return r.sender }), now)
		if err != nil {
			return 0, err
		}
		if len(before) > 0 {
			return 0, ErrHopLimit
		}
	}
	// The new request first: something follows what follows recipient.
	if len(outgoing) > 0 {
		after, err := chainRequests(ctx, tx, chainBySender, principalsOf(outgoing, func(r *requestRow) string { return r.recipient }), now)
		if err != nil {
			return 0, err
		}
		if len(after) > 0 {
			return 0, ErrHopLimit
		}
	}
	if len(incoming) > 0 {
		return MaxRequestHop, nil
	}
	return 1, nil
}

// Which end of a request chainRequests matches.
const (
	chainByRecipient = `recipient_principal = ANY($1)`
	chainBySender    = `sender_principal = ANY($1)`
)

// chainRequests reads the requests, in any project, that count in a chain and
// have one of principals at the end named by by: effectively open, and recorded
// under the authority revision their project has now.
func chainRequests(ctx context.Context, tx pgx.Tx, by string, principals []string, now time.Time) ([]requestRow, error) {
	// No request past its deadline is effectively open; leaving those out in
	// the statement keeps the read short while the admission lock is held.
	rows, err := queryRequests(ctx, tx, `WHERE `+by+` AND state = ANY($2) AND deadline > $3
		AND authority_revision = (SELECT authority_revision FROM collab_projects p WHERE p.id = collab_requests.project_id)`,
		principals, openRequestStates, now)
	if err != nil {
		return nil, err
	}
	return openRows(rows, now), nil
}

// principalsOf lists the distinct principals end names on rows.
func principalsOf(rows []requestRow, end func(*requestRow) string) []string {
	out := make([]string, len(rows))
	for i := range rows {
		out[i] = end(&rows[i])
	}
	slices.Sort(out)
	return slices.Compact(out)
}
