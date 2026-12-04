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

// requestRow is one stored request. The reply columns are read by the reply
// operations only.
type requestRow struct {
	id, projectID, sender, recipient string
	state                            string
	reason                           *string
	snapshot                         SnapshotRef
	askGrantID, queryGrantID         string
	revision                         int64
	hop                              int
	claimFence                       int64
	claimKey                         *string
	leaseExpiresAt                   *time.Time
	deadline                         time.Time
	question                         *string
	createdAt                        time.Time
	listedAt, claimedAt, startedAt   *time.Time
	endedAt                          *time.Time
	requestDigest                    string
}

// The columns scanRequest reads, around the question.
const (
	requestColsHead = `id, project_id, sender_principal, recipient_principal, state, reason,
	snapshot_id, snapshot_version, manifest_digest, ask_grant_id, query_grant_id, authority_revision,
	hop, claim_fence, claim_key, lease_expires_at, deadline, `
	requestColsTail = `, created_at, recipient_listed_at, claimed_at, started_at, ended_at, request_digest`

	// requestCols reads one request with its content, requestListCols a list of
	// them without: nothing that reads many releases any, and what a list holds
	// has no bound, so it does not travel under a lock.
	requestCols     = requestColsHead + `question` + requestColsTail
	requestListCols = requestColsHead + `NULL::text` + requestColsTail
)

func scanRequest(row pgx.Row) (requestRow, error) {
	var r requestRow
	err := row.Scan(&r.id, &r.projectID, &r.sender, &r.recipient, &r.state, &r.reason,
		&r.snapshot.SnapshotID, &r.snapshot.Version, &r.snapshot.ManifestDigest, &r.askGrantID, &r.queryGrantID, &r.revision,
		&r.hop, &r.claimFence, &r.claimKey, &r.leaseExpiresAt, &r.deadline, &r.question, &r.createdAt,
		&r.listedAt, &r.claimedAt, &r.startedAt, &r.endedAt, &r.requestDigest)
	return r, err
}

// requestQuerier is a transaction or the pool.
type requestQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// queryRequests reads all rows tail selects, without their content (see
// requestListCols). A read that fails part way is an error, never a shorter
// list.
func queryRequests(ctx context.Context, q requestQuerier, tail string, args ...any) ([]requestRow, error) {
	rows, err := q.Query(ctx, `SELECT `+requestListCols+` FROM collab_requests `+tail, args...)
	if err != nil {
		return nil, fmt.Errorf("collab: read requests: %w", err)
	}
	defer rows.Close()
	var out []requestRow
	for rows.Next() {
		r, err := scanRequest(rows)
		if err != nil {
			return nil, fmt.Errorf("collab: scan request: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("collab: read requests: %w", err)
	}
	return out, nil
}

func (r *requestRow) effective(now time.Time) string {
	return effectiveState(r.state, r.claimFence, r.leaseExpiresAt, r.deadline, now)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// view is the metadata of a request at now. It carries no content; a caller
// that releases the question adds it.
func (r *requestRow) view(now time.Time) Request {
	return Request{
		ID: r.id, ProjectID: r.projectID, SenderPrincipal: r.sender, RecipientPrincipal: r.recipient,
		State: r.state, EffectiveState: r.effective(now), Reason: deref(r.reason),
		Snapshot: r.snapshot, Hop: r.hop, ClaimFence: r.claimFence,
		CreatedAt: r.createdAt.UTC(), Deadline: r.deadline.UTC(),
		RecipientListedAt: utcTime(r.listedAt), ClaimedAt: utcTime(r.claimedAt), StartedAt: utcTime(r.startedAt),
		LeaseExpiresAt: utcTime(r.leaseExpiresAt), EndedAt: utcTime(r.endedAt),
	}
}

// authorityLostView is all that is told about a request that lost its
// authority: which one it was and that it is over.
func (r *requestRow) authorityLostView() Request {
	return Request{
		ID: r.id, ProjectID: r.projectID, SenderPrincipal: r.sender, RecipientPrincipal: r.recipient,
		State: RequestStateAuthorityLost, EffectiveState: RequestStateAuthorityLost,
		CreatedAt: r.createdAt.UTC(), Deadline: r.deadline.UTC(), EndedAt: utcTime(r.endedAt),
	}
}

// requestParty is who may run an operation on a request.
type requestParty int

const (
	partySender requestParty = iota + 1
	partyRecipient
	partyEither
)

func (w requestParty) includes(caller, sender, recipient string) bool {
	return (w != partyRecipient && caller == sender) || (w != partySender && caller == recipient)
}

// onRequest runs fn in a fence of the request's project, on the row read after
// the lock. A malformed id, an unknown id and a caller that is not the party
// are the same ErrRequestNotFound, answered before any fence. The project and
// the parties of a request never change, so they are read ahead of the lock.
func (s *Store) onRequest(ctx context.Context, requestID, caller string, party requestParty, class fenceClass,
	fn func(ctx context.Context, tx pgx.Tx, p *Project, r *requestRow, now time.Time) error) error {
	if !validPrincipal(caller) {
		return ErrInvalid
	}
	if !creqRe.MatchString(requestID) {
		return ErrRequestNotFound
	}
	var projectID string
	find := func(ctx context.Context) (err error) {
		projectID, err = s.requestProject(ctx, requestID, caller, party)
		return err
	}
	// A bounded call looks the project up under a slot. A de-escalation takes
	// none, here as in its fence.
	wait := fenceSlotWait
	var err error
	if class == fenceDeescalate {
		lctx, cancel := context.WithTimeout(ctx, s.timeout)
		defer cancel()
		err = find(lctx)
	} else {
		err = s.boundedLookup(ctx, &wait, find)
	}
	if err != nil {
		return err
	}
	return s.fenced(ctx, projectID, class, wait, nil, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
		r, err := scanRequest(tx.QueryRow(ctx, `SELECT `+requestCols+` FROM collab_requests
			WHERE id = $1 AND project_id = $2`, requestID, p.ID))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrRequestNotFound
		}
		if err != nil {
			return fmt.Errorf("collab: read request: %w", err)
		}
		return fn(ctx, tx, p, &r, now)
	})
}

func (s *Store) requestProject(ctx context.Context, requestID, caller string, party requestParty) (string, error) {
	var projectID, sender, recipient string
	err := s.pool.QueryRow(ctx, `SELECT project_id, sender_principal, recipient_principal
		FROM collab_requests WHERE id = $1`, requestID).Scan(&projectID, &sender, &recipient)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrRequestNotFound
	}
	if err != nil {
		return "", fmt.Errorf("collab: find request: %w", err)
	}
	if !party.includes(caller, sender, recipient) {
		return "", ErrRequestNotFound
	}
	return projectID, nil
}

// updateRequest applies set to the row as read. The project lock already
// excludes other writers; the state and fence predicates keep the change a
// compare-and-set all the same. Placeholders of set start at $4.
func updateRequest(ctx context.Context, tx pgx.Tx, r *requestRow, set string, args ...any) (requestRow, error) {
	out, err := scanRequest(tx.QueryRow(ctx, `UPDATE collab_requests SET `+set+`
		WHERE id = $1 AND state = $2 AND claim_fence = $3 RETURNING `+requestCols,
		append([]any{r.id, r.state, r.claimFence}, args...)...))
	if errors.Is(err, pgx.ErrNoRows) {
		return requestRow{}, errors.New("collab: request changed under the project lock")
	}
	if err != nil {
		return requestRow{}, fmt.Errorf("collab: update request: %w", err)
	}
	return out, nil
}
