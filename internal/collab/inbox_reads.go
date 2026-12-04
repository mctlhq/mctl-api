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
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// RequestStatus reads one request for its sender or its recipient. While the
// request is open or completed it runs R, persists a definitive failure and
// then answers the authority-lost view. The sender gets the question back; the
// recipient receives it from Claim and StartRequest only.
func (s *Store) RequestStatus(ctx context.Context, requestID, caller string) (Request, error) {
	var out Request
	err := s.onRequest(ctx, requestID, caller, partyEither, fenceBounded, func(ctx context.Context, tx pgx.Tx, p *Project, r *requestRow, now time.Time) error {
		out = Request{}
		var ev AccessEvidence
		if isOpenState(r.state) || r.state == RequestStateCompleted {
			var err error
			if ev, _, err = s.holdAuthority(ctx, tx, p, r, caller, now); err != nil {
				return err
			}
		}
		if r.state == RequestStateAuthorityLost {
			out = r.authorityLostView()
			return nil
		}
		out = r.view(now)
		out.Evidence = ev
		if caller == r.sender {
			out.Question = deref(r.question)
		}
		return nil
	})
	if err != nil {
		return Request{}, err
	}
	return out, nil
}

// Inbox lists the open requests addressed to recipient, oldest first, as
// metadata only. It takes two passes: the first reads every project and runs R
// on every open request; only when all of that succeeded does the second record
// that the requests of the page were listed. Any failure fails the call: it
// never answers with a shorter or empty list instead.
//
// A project has its own fence, so a marking failure in one project leaves the
// marks already made in others. Each of those requests was read and listed by
// this call, and the caller is told that it failed.
func (s *Store) Inbox(ctx context.Context, recipient string) (RequestList, error) {
	if !validPrincipal(recipient) {
		return RequestList{}, ErrInvalid
	}
	projects, err := s.requestProjects(ctx, `recipient_principal = $1 AND state = ANY($2) AND deadline > $3`,
		recipient, openRequestStates, s.now())
	if err != nil {
		return RequestList{}, err
	}
	var items []Request
	for _, projectID := range projects {
		var found []Request
		err := s.withFence(ctx, projectID, fenceBounded, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
			found = nil
			rows, err := queryRequests(ctx, tx, `WHERE project_id = $1 AND recipient_principal = $2 AND state = ANY($3)`,
				p.ID, recipient, openRequestStates)
			if err != nil {
				return err
			}
			_, held, evidence, err := s.voidFailing(ctx, tx, p, openRows(rows, now), recipient, now)
			if err != nil {
				return err
			}
			for i := range held {
				item := held[i].view(now)
				item.Evidence = evidence[i]
				found = append(found, item)
			}
			return nil
		})
		if err != nil {
			return RequestList{}, err
		}
		items = append(items, found...)
	}
	slices.SortFunc(items, func(a, b Request) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.ID, b.ID))
	})
	out := RequestList{Items: items}
	if len(items) > MaxInboxPage {
		out.Items, out.Truncated = items[:MaxInboxPage], true
	}
	if err := s.markListed(ctx, recipient, out.Items); err != nil {
		return RequestList{}, err
	}
	return out, nil
}

// markListed records the first server-side listing of the items that are still
// open, and writes it into them. It says nothing about delivery.
func (s *Store) markListed(ctx context.Context, recipient string, items []Request) error {
	byProject := map[string][]string{}
	at := map[string]int{}
	for i := range items {
		byProject[items[i].ProjectID] = append(byProject[items[i].ProjectID], items[i].ID)
		at[items[i].ID] = i
	}
	projects := make([]string, 0, len(byProject))
	for id := range byProject {
		projects = append(projects, id)
	}
	slices.Sort(projects)
	for _, projectID := range projects {
		var marked []requestRow
		err := s.withFence(ctx, projectID, fenceBounded, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
			marked = nil
			if _, err := tx.Exec(ctx, `UPDATE collab_requests SET recipient_listed_at = $4
				WHERE project_id = $1 AND recipient_principal = $2 AND id = ANY($3) AND recipient_listed_at IS NULL
				AND state = ANY($5) AND deadline > $4`, p.ID, recipient, byProject[p.ID], now, openRequestStates); err != nil {
				return fmt.Errorf("collab: mark listed: %w", err)
			}
			var err error
			marked, err = queryRequests(ctx, tx, `WHERE project_id = $1 AND id = ANY($2)`, p.ID, byProject[p.ID])
			return err
		})
		if err != nil {
			return err
		}
		for i := range marked {
			items[at[marked[i].id]].RecipientListedAt = utcTime(marked[i].listedAt)
		}
	}
	return nil
}

// requestProjects lists the projects that have a request matching where.
func (s *Store) requestProjects(ctx context.Context, where string, args ...any) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT project_id FROM collab_requests WHERE `+where+` ORDER BY project_id`, args...)
	if err != nil {
		return nil, fmt.Errorf("collab: request projects: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("collab: request projects: %w", err)
	}
	return ids, nil
}
