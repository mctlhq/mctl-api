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
// then answers the authority-lost view. The sender gets the question back, and
// the approved reply of a completed request if it still matches its digest; the
// recipient receives the question from Claim, StartRequest and the reply preview
// only. Content is released only if its time bounds still hold after the commit
// (releaseStands).
func (s *Store) RequestStatus(ctx context.Context, requestID, caller string) (Request, error) {
	var out Request
	var until time.Time
	err := s.onRequest(ctx, requestID, caller, partyEither, fenceBounded, func(ctx context.Context, tx pgx.Tx, p *Project, r *requestRow, now time.Time) error {
		out, until = Request{}, time.Time{}
		live := isOpenState(r.state) || r.state == RequestStateCompleted
		var ev AccessEvidence
		if live {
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
		if caller != r.sender || !live {
			return nil
		}
		question, err := r.storedQuestion(now)
		if err != nil {
			return err
		}
		out.Question = question
		// A draft is not released before it is approved.
		if r.state == RequestStateCompleted {
			reply, err := readReply(ctx, tx, r, now)
			if err != nil {
				return err
			}
			if reply != nil {
				out.Reply, out.ReplyDigest = reply, reply.Digest
			}
		}
		if out.Question == "" && out.Reply == nil {
			return nil
		}
		until, err = s.snapshotAhead(ctx, tx, p, r.sender, r.snapshot)
		return err
	})
	if err != nil {
		return Request{}, err
	}
	if out.Reply != nil {
		if err := replyMatches(out, *out.Reply); err != nil {
			return Request{}, err
		}
	}
	if out.Question != "" || out.Reply != nil {
		if err := s.releaseStands(out.Evidence, until); err != nil {
			return Request{}, err
		}
	}
	return out, nil
}

// Inbox lists the open requests addressed to recipient, oldest first, as
// metadata only. It takes two passes: the first reads every project and runs R
// on every open request; only when all of that succeeded does the second decide
// the requests of the page again and record that they were listed. Any failure
// fails the call: it never answers with a shorter or empty list instead.
//
// The page is chosen and cut by the first pass. A request that the second finds
// over or without authority leaves it, and nothing takes its place.
//
// A project has its own fence, so the second pass is not atomic. A failure of
// it in one project, whether R cannot be decided there or the mark fails,
// leaves the marks already committed for the projects before it. R held for
// each of those requests in this call, but the call fails and returns nothing:
// such a mark records a server-side listing the recipient did not receive.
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
			held, evidence, err := s.voidFailing(ctx, tx, p, openRows(rows, now), recipient, now)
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
	if out.Items, err = s.markListed(ctx, recipient, out.Items); err != nil {
		return RequestList{}, err
	}
	return out, nil
}

// markListed records the first server-side listing of the items of a page and
// returns them, in the order given, as they are then. It says nothing about
// delivery.
//
// Marking changes state under a fence of its own, so it decides again after the
// lock: R runs on the rows still effectively open, definitive failures are
// persisted, and only a request that holds is marked and returned.
func (s *Store) markListed(ctx context.Context, recipient string, items []Request) ([]Request, error) {
	byProject := map[string][]string{}
	for i := range items {
		byProject[items[i].ProjectID] = append(byProject[items[i].ProjectID], items[i].ID)
	}
	projects := make([]string, 0, len(byProject))
	for id := range byProject {
		projects = append(projects, id)
	}
	slices.Sort(projects)
	current := map[string]Request{}
	for _, projectID := range projects {
		var found []Request
		err := s.withFence(ctx, projectID, fenceBounded, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
			found = nil
			rows, err := queryRequests(ctx, tx, `WHERE project_id = $1 AND recipient_principal = $2 AND id = ANY($3)`,
				p.ID, recipient, byProject[p.ID])
			if err != nil {
				return err
			}
			held, evidence, err := s.voidFailing(ctx, tx, p, openRows(rows, now), recipient, now)
			if err != nil {
				return err
			}
			ids := make([]string, len(held))
			byID := map[string]AccessEvidence{}
			for i := range held {
				ids[i], byID[held[i].id] = held[i].id, evidence[i]
			}
			if _, err := tx.Exec(ctx, `UPDATE collab_requests SET recipient_listed_at = $3
				WHERE project_id = $1 AND id = ANY($2) AND recipient_listed_at IS NULL`, p.ID, ids, now); err != nil {
				return fmt.Errorf("collab: mark listed: %w", err)
			}
			// Read back, so the answer carries the stored listing time.
			marked, err := queryRequests(ctx, tx, `WHERE project_id = $1 AND id = ANY($2)`, p.ID, ids)
			if err != nil {
				return err
			}
			for i := range marked {
				item := marked[i].view(now)
				item.Evidence = byID[marked[i].id]
				found = append(found, item)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		for i := range found {
			current[found[i].ID] = found[i]
		}
	}
	var out []Request
	for i := range items {
		if item, ok := current[items[i].ID]; ok {
			out = append(out, item)
		}
	}
	return out, nil
}

// requestProjects lists the projects that have a request matching where.
func (s *Store) requestProjects(ctx context.Context, where string, args ...any) ([]string, error) {
	var ids []string
	wait := fenceSlotWait
	err := s.boundedLookup(ctx, &wait, func(ctx context.Context) error {
		rows, err := s.pool.Query(ctx, `SELECT DISTINCT project_id FROM collab_requests WHERE `+where+` ORDER BY project_id`, args...)
		if err != nil {
			return fmt.Errorf("collab: request projects: %w", err)
		}
		if ids, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return fmt.Errorf("collab: request projects: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ids, nil
}
