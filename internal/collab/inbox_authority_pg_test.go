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
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// authorityLosses are the definitive failures of R. Each takes one thing away
// and leaves the rest in place.
func authorityLosses() map[string]func(e *inboxEnv, p Project, sender string, query, ask Grant) {
	ctx := context.Background()
	revoke := func(e *inboxEnv, p Project, g Grant) {
		if _, _, err := e.s.RevokeGrant(ctx, g.ID, p.OwnerPrincipal, false); err != nil {
			e.t.Fatal(err)
		}
	}
	// An expired grant raises no revision, and neither does the grant that
	// replaces it.
	short := func(e *inboxEnv, g Grant) {
		e.exec(`UPDATE collab_grants SET expires_at = $2 WHERE id = $1`, g.ID, e.clock())
	}
	return map[string]func(*inboxEnv, Project, string, Grant, Grant){
		"ask grant revoked":   func(e *inboxEnv, p Project, _ string, _, ask Grant) { revoke(e, p, ask) },
		"query grant revoked": func(e *inboxEnv, p Project, _ string, query, _ Grant) { revoke(e, p, query) },
		"ask grant expired":   func(e *inboxEnv, _ Project, _ string, _, ask Grant) { short(e, ask) },
		"query grant expired": func(e *inboxEnv, _ Project, _ string, query, _ Grant) { short(e, query) },
		"ask grant replaced": func(e *inboxEnv, p Project, sender string, _, ask Grant) {
			short(e, ask)
			e.grantOp(p, sender, OperationAsk, time.Hour)
		},
		"query grant replaced": func(e *inboxEnv, p Project, sender string, query, _ Grant) {
			short(e, query)
			e.grantOp(p, sender, OperationQuery, time.Hour)
		},
		"revision raised by an unrelated member": func(e *inboxEnv, p Project, _ string, _, _ Grant) {
			if _, err := e.s.RemoveMember(ctx, p.ID, e.member(p), p.OwnerPrincipal); err != nil {
				e.t.Fatal(err)
			}
		},
		"sender removed": func(e *inboxEnv, p Project, sender string, _, _ Grant) {
			if _, err := e.s.RemoveMember(ctx, p.ID, sender, p.OwnerPrincipal); err != nil {
				e.t.Fatal(err)
			}
		},
		"project archived": func(e *inboxEnv, p Project, _ string, _, _ Grant) {
			if _, err := e.s.ArchiveProject(ctx, p.ID, p.OwnerPrincipal); err != nil {
				e.t.Fatal(err)
			}
		},
		"owner role lost": func(e *inboxEnv, _ Project, _ string, _, _ Grant) { e.roles.set([][]string{{"viewer"}}, nil) },
		"recipient is not the owner": func(e *inboxEnv, p Project, _ string, _, _ Grant) {
			// The owner of a project never changes; the record is bent instead.
			e.exec(`UPDATE collab_projects SET owner_principal = $2 WHERE id = $1`, p.ID, e.prn())
		},
		"snapshot superseded": func(e *inboxEnv, p Project, _ string, _, _ Grant) { e.gate.publish(p.ID) },
		"snapshot gone":       func(e *inboxEnv, p Project, _ string, _, _ Grant) { e.gate.unpublish(p.ID) },
	}
}

func TestPGDefinitiveLossVoids(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	calls := []string{"status by sender", "status by recipient", "claim", "start", "stage", "preview", "approve",
		"status of a completed one", "preview of a completed one", "preview of an expired draft"}
	for loss, apply := range authorityLosses() {
		for _, call := range calls {
			// The recipient binding is the one loss that moves the recipient.
			name := loss + " / " + call
			e.roles.set([][]string{{"owner"}}, nil)
			p := e.shared(e.prn())
			b := e.member(p)
			query, ask := e.allow(p, b)
			r := e.ask(p, b)
			var reply ReplyInput
			var digest string
			switch call {
			case "start":
				r = e.claim(r)
			case "stage":
				r = e.start(e.claim(r))
				reply = e.sentinelReply(r)
			case "preview", "approve":
				e.seedReply(r.ID, RequestStateAwaitingApproval)
				digest = *e.replyDigest(r.ID)
			case "status of a completed one", "preview of a completed one":
				e.seedReply(r.ID, RequestStateCompleted)
			case "preview of an expired draft":
				e.seedReply(r.ID, RequestStateAwaitingApproval)
				e.exec(`UPDATE collab_requests SET deadline = $2 WHERE id = $1`, r.ID, e.clock())
			}
			apply(e, p, b, query, ask)
			var got Request
			var err error
			switch call {
			case "status by sender":
				got, err = e.s.RequestStatus(ctx, r.ID, b)
			case "status by recipient":
				got, err = e.s.RequestStatus(ctx, r.ID, p.OwnerPrincipal)
			case "claim":
				got, err = e.s.Claim(ctx, ClaimInput{RequestID: r.ID, Recipient: p.OwnerPrincipal, IdempotencyKey: key()})
			case "start":
				got, err = e.s.StartRequest(ctx, r.ID, p.OwnerPrincipal, r.ClaimFence)
			case "stage":
				got, err = e.s.StageReply(ctx, reply)
			case "approve":
				got, err = e.s.ApproveReply(ctx, r.ID, p.OwnerPrincipal, digest)
			case "status of a completed one":
				got, err = e.s.RequestStatus(ctx, r.ID, b)
			case "preview", "preview of a completed one", "preview of an expired draft":
				var preview ReplyPreview
				preview, err = e.s.GetReplyPreviewFor(ctx, r.ID, p.OwnerPrincipal)
				if !preview.AuthorityLost || preview.Cited != nil || preview.Project.Title != "" {
					t.Fatalf("%s: %+v", name, preview)
				}
				got = preview.Request
			}
			if call == "claim" || call == "start" || call == "stage" || call == "approve" {
				if !errors.Is(err, ErrAuthorityLost) || got != (Request{}) {
					t.Fatalf("%s: %+v %v", name, got, err)
				}
			} else if err != nil || got.State != RequestStateAuthorityLost || got.EffectiveState != RequestStateAuthorityLost ||
				got.Question != "" || got.Reply != nil || got.ReplyDigest != "" || got.Snapshot != (SnapshotRef{}) {
				t.Fatalf("%s: %+v %v", name, got, err)
			}
			e.wantLost(r.ID)
		}
	}
}

// Completed and derived-terminal rows that still hold content are voided too.
func TestPGLossVoidsCompletedAndLapsedRequests(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	for name, prepare := range map[string]func(r Request){
		"completed": func(r Request) { e.seedReply(r.ID, RequestStateCompleted) },
		"outcome unknown": func(r Request) {
			e.start(e.claim(r))
			e.advance(RequestRunningLease)
		},
		"unavailable": func(Request) { e.advance(DefaultRequestDeadline) },
	} {
		p, b := e.pair()
		r := e.ask(p, b)
		prepare(r)
		e.gate.publish(p.ID)
		if name == "completed" {
			got, err := e.s.RequestStatus(ctx, r.ID, b)
			if err != nil || got.State != RequestStateAuthorityLost || got.Question != "" || got.Reply != nil {
				t.Fatalf("%s: %+v %v", name, got, err)
			}
		} else {
			_, err := e.s.StartRequest(ctx, r.ID, p.OwnerPrincipal, 1)
			if !errors.Is(err, ErrAuthorityLost) {
				t.Fatalf("%s: %v", name, err)
			}
		}
		e.wantLost(r.ID)
		_, err := e.s.StartRequest(ctx, r.ID, p.OwnerPrincipal, 1)
		wantErr(t, err, ErrRequestClosed)
	}
}

// A completed request still holds content, so a recipient step that finds its
// authority lost persists that instead of only answering that it is closed.
func TestPGStepOnCompletedRequestRunsR(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	for name, step := range map[string]func(r Request) (Request, error){
		"claim": func(r Request) (Request, error) {
			return e.s.Claim(ctx, ClaimInput{RequestID: r.ID, Recipient: r.RecipientPrincipal, IdempotencyKey: key()})
		},
		"start": func(r Request) (Request, error) {
			return e.s.StartRequest(ctx, r.ID, r.RecipientPrincipal, 1)
		},
	} {
		p, b := e.pair()
		r := e.ask(p, b)
		e.seedReply(r.ID, RequestStateCompleted)
		e.gate.publish(p.ID)
		got, err := step(r)
		if !errors.Is(err, ErrAuthorityLost) || got != (Request{}) {
			t.Fatalf("%s: %+v %v", name, got, err)
		}
		e.wantLost(r.ID)
	}
}

func TestPGLostAuthorityIsNeverRevived(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	r := e.ask(p, b)
	e.roles.set([][]string{{"viewer"}}, nil)
	_, err := e.s.Claim(ctx, ClaimInput{RequestID: r.ID, Recipient: p.OwnerPrincipal, IdempotencyKey: key()})
	wantErr(t, err, ErrAuthorityLost)
	e.roles.set([][]string{{"owner"}}, nil)
	got, err := e.s.RequestStatus(ctx, r.ID, b)
	if err != nil || got.State != RequestStateAuthorityLost || got.Question != "" {
		t.Fatalf("after the role came back: %+v %v", got, err)
	}
	_, err = e.s.Claim(ctx, ClaimInput{RequestID: r.ID, Recipient: p.OwnerPrincipal, IdempotencyKey: key()})
	wantErr(t, err, ErrRequestClosed)
	e.wantLost(r.ID)
}

// What cannot be read is neither held nor lost: the call fails and nothing
// changes.
func TestPGUnobservedAuthorityChangesNothing(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	in := askInput(p, b)
	r, err := e.s.Ask(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	claimed := e.claim(e.ask(p, b))
	boom := errors.New("snapshot read broke")
	for name, c := range map[string]struct {
		set  func()
		want error
	}{
		"snapshot unavailable": {func() { e.gate.fail(ErrSnapshotUnavailable) }, ErrSnapshotUnavailable},
		"snapshot read error":  {func() { e.gate.fail(boom) }, boom},
		"default gate":         {func() { e.s.SetSnapshotGate(nil) }, ErrSnapshotUnavailable},
		"role unreadable":      {func() { e.roles.set(nil, errors.New("unreadable")) }, ErrOwnerRoleUnavailable},
	} {
		c.set()
		before := e.dump()
		for call, run := range map[string]func() error{
			"replay": func() error { _, err := e.s.Ask(ctx, in); return err },
			"status": func() error { _, err := e.s.RequestStatus(ctx, r.ID, b); return err },
			"inbox": func() error {
				list, err := e.s.Inbox(ctx, p.OwnerPrincipal)
				if len(list.Items) != 0 || list.Truncated {
					t.Errorf("%s: a failed inbox listed %+v", name, list)
				}
				return err
			},
			"claim": func() error {
				_, err := e.s.Claim(ctx, ClaimInput{RequestID: r.ID, Recipient: p.OwnerPrincipal, IdempotencyKey: key()})
				return err
			},
			"start": func() error {
				_, err := e.s.StartRequest(ctx, claimed.ID, p.OwnerPrincipal, claimed.ClaimFence)
				return err
			},
			"purge": func() error {
				n, err := e.s.PurgeRequestContent(ctx)
				if n != 0 {
					t.Errorf("%s: purge deleted %d", name, n)
				}
				return err
			},
		} {
			if err := run(); !errors.Is(err, c.want) {
				t.Errorf("%s / %s: %v", name, call, err)
			}
		}
		if got := e.dump(); got != before {
			t.Fatalf("%s changed something:\n%s\n%s", name, before, got)
		}
		e.gate.fail(nil)
		e.s.SetSnapshotGate(e.gate)
		e.roles.set([][]string{{"owner"}}, nil)
	}
	// A new ask runs R on the open ones: if that cannot be decided, it fails.
	q := e.shared(e.prn())
	e.join(q, b)
	e.allow(q, b)
	e.ask(q, b)
	e.gate.failProject(q.ID, boom)
	before := e.dump()
	_, err = e.s.Ask(ctx, askInput(q, b))
	wantErr(t, err, boom)
	if e.dump() != before {
		t.Fatal("a failed ask changed something")
	}
}

func TestPGHops(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	a, b, c := e.prn(), e.prn(), e.prn()
	// ofB is owned by B with A as sender, and so on round the circle.
	ofB, ofC, ofA := e.shared(b), e.shared(c), e.shared(a)
	for _, m := range []struct {
		p      Project
		sender string
	}{{ofB, a}, {ofC, b}, {ofA, c}} {
		e.join(m.p, m.sender)
		e.allow(m.p, m.sender)
	}
	ab := e.ask(ofB, a)
	bc := e.ask(ofC, b)
	if ab.Hop != 1 || bc.Hop != 2 {
		t.Fatalf("hops %d %d", ab.Hop, bc.Hop)
	}
	before := e.dump()
	_, err := e.s.Ask(ctx, askInput(ofA, c))
	wantErr(t, err, ErrHopLimit)
	if e.dump() != before {
		t.Fatal("a refused ask changed something")
	}
	// A claimed incoming request still counts.
	claimed := e.claim(bc)
	_, err = e.s.Ask(ctx, askInput(ofA, c))
	wantErr(t, err, ErrHopLimit)
	// Refusing the incoming request clears it.
	if _, err := e.s.RefuseRequest(ctx, claimed.ID, c, RefusalDeclined); err != nil {
		t.Fatal(err)
	}
	ca := e.ask(ofA, c)
	if ca.Hop != 1 {
		t.Fatalf("hop %d", ca.Hop)
	}
	if _, err := e.s.CancelRequest(ctx, ca.ID, c); err != nil {
		t.Fatal(err)
	}
	// One past its deadline does not count either.
	bc2 := e.ask(ofC, b)
	if bc2.Hop != 2 {
		t.Fatalf("hop %d", bc2.Hop)
	}
	e.advance(DefaultRequestDeadline)
	got := e.ask(ofA, c)
	if got.Hop != 1 {
		t.Fatalf("after the incoming expired: hop %d", got.Hop)
	}
	if _, err := e.s.CancelRequest(ctx, got.ID, c); err != nil {
		t.Fatal(err)
	}
	// Nor one whose project has moved to another revision.
	e.ask(ofB, a)
	e.ask(ofC, b)
	if _, err := e.s.RemoveMember(ctx, ofC.ID, e.member(ofC), c); err != nil {
		t.Fatal(err)
	}
	if got := e.ask(ofA, c); got.Hop != 1 {
		t.Fatalf("after the incoming lost its revision: hop %d", got.Hop)
	}
}

// Two principals asking each other at once serialize.
func TestPGConcurrentMutualAsks(t *testing.T) {
	e := newInbox(t)
	other := e.replica(true)
	for i := range 2 {
		a, b := e.prn(), e.prn()
		ofA, ofB := e.shared(a), e.shared(b)
		e.join(ofB, a)
		e.allow(ofB, a)
		e.join(ofA, b)
		e.allow(ofA, b)
		inputs := []AskInput{askInput(ofB, a), askInput(ofA, b)}
		if i == 1 {
			slices.Reverse(inputs)
		}
		first, second, firstErr, secondErr := e.raceAsks(other, inputs[0], inputs[1])
		if firstErr != nil || secondErr != nil {
			t.Fatalf("order %d: %v, %v", i, firstErr, secondErr)
		}
		if first.Hop != 1 || second.Hop != 2 {
			t.Fatalf("order %d: hops %d %d", i, first.Hop, second.Hop)
		}
	}
}

func TestPGSenderQuotaAndVoidedRequests(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p := e.shared(e.owner)
	b, other := e.sender(p), e.sender(p)
	var open []Request
	for range MaxOpenRequestsPerSender {
		open = append(open, e.ask(p, b))
	}
	before := e.dump()
	_, err := e.s.Ask(ctx, askInput(p, b))
	wantErr(t, err, ErrLimitRequests)
	if e.dump() != before {
		t.Fatal("a refused ask changed something")
	}
	e.ask(p, other) // each sender has its own places
	// A claim keeps its place; an expired request gives it up.
	e.claim(open[0])
	_, err = e.s.Ask(ctx, askInput(p, b))
	wantErr(t, err, ErrLimitRequests)
	e.advance(DefaultRequestDeadline)
	open = open[:0]
	for range MaxOpenRequestsPerSender {
		open = append(open, e.ask(p, b))
	}
	// An unrelated member leaves: the open requests are void, are found to be
	// at the next ask and stop counting. The voiding stays even when that ask
	// is refused.
	if _, err := e.s.RemoveMember(ctx, p.ID, e.member(p), e.owner); err != nil {
		t.Fatal(err)
	}
	bad := askInput(p, b)
	bad.Question = `token = "SENTINEL"`
	_, err = e.s.Ask(ctx, bad)
	wantErr(t, err, ErrProhibitedContent)
	for _, r := range open {
		e.wantLost(r.ID)
	}
	for range MaxOpenRequestsPerSender {
		e.ask(p, b)
	}
	// A superseded pin that no hook saw is found the same way.
	e.gate.publish(p.ID)
	e.ask(p, b)
}

func TestPGProjectQuota(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p := e.shared(e.owner)
	var senders []string
	for range 7 {
		senders = append(senders, e.sender(p))
	}
	for i := range MaxOpenRequestsPerProject {
		e.ask(p, senders[i/MaxOpenRequestsPerSender])
	}
	last := senders[6]
	_, err := e.s.Ask(ctx, askInput(p, last))
	wantErr(t, err, ErrLimitRequests)
	// Requests of an earlier revision hold no place, seen or not.
	if _, err := e.s.RemoveMember(ctx, p.ID, e.member(p), e.owner); err != nil {
		t.Fatal(err)
	}
	// Give them to senders who never ask again, so that no ask voids them.
	e.exec(`UPDATE collab_requests SET sender_principal = 'gone_' || id`)
	e.ask(p, last)
	for i := range MaxOpenRequestsPerProject - 1 {
		e.ask(p, senders[i/MaxOpenRequestsPerSender])
	}
	_, err = e.s.Ask(ctx, askInput(p, last))
	wantErr(t, err, ErrLimitRequests)
	e.advance(DefaultRequestDeadline) // nor do expired ones
	e.ask(p, last)
}

func TestPGAskRateLimit(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p := e.shared(e.owner)
	b := e.sender(p)
	var first AskInput
	for i := range MaxAsksPerSenderPerDay {
		in := askInput(p, b)
		r, err := e.s.Ask(ctx, in)
		if err != nil {
			t.Fatalf("ask %d: %v", i, err)
		}
		if i == 0 {
			first = in
		}
		if _, err := e.s.CancelRequest(ctx, r.ID, b); err != nil {
			t.Fatal(err)
		}
	}
	before := e.dump()
	_, err := e.s.Ask(ctx, askInput(p, b))
	wantErr(t, err, ErrLimitRequests)
	if got, err := e.s.Ask(ctx, first); err != nil || !got.Replayed {
		t.Fatalf("a replay is not a new ask: %+v %v", got, err)
	}
	if e.dump() != before {
		t.Fatal("a refused ask changed something")
	}
	e.ask(p, e.sender(p))
	e.advance(24*time.Hour - time.Second)
	_, err = e.s.Ask(ctx, askInput(p, b))
	wantErr(t, err, ErrLimitRequests)
	e.advance(time.Second)
	e.ask(p, b)
}

// A voided request was asked: it counts against the daily limit, or asking and
// losing authority in turn would go around it.
func TestPGAskRateLimitCountsVoidedRequests(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	for range MaxAsksPerSenderPerDay {
		e.gate.publish(p.ID) // voids the previous one at this ask
		e.ask(p, b)
	}
	e.gate.publish(p.ID)
	_, err := e.s.Ask(ctx, askInput(p, b))
	wantErr(t, err, ErrLimitRequests)
	var lost int
	if err := e.s.pool.QueryRow(ctx, `SELECT count(*) FROM collab_requests WHERE state = $1`, RequestStateAuthorityLost).Scan(&lost); err != nil {
		t.Fatal(err)
	}
	if lost != MaxAsksPerSenderPerDay {
		t.Fatalf("voided %d", lost)
	}
}

// clone copies one request n times, to fill a page without breaking quotas.
func (e *inboxEnv) clone(id string, n int) []string {
	e.t.Helper()
	ids := make([]string, n)
	for i := range ids {
		var err error
		if ids[i], err = newID(requestPrefix, e.clock().Add(time.Duration(i+1)*time.Millisecond)); err != nil {
			e.t.Fatal(err)
		}
		e.exec(`INSERT INTO collab_requests
			SELECT (json_populate_record(r, json_build_object('id', $2::text, 'idempotency_key', $2::text,
				'created_at', r.created_at + make_interval(secs => $3)))).*
			FROM collab_requests r WHERE id = $1`, id, ids[i], i+1)
	}
	return ids
}

func TestPGInbox(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, q := e.shared(e.owner), e.shared(e.owner)
	b, c := e.sender(p), e.sender(q)
	first := e.ask(p, b)
	e.advance(time.Second)
	second := e.claim(e.ask(q, c))
	e.advance(time.Second)
	cancelled := e.ask(p, b)
	if _, err := e.s.CancelRequest(ctx, cancelled.ID, b); err != nil {
		t.Fatal(err)
	}
	completed := e.ask(p, b)
	e.seedReply(completed.ID, RequestStateCompleted)
	in := askInput(q, c)
	in.Deadline = MinRequestDeadline
	expired, err := e.s.Ask(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	lapsed := e.start(e.claim(e.ask(q, c)))
	e.exec(`UPDATE collab_requests SET lease_expires_at = $2 WHERE id = $1`, lapsed.ID, e.clock())
	e.advance(MinRequestDeadline)
	e.exec(`UPDATE collab_requests SET lease_expires_at = $2 WHERE id = $1`, second.ID, e.clock().Add(time.Minute))
	// Addressed to someone else.
	other, otherSender := e.pair()
	e.ask(other, otherSender)

	status, err := e.s.RequestStatus(ctx, first.ID, b)
	if err != nil || status.RecipientListedAt != nil {
		t.Fatalf("before any listing: %+v %v", status, err)
	}
	listed := e.clock()
	list, err := e.s.Inbox(ctx, e.owner)
	if err != nil || list.Truncated || len(list.Items) != 2 || list.Items[0].ID != first.ID || list.Items[1].ID != second.ID {
		t.Fatalf("inbox: %+v %v", list, err)
	}
	for _, it := range list.Items {
		if it.Question != "" || it.Reply != nil || it.ReplyDigest != "" || it.RecipientListedAt == nil || !it.RecipientListedAt.Equal(listed) ||
			it.Evidence.GrantID == "" || it.Snapshot.SnapshotID == "" {
			t.Fatalf("item: %+v", it)
		}
	}
	for _, id := range []string{cancelled.ID, completed.ID, expired.ID, lapsed.ID} {
		if e.row(id).listedAt != nil {
			t.Errorf("%s was marked", id)
		}
	}
	// The first listing is kept.
	e.advance(time.Minute)
	e.exec(`UPDATE collab_requests SET lease_expires_at = $2 WHERE id = $1`, second.ID, e.clock().Add(time.Minute))
	list, err = e.s.Inbox(ctx, e.owner)
	if err != nil || len(list.Items) != 2 || !list.Items[0].RecipientListedAt.Equal(listed) {
		t.Fatalf("again: %+v %v", list, err)
	}
	status, err = e.s.RequestStatus(ctx, first.ID, b)
	if err != nil || status.RecipientListedAt == nil || !status.RecipientListedAt.Equal(listed) {
		t.Fatalf("sender sees the listing: %+v %v", status, err)
	}
	// A request that lost its authority is voided and not listed.
	e.gate.publish(p.ID)
	list, err = e.s.Inbox(ctx, e.owner)
	if err != nil || len(list.Items) != 1 || list.Items[0].ID != second.ID {
		t.Fatalf("after a loss: %+v %v", list, err)
	}
	e.wantLost(first.ID)
	if list, err := e.s.Inbox(ctx, b); err != nil || len(list.Items) != 0 {
		t.Fatalf("a sender's inbox: %+v %v", list, err)
	}
	_, err = e.s.Inbox(ctx, "nobody")
	wantErr(t, err, ErrInvalid)
}

func TestPGInboxPage(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	// Two older requests that must not take a place: one that is over by its
	// lapsed lease and one that has lost its authority.
	over := e.start(e.claim(e.ask(p, b)))
	e.exec(`UPDATE collab_requests SET lease_expires_at = $2 WHERE id = $1`, over.ID, e.clock())
	q := e.shared(p.OwnerPrincipal)
	lost := e.ask(q, e.sender(q))
	e.gate.publish(q.ID)
	e.advance(time.Second)
	r := e.ask(p, b)
	ids := append([]string{r.ID}, e.clone(r.ID, MaxInboxPage-1)...)
	list, err := e.s.Inbox(ctx, p.OwnerPrincipal)
	if err != nil || len(list.Items) != MaxInboxPage || list.Truncated {
		t.Fatalf("a full page: %d %v %v", len(list.Items), list.Truncated, err)
	}
	e.wantLost(lost.ID)
	extra := e.clone(ids[len(ids)-1], 2)
	e.exec(`UPDATE collab_requests SET recipient_listed_at = NULL`)
	list, err = e.s.Inbox(ctx, p.OwnerPrincipal)
	if err != nil || len(list.Items) != MaxInboxPage || !list.Truncated {
		t.Fatalf("an overfull page: %d %v %v", len(list.Items), list.Truncated, err)
	}
	for i, it := range list.Items {
		if it.ID != ids[i] {
			t.Fatalf("item %d is %s, want %s", i, it.ID, ids[i])
		}
	}
	for _, id := range extra {
		if e.row(id).listedAt != nil {
			t.Errorf("%s was marked although not listed", id)
		}
	}
}

func TestPGInboxFailsAsAWhole(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, q := e.shared(e.owner), e.shared(e.owner)
	if q.ID < p.ID {
		p, q = q, p
	}
	rp, rq := e.ask(p, e.sender(p)), e.ask(q, e.sender(q))
	unmarked := func(when string) {
		t.Helper()
		for _, id := range []string{rp.ID, rq.ID} {
			if e.row(id).listedAt != nil {
				t.Fatalf("%s: %s was marked", when, id)
			}
		}
	}
	// The second project cannot be read.
	boom := errors.New("read broke")
	e.gate.failProject(q.ID, boom)
	list, err := e.s.Inbox(ctx, e.owner)
	if !errors.Is(err, boom) || len(list.Items) != 0 || list.Truncated {
		t.Fatalf("failed read: %+v %v", list, err)
	}
	unmarked("failed read")
	e.gate.failProject(q.ID, nil)
	// Marking fails.
	e.exec(`CREATE FUNCTION refuse_mark() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'no marking'; END $$`)
	e.exec(`CREATE TRIGGER refuse_mark BEFORE UPDATE OF recipient_listed_at ON collab_requests
		FOR EACH ROW EXECUTE FUNCTION refuse_mark()`)
	list, err = e.s.Inbox(ctx, e.owner)
	if err == nil || len(list.Items) != 0 || list.Truncated {
		t.Fatalf("failed mark: %+v %v", list, err)
	}
	unmarked("failed mark")
}

// A project of the second pass has its own fence: when R cannot be decided for
// a later one, the call fails as a whole, and the marks the earlier ones
// committed stay although the recipient got nothing.
func TestPGInboxLaterProjectOfTheSecondPassFails(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, q := e.shared(e.owner), e.shared(e.owner)
	if q.ID < p.ID {
		p, q = q, p
	}
	rp, rq := e.ask(p, e.sender(p)), e.ask(q, e.sender(q))
	boom := errors.New("read broke")
	// Locks one and two are the first pass, three and four the second.
	locks := 0
	e.s.fenceHook = func(point string) {
		if point == fencePointLocked {
			if locks++; locks == 4 {
				e.gate.failProject(q.ID, boom)
			}
		}
	}
	listed := e.clock()
	list, err := e.s.Inbox(ctx, e.owner)
	e.s.fenceHook = nil
	if locks != 4 || !errors.Is(err, boom) || len(list.Items) != 0 || list.Truncated {
		t.Fatalf("after %d locks: %+v %v", locks, list, err)
	}
	if at := e.row(rp.ID).listedAt; at == nil || !at.Equal(listed) {
		t.Fatalf("the committed mark of the first project: %v", at)
	}
	if e.row(rq.ID).listedAt != nil || !e.hasContent(rp.ID) || !e.hasContent(rq.ID) || e.row(rq.ID).state != RequestStatePending {
		t.Fatalf("the failed project changed:\n%s", e.dump())
	}
	// The next call lists both and keeps the first mark.
	e.gate.failProject(q.ID, nil)
	e.advance(time.Minute)
	list, err = e.s.Inbox(ctx, e.owner)
	if err != nil || len(list.Items) != 2 || !e.row(rp.ID).listedAt.Equal(listed) || e.row(rq.ID).listedAt == nil {
		t.Fatalf("next call: %+v %v", list, err)
	}
}

// The second pass takes each project fence again, so it decides again: what was
// revoked, cancelled or lapsed since the first pass is neither listed nor
// marked, and what moved is listed as it is now.
func TestPGInboxDecidesAgainWhenMarking(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("read broke")
	type between struct {
		e     *inboxEnv
		other *Store // acts beside the listing
		p     Project
		ask   Grant
		r     Request // the request of p
	}
	for name, c := range map[string]struct {
		running bool
		change  func(between)
		listed  bool // the request of p stays on the page
		failure error
		check   func(t *testing.T, b between, got *Request)
	}{
		"revoked": {
			change: func(b between) {
				if _, _, err := b.other.RevokeGrant(ctx, b.ask.ID, b.p.OwnerPrincipal, false); err != nil {
					b.e.t.Error(err)
				}
			},
			check: func(_ *testing.T, b between, _ *Request) { b.e.wantLost(b.r.ID) },
		},
		"cancelled": {
			change: func(b between) {
				if _, err := b.other.CancelRequest(ctx, b.r.ID, b.r.SenderPrincipal); err != nil {
					b.e.t.Error(err)
				}
			},
		},
		"running lease lapsed": {
			running: true,
			change: func(b between) {
				b.e.exec(`UPDATE collab_requests SET lease_expires_at = $2 WHERE id = $1`, b.r.ID, b.e.clock())
			},
		},
		"claimed": {
			change: func(b between) {
				if _, err := b.other.Claim(ctx, ClaimInput{RequestID: b.r.ID, Recipient: b.p.OwnerPrincipal, IdempotencyKey: key()}); err != nil {
					b.e.t.Error(err)
				}
			},
			listed: true,
			check: func(t *testing.T, _ between, got *Request) {
				if got.State != RequestStateClaimed || got.EffectiveState != RequestStateClaimed || got.ClaimFence != 1 || got.Question != "" {
					t.Fatalf("listed as it was: %+v", got)
				}
			},
		},
		"unreadable": {
			change:  func(b between) { b.e.gate.failProject(b.p.ID, boom) },
			failure: boom,
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newInbox(t)
			p, q := e.shared(e.owner), e.shared(e.owner)
			if q.ID < p.ID {
				p, q = q, p
			}
			sender := e.member(p)
			_, askGrant := e.allow(p, sender)
			rp, rq := e.ask(p, sender), e.ask(q, e.sender(q))
			if c.running {
				rp = e.start(e.claim(rp))
			}
			b := between{e: e, other: e.replica(true), p: p, ask: askGrant, r: rp}
			// The second lock is the first pass over q: the first pass over p
			// has committed and the second has not begun.
			locks := 0
			e.s.fenceHook = func(point string) {
				if point == fencePointLocked {
					if locks++; locks == 2 {
						c.change(b)
					}
				}
			}
			list, err := e.s.Inbox(ctx, e.owner)
			e.s.fenceHook = nil
			if c.failure != nil {
				if !errors.Is(err, c.failure) || len(list.Items) != 0 || list.Truncated {
					t.Fatalf("%+v %v", list, err)
				}
				if e.row(rp.ID).listedAt != nil || e.row(rq.ID).listedAt != nil || !e.hasContent(rp.ID) {
					t.Fatalf("a failed second pass changed something:\n%s", e.dump())
				}
				return
			}
			want := []string{rq.ID}
			if c.listed {
				want = []string{rp.ID, rq.ID}
				slices.Sort(want)
			}
			var got []string
			var ofP *Request
			for i := range list.Items {
				got = append(got, list.Items[i].ID)
				if list.Items[i].RecipientListedAt == nil || list.Items[i].Evidence.GrantID == "" {
					t.Fatalf("item: %+v", list.Items[i])
				}
				if list.Items[i].ID == rp.ID {
					ofP = &list.Items[i]
				}
			}
			slices.Sort(got)
			if err != nil || !slices.Equal(got, want) {
				t.Fatalf("listed %v, want %v: %v", got, want, err)
			}
			if marked := e.row(rp.ID).listedAt != nil; marked != c.listed {
				t.Fatalf("marked %v:\n%s", marked, e.dump())
			}
			if c.check != nil {
				c.check(t, b, ofP)
			}
		})
	}
}

func TestPGPurgeRequestContent(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	purge := func() int64 {
		t.Helper()
		n, err := e.s.PurgeRequestContent(ctx)
		if err != nil {
			t.Fatalf("purge: %v", err)
		}
		return n
	}
	p, b := e.pair()
	held := e.ask(p, b)
	completed := e.ask(p, b)
	e.seedReply(completed.ID, RequestStateCompleted)
	if n := purge(); n != 0 {
		t.Fatalf("purged %d of requests that hold", n)
	}

	// By time: thirty days after the end, or after the deadline of a request
	// that never ended.
	e.advance(RequestContentRetention - time.Second)
	e.exec(`UPDATE collab_grants SET expires_at = $1 WHERE state = 'active'`, e.clock().Add(29*24*time.Hour))
	if n := purge(); n != 0 || !e.hasContent(held.ID) || !e.hasContent(completed.ID) {
		t.Fatalf("a second early: %d", n)
	}
	e.advance(time.Second)
	if n := purge(); n != 1 || e.hasContent(completed.ID) || !e.hasContent(held.ID) {
		t.Fatalf("completed after thirty days: %d", n)
	}
	if row := e.row(completed.ID); row.state != RequestStateCompleted {
		t.Fatalf("time alone changed the state to %s", row.state)
	}
	e.advance(DefaultRequestDeadline)
	e.gate.fail(ErrSnapshotUnavailable) // time needs no R
	n, err := e.s.PurgeRequestContent(ctx)
	if n != 1 || err != nil || e.hasContent(held.ID) {
		t.Fatalf("thirty days after the deadline: %d %v", n, err)
	}
	e.gate.fail(nil)

	// By authority: on the next run, whatever the age.
	lostP, lostB := e.pair()
	lost := e.ask(lostP, lostB)
	done := e.ask(lostP, lostB)
	e.seedReply(done.ID, RequestStateCompleted)
	keptP, keptB := e.pair()
	kept := e.ask(keptP, keptB)
	e.gate.publish(lostP.ID)
	if n := purge(); n != 2 {
		t.Fatalf("purged %d", n)
	}
	e.wantLost(lost.ID)
	e.wantLost(done.ID)
	if !e.hasContent(kept.ID) || e.row(kept.ID).state != RequestStatePending {
		t.Fatal("a request that holds was purged")
	}
	if n := purge(); n != 0 {
		t.Fatalf("a second run purged %d", n)
	}
}

// A project whose R cannot be decided is reported and left alone; the others
// are still purged, and so is whatever ran out of time.
func TestPGPurgeReportsWhatItCannotRead(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	var projects []Project
	var requests []string
	for range 3 {
		p, b := e.pair()
		projects = append(projects, p)
		requests = append(requests, e.ask(p, b).ID)
		e.gate.publish(p.ID)
	}
	p, b := e.pair()
	aged := e.ask(p, b)
	e.exec(`UPDATE collab_requests SET deadline = $2 WHERE id = $1`, aged.ID, e.clock().Add(-RequestContentRetention))
	slices.SortFunc(projects, func(a, b Project) int { return strings.Compare(a.ID, b.ID) })
	boom := errors.New("read broke")
	broken := projects[0].ID
	e.gate.failProject(broken, boom)
	e.gate.failProject(p.ID, boom)
	n, err := e.s.PurgeRequestContent(ctx)
	if !errors.Is(err, boom) || n != 3 || e.hasContent(aged.ID) {
		t.Fatalf("purge: %d %v", n, err)
	}
	for _, id := range requests {
		if r := e.row(id); (r.projectID == broken) != e.hasContent(id) {
			t.Errorf("project %s: content %v", r.projectID, e.hasContent(id))
		}
	}
}

// A project with more content than one fence takes is purged in one run, and a
// batch that cannot be decided does not stop the ones after it.
func TestPGPurgeBatches(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	r := e.ask(p, b)
	e.clone(r.ID, 2*requestPurgeBatch+5)
	e.gate.publish(p.ID)
	total := 2*requestPurgeBatch + 6

	var fences int
	e.s.fenceHook = func(point string) {
		if point != fencePointLocked {
			return
		}
		// No request of the first batch can have its snapshot read: each
		// is first in a fence of its own once, and is left out.
		if fences++; fences <= requestPurgeBatch {
			e.gate.fail(ErrSnapshotUnavailable)
		} else {
			e.gate.fail(nil)
		}
	}
	n, err := e.s.PurgeRequestContent(ctx)
	if !errors.Is(err, ErrSnapshotUnavailable) || n != int64(total-requestPurgeBatch) {
		t.Fatalf("with a failing batch: %d %v", n, err)
	}
	e.s.fenceHook = nil
	n, err = e.s.PurgeRequestContent(ctx)
	if err != nil || n != requestPurgeBatch {
		t.Fatalf("the rest: %d %v", n, err)
	}
}

func TestPGPurgeWithoutTheTable(t *testing.T) {
	e := newEnv(t)
	_, params := e.freshSchema()
	s := e.store(params)
	s.EnableAskOperation()
	if n, err := s.PurgeRequestContent(context.Background()); n != 0 || err != nil {
		t.Fatalf("never created: %d %v", n, err)
	}
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.PurgeRequestContent(gone); !errors.Is(err, context.Canceled) {
		t.Fatalf("a table that cannot be looked for: %v", err)
	}
}

func TestPGSnapshotEndedVoidsPinnedRequests(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p := e.shared(e.owner)
	ref := e.gate.current[p.ID]
	a, b, c := e.sender(p), e.sender(p), e.sender(p)
	pending := e.ask(p, a)
	claimed := e.claim(e.ask(p, a))
	running := e.start(e.claim(e.ask(p, a)))
	awaiting := e.ask(p, b)
	e.seedReply(awaiting.ID, RequestStateAwaitingApproval)
	completed := e.ask(p, b)
	e.seedReply(completed.ID, RequestStateCompleted)
	lapsed := e.ask(p, b)
	e.exec(`UPDATE collab_requests SET deadline = $2 WHERE id = $1`, lapsed.ID, e.clock())
	refused := e.ask(p, c)
	if _, err := e.s.RefuseRequest(ctx, refused.ID, e.owner, RefusalDeclined); err != nil {
		t.Fatal(err)
	}
	cancelled := e.ask(p, c)
	if _, err := e.s.CancelRequest(ctx, cancelled.ID, c); err != nil {
		t.Fatal(err)
	}
	// Pinned to the next snapshot, and in another project.
	next := e.gate.publish(p.ID)
	e.exec(`UPDATE collab_requests SET snapshot_id = $2 WHERE id = $1`, e.clone(pending.ID, 1)[0], next.SnapshotID)
	newer := ""
	if err := e.s.pool.QueryRow(ctx, `SELECT id FROM collab_requests WHERE snapshot_id = $1`, next.SnapshotID).Scan(&newer); err != nil {
		t.Fatal(err)
	}
	q, d := e.pair()
	elsewhere := e.ask(q, d)

	voided := []string{pending.ID, claimed.ID, running.ID, awaiting.ID, completed.ID, lapsed.ID}
	untouched := []string{refused.ID, cancelled.ID, newer, elsewhere.ID}
	dumpRows := func(ids []string) string {
		var s string
		if err := e.s.pool.QueryRow(ctx, `SELECT string_agg(row_to_json(r)::text, E'\n' ORDER BY id)
			FROM collab_requests r WHERE id = ANY($1)`, ids).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	end := func(s *Store, after error) error {
		return s.withFence(ctx, p.ID, fenceDeescalate, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
			if err := s.snapshotEnded(ctx, tx, p, ref.SnapshotID, now); err != nil {
				return err
			}
			// Gone inside the transaction, still there outside it.
			var left, outside int
			const count = `SELECT count(*) FROM collab_requests WHERE id = ANY($1) AND ` + requestHasContentSQL
			if err := tx.QueryRow(ctx, count, voided).Scan(&left); err != nil {
				return err
			}
			if err := e.s.pool.QueryRow(ctx, count, voided).Scan(&outside); err != nil {
				return err
			}
			if left != 0 || outside != len(voided) {
				return fmt.Errorf("content: %d inside, %d outside", left, outside)
			}
			return after
		})
	}
	before := e.dump()
	rollbackErr := errors.New("the ending failed")
	wantErr(t, end(e.s, rollbackErr), rollbackErr)
	if e.dump() != before {
		t.Fatal("a rolled back ending left a trace")
	}
	kept := dumpRows(untouched)
	// A store that does not allow asking ends them just the same.
	if err := end(e.replica(false), nil); err != nil {
		t.Fatal(err)
	}
	for _, id := range voided {
		e.wantLost(id)
	}
	if got := dumpRows(untouched); got != kept {
		t.Fatalf("others changed:\n%s\n%s", kept, got)
	}
	var seqs, events int
	if err := e.s.pool.QueryRow(ctx, `SELECT count(DISTINCT seq), count(*) FROM collab_events WHERE project_id = $1`, p.ID).Scan(&seqs, &events); err != nil || seqs != events {
		t.Fatalf("event numbers: %d of %d, %v", seqs, events, err)
	}
	// A snapshot nothing is pinned to changes nothing.
	before = e.dump()
	if err := e.s.withFence(ctx, p.ID, fenceDeescalate, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
		return e.s.snapshotEnded(ctx, tx, p, ref.SnapshotID, now)
	}); err != nil || e.dump() != before {
		t.Fatalf("repeated ending: %v", err)
	}
}

func TestPGSnapshotEndedWithoutTheTable(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	name, params := e.freshSchema()
	s := e.store(params)
	e2 := &testEnv{t: t, s: s, roles: e.roles}
	p := e2.project(e.prn())
	if err := s.withFence(ctx, p.ID, fenceDeescalate, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
		if err := s.snapshotEnded(ctx, tx, p, "csn_01ARZ3NDEKTSV4RRFFQ69G5FAV", now); err != nil {
			return err
		}
		// The transaction is still usable.
		_, err := tx.Exec(ctx, `SELECT 1`)
		return err
	}); err != nil {
		t.Fatalf("absent table: %v", err)
	}
	if got := e.tables(name); got != baseTables {
		t.Fatalf("tables = %s", got)
	}
	// A look that fails is not an absent table.
	if err := s.withFence(ctx, p.ID, fenceDeescalate, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
		gone, cancel := context.WithCancel(ctx)
		cancel()
		if err := s.snapshotEnded(gone, tx, p, "csn_01ARZ3NDEKTSV4RRFFQ69G5FAV", now); !errors.Is(err, context.Canceled) {
			t.Errorf("a failed look: %v", err)
		}
		return errors.New("discard")
	}); err == nil {
		t.Fatal("committed")
	}
}

// A request R cannot be decided for keeps its own content only: what failed
// definitively beside it, in the same batch, is still deleted.
func TestPGPurgeUndecidedRequestsHoldBackNoOthers(t *testing.T) {
	for name, undecided := range map[string]func(ctx context.Context) error{
		"unavailable": func(context.Context) error { return ErrSnapshotUnavailable },
		// A read that never answers takes the budget of its fence with it.
		"stalled": func(ctx context.Context) error {
			<-ctx.Done()
			return fmt.Errorf("%w: %w", ErrSnapshotUnavailable, ctx.Err())
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newInbox(t)
			ctx := context.Background()
			p := e.shared(e.prn())
			// In id order: lost, unreadable, lost, unreadable, unreadable, lost.
			var lost, unread []string
			blind := map[string]bool{}
			for i, readable := range []bool{true, false, true, false, false, true} {
				b := e.member(p)
				e.grantOp(p, b, OperationQuery, 29*24*time.Hour)
				ttl := 29 * 24 * time.Hour
				if readable {
					ttl = time.Hour
				}
				e.grantOp(p, b, OperationAsk, ttl)
				e.advance(time.Duration(i+1) * time.Millisecond)
				r := e.ask(p, b)
				if readable {
					lost = append(lost, r.ID)
				} else {
					unread, blind[b] = append(unread, r.ID), true
				}
			}
			e.advance(2 * time.Hour)
			e.gate.check = func(ctx context.Context, reader string) error {
				if blind[reader] {
					return undecided(ctx)
				}
				return nil
			}
			e.s = e.store(e.params, WithInbox(), WithSnapshotGate(e.gate), WithTimeout(time.Second))
			e.s.EnableAskOperation()
			kept := map[string]requestRow{}
			for _, id := range unread {
				kept[id] = e.row(id)
			}
			n, err := e.s.PurgeRequestContent(ctx)
			if !errors.Is(err, ErrSnapshotUnavailable) || n != int64(len(lost)) {
				t.Fatalf("purge: %d %v", n, err)
			}
			for _, id := range lost {
				e.wantLost(id)
			}
			for _, id := range unread {
				if r := e.row(id); r.state != kept[id].state || !e.hasContent(id) || e.events(id, "request_authority_lost") != 0 {
					t.Errorf("unreadable request %s changed: %s", id, r.state)
				}
			}
		})
	}
}

// A loss R can see without a read that fails is a loss: an unreadable owner
// role, or snapshot, does not keep the request and its content. That holds for
// what the database says (revision, archive, membership, grants) and for either
// of the two reads when the other answers definitively.
func TestPGLossIsDecidedBesideAFailedRead(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("read broke")
	losses := authorityLosses()
	// Two more ways to differ from the record that raise no revision.
	losses["ask grant id differs"] = func(e *inboxEnv, p Project, sender string, _, _ Grant) {
		e.exec(`UPDATE collab_requests SET ask_grant_id = 'cgr_gone' WHERE sender_principal = $1`, sender)
	}
	losses["query grant id differs"] = func(e *inboxEnv, p Project, sender string, _, _ Grant) {
		e.exec(`UPDATE collab_requests SET query_grant_id = 'cgr_gone' WHERE sender_principal = $1`, sender)
	}
	losses["revision raised by another grant"] = func(e *inboxEnv, p Project, _ string, _, _ Grant) {
		g := e.grantOp(p, e.member(p), OperationQuery, time.Hour)
		if _, _, err := e.s.RevokeGrant(ctx, g.ID, p.OwnerPrincipal, false); err != nil {
			e.t.Fatal(err)
		}
	}
	roleFails := func(e *inboxEnv) { e.roles.set(nil, boom) }
	gateFails := func(e *inboxEnv) { e.gate.fail(boom) }
	type blind struct {
		read  func(e *inboxEnv)
		sees  func(loss string) bool
		label string
	}
	gateLoss := func(loss string) bool { return loss == "snapshot superseded" || loss == "snapshot gone" }
	e := newInbox(t)
	for _, bl := range []blind{
		{roleFails, func(loss string) bool { return loss != "owner role lost" }, "role unreadable"},
		{gateFails, func(loss string) bool { return !gateLoss(loss) }, "snapshot unreadable"},
	} {
		for loss, apply := range losses {
			if !bl.sees(loss) {
				continue
			}
			for _, call := range []string{"status", "claim", "purge", "replay"} {
				name := bl.label + " / " + loss + " / " + call
				e.roles.set([][]string{{"owner"}}, nil)
				e.gate.fail(nil)
				p := e.shared(e.prn())
				b := e.member(p)
				query, ask := e.allow(p, b)
				in := askInput(p, b)
				r, err := e.s.Ask(ctx, in)
				if err != nil {
					t.Fatal(err)
				}
				apply(e, p, b, query, ask)
				bl.read(e)
				switch call {
				case "status":
					got, err := e.s.RequestStatus(ctx, r.ID, b)
					if err != nil || got.State != RequestStateAuthorityLost {
						t.Errorf("%s: %+v %v", name, got, err)
						continue
					}
				case "claim":
					if _, err := e.s.Claim(ctx, ClaimInput{RequestID: r.ID, Recipient: r.RecipientPrincipal, IdempotencyKey: key()}); !errors.Is(err, ErrAuthorityLost) {
						t.Errorf("%s: %v", name, err)
						continue
					}
				case "purge":
					if n, err := e.s.PurgeRequestContent(ctx); err != nil || n != 1 {
						t.Errorf("%s: %d %v", name, n, err)
						continue
					}
				case "replay":
					_, err := e.s.Ask(ctx, in)
					if !errors.Is(err, ErrAuthorityLost) {
						t.Errorf("%s: %v", name, err)
						continue
					}
				}
				e.wantLost(r.ID)
			}
		}
	}
}

// A store without the ask operation keeps its v2.3 answer whatever the record
// shows: nothing is decided from it, beside a failed read or not.
func TestPGStoreWithoutAskOperationVoidsNoStoredLoss(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	r := e.ask(p, b)
	e.exec(`UPDATE collab_projects SET authority_revision = authority_revision + 1 WHERE id = $1`, p.ID)
	e.exec(`UPDATE collab_grants SET expires_at = $2 WHERE project_id = $1`, p.ID, e.clock())
	dark := e.replica(false)
	e.roles.set(nil, errors.New("unreadable"))
	before := e.dump()
	var de *DeniedError
	if _, err := dark.RequestStatus(ctx, r.ID, b); !errors.As(err, &de) || de.Reason != ReasonOperationNotAllowed {
		t.Fatalf("status: %v", err)
	}
	if n, err := dark.PurgeRequestContent(ctx); n != 0 || err != nil {
		t.Fatalf("purge: %d %v", n, err)
	}
	if got := e.dump(); got != before {
		t.Fatalf("changed:\n%s\n%s", before, got)
	}
}
