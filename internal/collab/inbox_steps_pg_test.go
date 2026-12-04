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
	"sync"
	"testing"
	"time"
)

// Every call against every effective state, on a fake clock.
func TestPGRequestTransitionTable(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	const deadline = 5 * time.Hour
	type setup struct {
		r   Request // as last returned
		key string  // of the claim, if any
	}
	claimed := func(s *setup) {
		s.key = key()
		got, err := e.s.Claim(ctx, ClaimInput{RequestID: s.r.ID, Recipient: s.r.RecipientPrincipal, IdempotencyKey: s.key})
		if err != nil {
			t.Fatalf("setup claim: %v", err)
		}
		s.r = got
	}
	running := func(s *setup) { claimed(s); s.r = e.start(s.r) }
	scenarios := []struct {
		name      string
		effective string
		prepare   func(*setup)
	}{
		{"pending", RequestStatePending, func(*setup) {}},
		{"rejected back to pending", RequestStatePending, func(s *setup) {
			running(s)
			e.exec(`UPDATE collab_requests SET state = 'pending', claim_key = NULL, lease_expires_at = NULL, started_at = NULL WHERE id = $1`, s.r.ID)
		}},
		{"unclaimed past deadline", RequestStateUnavailable, func(*setup) { e.advance(deadline) }},
		{"pending again past deadline", StateExpired, func(s *setup) { claimed(s); e.advance(deadline) }},
		{"claimed", RequestStateClaimed, claimed},
		{"claim lease lapsed", RequestStatePending, func(s *setup) { claimed(s); e.advance(RequestClaimLease) }},
		{"claimed past deadline", StateExpired, func(s *setup) { claimed(s); e.advance(deadline) }},
		{"running", RequestStateRunning, running},
		{"running lease lapsed", RequestStateOutcomeUnknown, func(s *setup) { running(s); e.advance(RequestRunningLease) }},
		{"running past deadline", RequestStateOutcomeUnknown, func(s *setup) { running(s); e.advance(deadline) }},
		{"awaiting approval", RequestStateAwaitingApproval, func(s *setup) { running(s); e.seedReply(s.r.ID, RequestStateAwaitingApproval) }},
		{"awaiting approval past deadline", StateExpired, func(s *setup) {
			running(s)
			e.seedReply(s.r.ID, RequestStateAwaitingApproval)
			e.advance(deadline)
		}},
		{"completed", RequestStateCompleted, func(s *setup) { running(s); e.seedReply(s.r.ID, RequestStateCompleted) }},
		{"refused", RequestStateRefused, func(s *setup) {
			if _, err := e.s.RefuseRequest(ctx, s.r.ID, s.r.RecipientPrincipal, RefusalDeclined); err != nil {
				t.Fatal(err)
			}
		}},
		{"cancelled", RequestStateCancelled, func(s *setup) {
			if _, err := e.s.CancelRequest(ctx, s.r.ID, s.r.SenderPrincipal); err != nil {
				t.Fatal(err)
			}
		}},
		{"authority lost", RequestStateAuthorityLost, func(s *setup) {
			e.gate.publish(s.r.ProjectID)
			if _, err := e.s.RequestStatus(ctx, s.r.ID, s.r.SenderPrincipal); err != nil {
				t.Fatal(err)
			}
		}},
	}

	type outcome struct {
		err      error
		state    string // stored state after a success
		replayed bool
		fenceUp  int64
	}
	closed, stale, conflict := outcome{err: ErrRequestClosed}, outcome{err: ErrStaleFence}, outcome{err: ErrStateConflict}
	newClaim := outcome{state: RequestStateClaimed, fenceUp: 1}
	started := outcome{state: RequestStateRunning}
	refused := outcome{state: RequestStateRefused}
	cancelled := outcome{state: RequestStateCancelled}
	replay := func(state string) outcome { return outcome{state: state, replayed: true} }
	calls := []string{"claim new key", "claim same key", "start", "start other fence", "refuse", "cancel",
		"stage", "stage other fence", "approve", "reject"}
	over := []outcome{closed, closed, closed, closed, closed, closed, closed, closed, closed, closed}
	staged := outcome{state: RequestStateAwaitingApproval}
	want := map[string][]outcome{
		"pending":                     {newClaim, newClaim, stale, stale, refused, cancelled, stale, stale, conflict, conflict},
		"rejected back to pending":    {newClaim, newClaim, stale, stale, refused, cancelled, stale, stale, conflict, conflict},
		"unclaimed past deadline":     over,
		"pending again past deadline": over,
		"claimed": {{err: ErrRequestClaimed}, replay(RequestStateClaimed), started, stale, refused, cancelled,
			conflict, conflict, conflict, conflict},
		"claim lease lapsed":    {newClaim, newClaim, stale, stale, refused, cancelled, stale, stale, conflict, conflict},
		"claimed past deadline": over,
		"running": {{err: ErrRequestClaimed}, replay(RequestStateRunning), started, stale, refused, cancelled,
			staged, stale, conflict, conflict},
		"running lease lapsed":  over,
		"running past deadline": over,
		"awaiting approval": {conflict, conflict, conflict, conflict, refused, cancelled,
			replay(RequestStateAwaitingApproval), stale, {state: RequestStateCompleted}, {state: RequestStatePending}},
		"awaiting approval past deadline": over,
		"completed": {closed, closed, closed, closed, closed, closed,
			replay(RequestStateCompleted), closed, replay(RequestStateCompleted), closed},
		"refused":        {closed, closed, closed, closed, replay(RequestStateRefused), closed, closed, closed, closed, closed},
		"cancelled":      {closed, closed, closed, closed, closed, replay(RequestStateCancelled), closed, closed, closed, closed},
		"authority lost": over,
	}

	for _, sc := range scenarios {
		for i, call := range calls {
			name := sc.name + " / " + call
			p, b := e.pair()
			in := askInput(p, b)
			in.Deadline = deadline
			r, err := e.s.Ask(ctx, in)
			if err != nil {
				t.Fatalf("%s: ask: %v", name, err)
			}
			s := &setup{r: r, key: "never-claimed"}
			sc.prepare(s)
			row := e.row(r.ID)
			if got := row.effective(e.clock()); got != sc.effective {
				t.Fatalf("%s: effective %s, want %s", name, got, sc.effective)
			}
			// A start needs a fence of at least one to be asked at all.
			fence := max(row.claimFence, 1)
			before := e.dump()
			var got Request
			switch call {
			case "claim new key":
				got, err = e.s.Claim(ctx, ClaimInput{RequestID: r.ID, Recipient: p.OwnerPrincipal, IdempotencyKey: key()})
			case "claim same key":
				got, err = e.s.Claim(ctx, ClaimInput{RequestID: r.ID, Recipient: p.OwnerPrincipal, IdempotencyKey: s.key})
			case "start":
				got, err = e.s.StartRequest(ctx, r.ID, p.OwnerPrincipal, fence)
			case "start other fence":
				got, err = e.s.StartRequest(ctx, r.ID, p.OwnerPrincipal, fence+1)
			case "refuse":
				got, err = e.s.RefuseRequest(ctx, r.ID, p.OwnerPrincipal, RefusalOutOfScope)
			case "cancel":
				got, err = e.s.CancelRequest(ctx, r.ID, b)
			case "stage", "stage other fence":
				view := row.view(e.clock())
				view.ClaimFence = fence
				if call == "stage other fence" {
					view.ClaimFence++
				}
				got, err = e.s.StageReply(ctx, e.sentinelReply(view))
			case "approve", "reject":
				digest := deref(e.replyDigest(r.ID))
				if digest == "" {
					digest = ContentSHA256([]byte("no draft"))
				}
				if call == "approve" {
					got, err = e.s.ApproveReply(ctx, r.ID, p.OwnerPrincipal, digest)
				} else {
					got, err = e.s.RejectReply(ctx, r.ID, p.OwnerPrincipal, digest)
				}
			}
			w := want[sc.name][i]
			if w.err != nil {
				if !errors.Is(err, w.err) {
					t.Errorf("%s: %v, want %v", name, err, w.err)
				}
				if after := e.dump(); after != before {
					t.Errorf("%s: a refused call changed something:\n%s\n%s", name, before, after)
				}
				continue
			}
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			after := e.row(r.ID)
			if got.State != w.state || after.state != w.state || got.Replayed != w.replayed || after.claimFence != row.claimFence+w.fenceUp ||
				got.ClaimFence != after.claimFence {
				t.Errorf("%s: %+v, stored %s fence %d (was %d)", name, got, after.state, after.claimFence, row.claimFence)
			}
			if w.replayed && e.dump() != before {
				t.Errorf("%s: a replay changed something", name)
			}
			switch w.state {
			case RequestStateRefused, RequestStateCancelled:
				if e.hasContent(r.ID) || got.Question != "" || after.endedAt == nil || after.leaseExpiresAt != nil || after.claimKey != nil {
					t.Errorf("%s: left %+v", name, after)
				}
				if !w.replayed && e.events(r.ID, "request_"+w.state) != 1 {
					t.Errorf("%s: events", name)
				}
				if wantReason := map[string]string{RequestStateRefused: RefusalOutOfScope}[w.state]; !w.replayed && got.Reason != wantReason {
					t.Errorf("%s: reason %q", name, got.Reason)
				}
			case RequestStateAwaitingApproval, RequestStateCompleted:
				if call == "claim same key" {
					t.Errorf("%s: unexpected", name)
				}
				if got.Question != "" || got.Reply != nil || got.ReplyDigest != deref(e.replyDigest(r.ID)) || got.ReplyDigest == "" ||
					got.Evidence.GrantID != after.askGrantID || !e.hasContent(r.ID) {
					t.Errorf("%s: released %+v", name, got)
				}
				if (after.state == RequestStateCompleted) != (after.endedAt != nil) && !w.replayed {
					t.Errorf("%s: ended %v", name, after.endedAt)
				}
				kind := map[string]string{"stage": "request_reply_staged", "approve": "request_completed"}[call]
				if !w.replayed && e.events(r.ID, kind) != 1 {
					t.Errorf("%s: events", name)
				}
			case RequestStatePending:
				if call == "reject" {
					if got.Question != "" || got.ReplyDigest != "" || e.replyDigest(r.ID) != nil || after.question == nil ||
						after.claimKey != nil || after.leaseExpiresAt != nil || after.startedAt != nil || after.endedAt != nil ||
						e.events(r.ID, "request_reply_rejected") != 1 {
						t.Errorf("%s: left %+v", name, after)
					}
					break
				}
				t.Errorf("%s: unexpected pending", name)
			default:
				if got.Question != in.Question || got.Evidence.GrantID != after.askGrantID {
					t.Errorf("%s: released %+v", name, got)
				}
			}
		}
	}
}

func TestPGClaimAndStartLeases(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	r := e.ask(p, b)
	at := e.clock()
	first := key()
	c, err := e.s.Claim(ctx, ClaimInput{RequestID: r.ID, Recipient: p.OwnerPrincipal, IdempotencyKey: first})
	if err != nil || c.ClaimFence != 1 || !c.LeaseExpiresAt.Equal(at.Add(15*time.Minute)) || !c.ClaimedAt.Equal(at) {
		t.Fatalf("claim: %+v %v", c, err)
	}
	// The same key after a lapse is a new claim with a new fence, and the old
	// fence is dead.
	e.advance(16 * time.Minute)
	c2, err := e.s.Claim(ctx, ClaimInput{RequestID: r.ID, Recipient: p.OwnerPrincipal, IdempotencyKey: first})
	if err != nil || c2.ClaimFence != 2 || c2.Replayed || !c2.LeaseExpiresAt.Equal(e.clock().Add(15*time.Minute)) {
		t.Fatalf("claim with a lapsed key: %+v %v", c2, err)
	}
	_, err = e.s.StartRequest(ctx, r.ID, p.OwnerPrincipal, 1)
	wantErr(t, err, ErrStaleFence)
	begun := e.clock()
	s1 := e.start(c2)
	if !s1.LeaseExpiresAt.Equal(begun.Add(60*time.Minute)) || !s1.StartedAt.Equal(begun) {
		t.Fatalf("start: %+v", s1)
	}
	e.advance(30 * time.Minute)
	s2 := e.start(c2)
	if !s2.LeaseExpiresAt.Equal(e.clock().Add(60*time.Minute)) || !s2.StartedAt.Equal(begun) || s2.ClaimFence != 2 {
		t.Fatalf("repeated start: %+v", s2)
	}
	if e.events(r.ID, "request_claimed") != 2 || e.events(r.ID, "request_started") != 1 {
		t.Fatalf("events: %s", e.dump())
	}
	_, err = e.s.StartRequest(ctx, r.ID, p.OwnerPrincipal, 0)
	wantErr(t, err, ErrInvalid)
	_, err = e.s.Claim(ctx, ClaimInput{RequestID: r.ID, Recipient: p.OwnerPrincipal})
	wantErr(t, err, ErrInvalid)

	// No lease outlives the deadline.
	in := askInput(p, b)
	in.Deadline = 10 * time.Minute
	short, err := e.s.Ask(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	sc := e.claim(short)
	if !sc.LeaseExpiresAt.Equal(short.Deadline) {
		t.Fatalf("claim lease %v past deadline %v", sc.LeaseExpiresAt, short.Deadline)
	}
	if got := e.start(sc); !got.LeaseExpiresAt.Equal(short.Deadline) {
		t.Fatalf("running lease %v past deadline %v", got.LeaseExpiresAt, short.Deadline)
	}
}

func TestPGConcurrentClaimHasOneWinner(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	other := e.replica(true) // its own slots: the row lock decides
	for i, order := range [][2]*Store{{e.s, other}, {other, e.s}} {
		p, b := e.pair()
		r := e.ask(p, b)
		first, second := order[0], order[1]
		atCommit, proceed := make(chan struct{}), make(chan struct{})
		var once sync.Once
		first.fenceHook = func(point string) {
			if point == fencePointBeforeCommit {
				once.Do(func() { close(atCommit); <-proceed })
			}
		}
		claim := func(s *Store, done chan<- error) {
			_, err := s.Claim(ctx, ClaimInput{RequestID: r.ID, Recipient: p.OwnerPrincipal, IdempotencyKey: key()})
			done <- err
		}
		won, lost := make(chan error, 1), make(chan error, 1)
		go claim(first, won)
		<-atCommit
		go claim(second, lost)
		e.waitForLockWaiter()
		close(proceed)
		if err := recv(t, won); err != nil {
			t.Fatalf("order %d: first: %v", i, err)
		}
		wantErr(t, recv(t, lost), ErrRequestClaimed)
		if row := e.row(r.ID); row.claimFence != 1 || e.events(r.ID, "request_claimed") != 1 {
			t.Fatalf("order %d: %+v", i, row)
		}
		first.fenceHook = nil
	}
}

func TestPGRevokeVersusClaim(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()

	t.Run("claim first", func(t *testing.T) {
		e.t = t
		p := e.shared(e.prn())
		b := e.member(p)
		_, ask := e.allow(p, b)
		r := e.ask(p, b)
		atCommit, proceed := make(chan struct{}), make(chan struct{})
		var once sync.Once
		e.s.fenceHook = func(point string) {
			if point == fencePointBeforeCommit {
				once.Do(func() { close(atCommit); <-proceed })
			}
		}
		defer func() { e.s.fenceHook = nil }()
		claimed := make(chan Request, 1)
		claimErr := make(chan error, 1)
		go func() {
			got, err := e.s.Claim(ctx, ClaimInput{RequestID: r.ID, Recipient: p.OwnerPrincipal, IdempotencyKey: key()})
			claimed <- got
			claimErr <- err
		}()
		<-atCommit
		revoked := make(chan error, 1)
		go func() {
			_, _, err := e.s.RevokeGrant(ctx, ask.ID, p.OwnerPrincipal, false)
			revoked <- err
		}()
		e.waitForLockWaiter()
		select {
		case err := <-revoked:
			close(proceed)
			t.Fatalf("revoke finished while the claim held the lock: %v", err)
		default:
		}
		close(proceed)
		if err := recv(t, claimErr); err != nil {
			t.Fatalf("claim: %v", err)
		}
		got := <-claimed
		if err := recv(t, revoked); err != nil {
			t.Fatalf("revoke: %v", err)
		}
		_, err := e.s.StartRequest(ctx, r.ID, p.OwnerPrincipal, got.ClaimFence)
		wantErr(t, err, ErrAuthorityLost)
		e.wantLost(r.ID)
	})

	t.Run("revoke first", func(t *testing.T) {
		e.t = t
		p := e.shared(e.prn())
		b := e.member(p)
		_, ask := e.allow(p, b)
		r := e.ask(p, b)
		// A revocation in flight: it holds the project lock and has not
		// committed.
		tx := e.lockRow(p.ID)
		for _, sql := range []string{
			`UPDATE collab_grants SET state = 'revoked', revoked_at = now() WHERE id = '` + ask.ID + `'`,
			`UPDATE collab_projects SET authority_revision = authority_revision + 1 WHERE id = '` + p.ID + `'`,
		} {
			if _, err := tx.Exec(ctx, sql); err != nil {
				t.Fatal(err)
			}
		}
		var got Request
		done := make(chan error, 1)
		go func() {
			var err error
			got, err = e.s.Claim(ctx, ClaimInput{RequestID: r.ID, Recipient: p.OwnerPrincipal, IdempotencyKey: key()})
			done <- err
		}()
		e.waitForLockWaiter()
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		wantErr(t, recv(t, done), ErrAuthorityLost)
		if got.Question != "" || e.row(r.ID).claimFence != 0 {
			t.Fatalf("released after a revoke: %+v", got)
		}
		e.wantLost(r.ID)
	})
}

// A claim decides again when the owner role was not in memory, and a status of
// a lost request needs no role at all.
func TestPGRequestStepLoadsTheOwnerRole(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	r := e.ask(p, b)
	roles := &fileRoles{}
	e.s.roles = roles
	got, err := e.s.Claim(ctx, ClaimInput{RequestID: r.ID, Recipient: p.OwnerPrincipal, IdempotencyKey: key()})
	if err != nil || got.ClaimFence != 1 || roles.loads.Load() != 1 || e.events(r.ID, "request_claimed") != 1 {
		t.Fatalf("claim: %+v %v, %d loads", got, err, roles.loads.Load())
	}
	roles.loaded.Store(false)
	list, err := e.s.Inbox(ctx, p.OwnerPrincipal)
	if err != nil || len(list.Items) != 1 || roles.loads.Load() != 2 {
		t.Fatalf("inbox: %+v %v, %d loads", list, err, roles.loads.Load())
	}
}

func TestPGClaimQuota(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p := e.shared(e.owner)
	a, b := e.sender(p), e.sender(p)
	rs := []Request{e.ask(p, a), e.ask(p, a), e.ask(p, b), e.ask(p, b)}
	claim := func(r Request) error {
		_, err := e.s.Claim(ctx, ClaimInput{RequestID: r.ID, Recipient: e.owner, IdempotencyKey: key()})
		return err
	}
	first := e.claim(rs[0])
	e.start(first)
	e.claim(rs[1])
	e.claim(rs[2])
	wantErr(t, claim(rs[3]), ErrLimitRequests)
	// Another project of the same recipient has its own count.
	q := e.shared(e.owner)
	e.claim(e.ask(q, e.sender(q)))
	// A lapsed claim lease frees its place; the running one keeps its own.
	e.advance(RequestClaimLease)
	e.claim(rs[3])
	e.claim(rs[1])
	wantErr(t, claim(rs[2]), ErrLimitRequests)
	// Claims of an earlier revision can never progress and hold no place.
	if _, err := e.s.RemoveMember(ctx, p.ID, e.member(p), e.owner); err != nil {
		t.Fatal(err)
	}
	if err := claim(e.ask(p, e.sender(p))); err != nil {
		t.Fatalf("claim after a revision change: %v", err)
	}
}

func TestPGRequestStatusParties(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p := e.shared(e.owner)
	b, third := e.sender(p), e.sender(p)
	r := e.ask(p, b)

	own, err := e.s.RequestStatus(ctx, r.ID, b)
	if err != nil || own.Question != r.Question || own.EffectiveState != RequestStatePending || own.Reply != nil || own.Evidence.GrantID == "" {
		t.Fatalf("sender: %+v %v", own, err)
	}
	rcpt, err := e.s.RequestStatus(ctx, r.ID, e.owner)
	if err != nil || rcpt.Question != "" || rcpt.State != RequestStatePending || rcpt.Snapshot != r.Snapshot {
		t.Fatalf("recipient: %+v %v", rcpt, err)
	}

	before := e.dump()
	unknown := "creq_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	calls := map[string]func(id, caller string) (Request, error){
		"status": func(id, c string) (Request, error) { return e.s.RequestStatus(ctx, id, c) },
		"claim": func(id, c string) (Request, error) {
			return e.s.Claim(ctx, ClaimInput{RequestID: id, Recipient: c, IdempotencyKey: key()})
		},
		"start": func(id, c string) (Request, error) { return e.s.StartRequest(ctx, id, c, 1) },
		"refuse": func(id, c string) (Request, error) {
			return e.s.RefuseRequest(ctx, id, c, RefusalDeclined)
		},
		"cancel": func(id, c string) (Request, error) { return e.s.CancelRequest(ctx, id, c) },
		"stage": func(id, c string) (Request, error) {
			in := e.sentinelReply(r)
			in.RequestID, in.Recipient, in.ClaimFence = id, c, 1
			return e.s.StageReply(ctx, in)
		},
		"preview": func(id, c string) (Request, error) {
			got, err := e.s.GetReplyPreviewFor(ctx, id, c)
			if got.AuthorityLost || got.Cited != nil || got.Project != (ProjectFacts{}) {
				t.Errorf("preview released %+v", got)
			}
			return got.Request, err
		},
		"approve": func(id, c string) (Request, error) { return e.s.ApproveReply(ctx, id, c, ContentSHA256(nil)) },
		"reject":  func(id, c string) (Request, error) { return e.s.RejectReply(ctx, id, c, ContentSHA256(nil)) },
	}
	// The project is held by another transaction: nobody unbound reaches it.
	tx := e.lockRow(p.ID)
	for name, call := range calls {
		callers := map[string]string{"third member": third, "stranger": e.prn()}
		switch name {
		case "claim", "start", "refuse", "stage", "preview", "approve", "reject":
			callers["sender"] = b
		case "cancel":
			callers["recipient"] = e.owner
		}
		for who, caller := range callers {
			for what, id := range map[string]string{"real": r.ID, "unknown": unknown, "malformed": "creq_x"} {
				got, err := call(id, caller)
				if err != ErrRequestNotFound || got != (Request{}) { //nolint:errorlint // byte-identical is the claim
					t.Errorf("%s by %s of a %s id: %+v %v", name, who, what, got, err)
				}
			}
		}
		if _, err := call(unknown, e.owner); err != ErrRequestNotFound { //nolint:errorlint // byte-identical is the claim
			t.Errorf("%s of an unknown id by the owner: %v", name, err)
		}
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if got := e.dump(); got != before {
		t.Fatalf("an unbound call changed something:\n%s", got)
	}
	_, err = e.s.RefuseRequest(ctx, r.ID, e.owner, "because")
	wantErr(t, err, ErrInvalid)
	_, err = e.s.RequestStatus(ctx, r.ID, "nobody")
	wantErr(t, err, ErrInvalid)

	// A removed sender stays bound to the record.
	if _, err := e.s.RemoveMember(ctx, p.ID, b, e.owner); err != nil {
		t.Fatal(err)
	}
	got, err := e.s.RequestStatus(ctx, r.ID, b)
	if err != nil || got.State != RequestStateAuthorityLost || got.Question != "" || got.Snapshot != (SnapshotRef{}) ||
		got.Evidence != (AccessEvidence{}) || got.EndedAt == nil {
		t.Fatalf("removed sender: %+v %v", got, err)
	}
	e.wantLost(r.ID)
}

// Refuse and cancel only take content away: they need no authority, snapshot,
// turn or enabled operation.
func TestPGRefuseAndCancelNeedNoAuthority(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	dark := e.replica(false)
	p := e.shared(e.owner)
	b := e.sender(p)
	removedCancels, refused := e.ask(p, b), e.ask(p, b)
	q := e.shared(e.owner)
	c := e.sender(q)
	darkCancel := e.ask(q, c)
	if _, err := e.s.RemoveMember(ctx, p.ID, b, e.owner); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.ArchiveProject(ctx, p.ID, e.owner); err != nil {
		t.Fatal(err)
	}
	e.roles.set(nil, errors.New("unreadable"))
	e.gate.fail(ErrSnapshotUnavailable)

	// Every turn of the project is taken: a bounded call is busy.
	release, err := e.s.slots.acquire(ctx, p.ID, e.s.globalFenceSlots, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	_, err = e.s.RequestStatus(ctx, refused.ID, b)
	wantErr(t, err, ErrBusy)
	if got, err := e.s.CancelRequest(ctx, removedCancels.ID, b); err != nil || got.State != RequestStateCancelled {
		t.Fatalf("cancel by a removed sender: %+v %v", got, err)
	}
	if got, err := e.s.RefuseRequest(ctx, refused.ID, e.owner, RefusalUnavailable); err != nil || got.Reason != RefusalUnavailable {
		t.Fatalf("refuse in an archived project: %+v %v", got, err)
	}
	if got, err := e.s.RefuseRequest(ctx, refused.ID, e.owner, RefusalDeclined); err != nil || !got.Replayed || got.Reason != RefusalUnavailable {
		t.Fatalf("repeated refuse: %+v %v", got, err)
	}
	if got, err := dark.CancelRequest(ctx, darkCancel.ID, c); err != nil || got.State != RequestStateCancelled {
		t.Fatalf("cancel on a store without the operation: %+v %v", got, err)
	}
	for _, id := range []string{removedCancels.ID, refused.ID, darkCancel.ID} {
		if e.hasContent(id) {
			t.Errorf("%s keeps content", id)
		}
	}
}

// Contract C9, amendment v2.1: a store without EnableAskOperation answers
// operation_not_allowed for a live ask grant. No authority changed, so nothing
// that runs R may void or persist anything.
func TestPGStoreWithoutAskOperationVoidsNothing(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p := e.shared(e.owner)
	b, c := e.sender(p), e.sender(p)
	in := askInput(p, b)
	pending, err := e.s.Ask(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	claimed := e.claim(e.ask(p, b))
	completed := e.ask(p, c)
	e.seedReply(completed.ID, RequestStateCompleted)
	aged := e.ask(p, c)
	e.seedReply(aged.ID, RequestStateCompleted)
	e.exec(`UPDATE collab_requests SET ended_at = $2 WHERE id = $1`, aged.ID, e.clock().Add(-RequestContentRetention))

	dark := e.replica(false)
	before := e.dump()
	for name, call := range map[string]func() error{
		"ask":    func() error { _, err := dark.Ask(ctx, askInput(p, b)); return err },
		"replay": func() error { _, err := dark.Ask(ctx, in); return err },
		"status by sender": func() error {
			_, err := dark.RequestStatus(ctx, pending.ID, b)
			return err
		},
		"status by recipient": func() error {
			_, err := dark.RequestStatus(ctx, completed.ID, e.owner)
			return err
		},
		"inbox": func() error { _, err := dark.Inbox(ctx, e.owner); return err },
		"claim": func() error {
			_, err := dark.Claim(ctx, ClaimInput{RequestID: pending.ID, Recipient: e.owner, IdempotencyKey: key()})
			return err
		},
		"start": func() error {
			_, err := dark.StartRequest(ctx, claimed.ID, e.owner, claimed.ClaimFence)
			return err
		},
	} {
		var de *DeniedError
		if err := call(); !errors.As(err, &de) || de.Reason != ReasonOperationNotAllowed {
			t.Errorf("%s: %v", name, err)
		}
		if got := e.dump(); got != before {
			t.Fatalf("%s persisted something:\n%s\n%s", name, before, got)
		}
	}
	// The purge evaluates no R: only the content whose time ran out goes.
	e.gate.fail(errors.New("must not be asked"))
	n, err := dark.PurgeRequestContent(ctx)
	if err != nil || n != 1 || e.hasContent(aged.ID) {
		t.Fatalf("purge: %d %v", n, err)
	}
	for _, id := range []string{pending.ID, claimed.ID, completed.ID} {
		if !e.hasContent(id) || e.row(id).state == RequestStateAuthorityLost {
			t.Errorf("%s was voided", id)
		}
	}
	e.gate.fail(nil)
	e.start(claimed) // nothing was lost
}

// Contract C10, amendment v2.3: a store that does not allow OperationAsk still
// deletes the content of requests in archived projects. It reads no snapshot or
// role for it, changes no state and leaves other projects alone.
func TestPGPurgeWithoutAskOperationDeletesArchivedContent(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	archived, other, kept := e.shared(e.owner), e.shared(e.owner), e.shared(e.owner)
	if other.ID < archived.ID {
		archived, other = other, archived
	}
	b := e.sender(archived)
	pending := e.ask(archived, b)
	running := e.start(e.claim(e.ask(archived, b)))
	completed := e.ask(archived, e.sender(archived))
	e.seedReply(completed.ID, RequestStateCompleted)
	second := e.ask(other, e.sender(other))
	live := e.ask(kept, e.sender(kept))
	for _, p := range []Project{archived, other} {
		if _, err := e.s.ArchiveProject(ctx, p.ID, e.owner); err != nil {
			t.Fatal(err)
		}
	}
	dark := e.replica(false)
	e.gate.fail(errors.New("must not be asked"))
	e.roles.set(nil, errors.New("must not be asked"))

	// A project that cannot be locked is reported and keeps its content;
	// the one after it is still purged.
	tx, err := e.s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	if _, err := lockProject(ctx, tx, archived.ID); err != nil {
		t.Fatal(err)
	}
	n, err := dark.PurgeRequestContent(ctx)
	if !errors.Is(err, ErrBusy) || n != 1 || e.hasContent(second.ID) || !e.hasContent(pending.ID) {
		t.Fatalf("with one project locked: %d %v", n, err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	n, err = dark.PurgeRequestContent(ctx)
	if err != nil || n != 3 {
		t.Fatalf("purge: %d %v", n, err)
	}
	for id, state := range map[string]string{
		pending.ID: RequestStatePending, running.ID: RequestStateRunning,
		completed.ID: RequestStateCompleted, second.ID: RequestStatePending,
	} {
		if e.hasContent(id) || e.row(id).state != state || e.events(id, "request_authority_lost") != 0 {
			t.Errorf("%s request: content %v, state %s", state, e.hasContent(id), e.row(id).state)
		}
	}
	if !e.hasContent(live.ID) || e.row(live.ID).state != RequestStatePending {
		t.Fatalf("a live project lost content:\n%s", e.dump())
	}
	if n, err := dark.PurgeRequestContent(ctx); err != nil || n != 0 {
		t.Fatalf("again: %d %v", n, err)
	}
}

// A request that ended on a party's word runs no R: nothing about it can be
// lost any more.
func TestPGEndedRequestsRunNoR(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	refused, cancelled := e.ask(p, b), e.ask(p, b)
	if _, err := e.s.RefuseRequest(ctx, refused.ID, p.OwnerPrincipal, RefusalDeclined); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.CancelRequest(ctx, cancelled.ID, b); err != nil {
		t.Fatal(err)
	}
	e.gate.publish(p.ID) // R would fail definitively
	before := e.dump()
	for _, c := range []struct{ id, state string }{{refused.ID, RequestStateRefused}, {cancelled.ID, RequestStateCancelled}} {
		got, err := e.s.RequestStatus(ctx, c.id, b)
		if err != nil || got.State != c.state || got.EffectiveState != c.state || got.Question != "" {
			t.Fatalf("%s: status %+v %v", c.state, got, err)
		}
		_, err = e.s.Claim(ctx, ClaimInput{RequestID: c.id, Recipient: p.OwnerPrincipal, IdempotencyKey: key()})
		wantErr(t, err, ErrRequestClosed)
		_, err = e.s.StartRequest(ctx, c.id, p.OwnerPrincipal, 1)
		wantErr(t, err, ErrRequestClosed)
	}
	if got := e.dump(); got != before {
		t.Fatalf("an ended request changed:\n%s\n%s", before, got)
	}
}

// replyDigest is the stored reply digest of a request.
func (e *inboxEnv) replyDigest(id string) *string {
	e.t.Helper()
	var digest *string
	if err := e.s.pool.QueryRow(context.Background(), `SELECT reply_digest FROM collab_requests WHERE id = $1`, id).Scan(&digest); err != nil {
		e.t.Fatal(err)
	}
	return digest
}
