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
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func (e *inboxEnv) stage(r Request) Request {
	e.t.Helper()
	got, err := e.s.StageReply(context.Background(), e.sentinelReply(r))
	if err != nil {
		e.t.Fatalf("StageReply: %v", err)
	}
	return got
}

// awaiting is a request with a staged draft, and the digest of the draft.
func (e *inboxEnv) awaiting(p Project, sender string) (Request, string) {
	e.t.Helper()
	r := e.start(e.claim(e.ask(p, sender)))
	return r, e.stage(r).ReplyDigest
}

// completed is a request with an approved reply.
func (e *inboxEnv) completed(p Project, sender string) (Request, string) {
	e.t.Helper()
	r, digest := e.awaiting(p, sender)
	if _, err := e.s.ApproveReply(context.Background(), r.ID, r.RecipientPrincipal, digest); err != nil {
		e.t.Fatalf("ApproveReply: %v", err)
	}
	return r, digest
}

// wantNoReply checks that a status releases no reply.
func (e *inboxEnv) wantNoReply(id, caller string) Request {
	e.t.Helper()
	got, err := e.s.RequestStatus(context.Background(), id, caller)
	if err != nil || got.Reply != nil || got.ReplyDigest != "" {
		e.t.Fatalf("status by %s: %+v %v", caller, got, err)
	}
	return got
}

// Two principals ask each other, each in the project of the other: every
// question gets its own reply, released to its sender only once approved.
func TestPGReplyCorrelatedInBothDirections(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	a, b, third := e.prn(), e.prn(), e.prn()
	ofB, ofA := e.shared(b), e.shared(a)
	e.join(ofB, a)
	e.allow(ofB, a)
	e.join(ofA, b)
	e.allow(ofA, b)
	e.join(ofB, third)
	e.allow(ofB, third)

	type exchange struct {
		p                Project
		sender           string
		question, answer string
		r                Request
		in               ReplyInput
		digest           string
	}
	exchanges := []*exchange{
		{p: ofB, sender: a, question: "QUESTION of a", answer: "ANSWER of b"},
		{p: ofA, sender: b, question: "QUESTION of b", answer: "ANSWER of a"},
	}
	for _, x := range exchanges {
		ask := askInput(x.p, x.sender)
		ask.Question = x.question
		r, err := e.s.Ask(ctx, ask)
		if err != nil {
			t.Fatal(err)
		}
		x.r = e.start(e.claim(r))
		x.in = ReplyInput{RequestID: r.ID, Recipient: x.p.OwnerPrincipal, ClaimFence: x.r.ClaimFence, Outcome: OutcomeAnswered, Text: x.answer,
			Citations: []Citation{e.gate.cite(r.Snapshot.SnapshotID, 2, 3), e.gate.cite(r.Snapshot.SnapshotID, 0, 0)}}
		// Only the recipient stages.
		for _, forged := range []string{x.sender, third} {
			in := x.in
			in.Recipient = forged
			_, err := e.s.StageReply(ctx, in)
			wantErr(t, err, ErrRequestNotFound)
		}
	}
	for _, x := range exchanges {
		owner := x.p.OwnerPrincipal
		staged, err := e.s.StageReply(ctx, x.in)
		if err != nil {
			t.Fatal(err)
		}
		want, err := ReplyDigest(ReplyDigestInput{RequestID: x.r.ID, ProjectID: x.p.ID, Sender: x.sender, Recipient: owner,
			Snapshot: x.r.Snapshot, ClaimFence: x.r.ClaimFence, Outcome: OutcomeAnswered, Text: x.answer, Citations: x.in.Citations})
		if err != nil {
			t.Fatal(err)
		}
		x.digest = staged.ReplyDigest
		if staged.ReplyDigest != want || staged.State != RequestStateAwaitingApproval || staged.EffectiveState != RequestStateAwaitingApproval ||
			staged.Reply != nil || staged.Question != "" || staged.Replayed {
			t.Fatalf("staged %+v, want digest %s", staged, want)
		}
		// Nothing of a draft reaches the sender, and the recipient reads it on
		// the preview only.
		if got := e.wantNoReply(x.r.ID, x.sender); got.State != RequestStateAwaitingApproval || got.Question != x.question {
			t.Fatalf("sender: %+v", got)
		}
		e.wantNoReply(x.r.ID, owner)
		for _, forged := range []string{x.sender, third} {
			got, err := e.s.GetReplyPreviewFor(ctx, x.r.ID, forged)
			if err != ErrRequestNotFound || !reflect.DeepEqual(got, ReplyPreview{}) { //nolint:errorlint // byte-identical is the claim
				t.Fatalf("preview by %s: %+v %v", forged, got, err)
			}
			_, err = e.s.ApproveReply(ctx, x.r.ID, forged, x.digest)
			wantErr(t, err, ErrRequestNotFound)
			_, err = e.s.RejectReply(ctx, x.r.ID, forged, x.digest)
			wantErr(t, err, ErrRequestNotFound)
		}
		before := e.dump()
		preview, err := e.s.GetReplyPreviewFor(ctx, x.r.ID, owner)
		if err != nil {
			t.Fatal(err)
		}
		q := preview.Request
		if preview.AuthorityLost || q.Question != x.question || q.Reply == nil || q.Reply.Text != x.answer || q.Reply.Outcome != OutcomeAnswered ||
			q.Reply.Digest != x.digest || q.ReplyDigest != x.digest || q.Reply.ApprovedAt != nil || !slices.Equal(q.Reply.Citations, x.in.Citations) ||
			q.SenderPrincipal != x.sender || q.RecipientPrincipal != owner || q.Snapshot != x.r.Snapshot || q.ClaimFence != x.r.ClaimFence ||
			q.Evidence.GrantID == "" {
			t.Fatalf("preview %+v %+v", q, q.Reply)
		}
		facts := ProjectFacts{ID: x.p.ID, Title: x.p.Title, OwnerPrincipal: owner, OwnerTenant: x.p.OwnerTenant, AuthorityRevision: 1}
		if preview.Project != facts {
			t.Fatalf("project %+v", preview.Project)
		}
		if len(preview.Cited) != 1 || preview.Cited[0].SourceID != x.in.Citations[0].SourceID || preview.Cited[0].Path == "" {
			t.Fatalf("cited %+v", preview.Cited)
		}
		if e.dump() != before {
			t.Fatal("a preview changed something")
		}
		// Another draft's digest approves nothing.
		_, err = e.s.ApproveReply(ctx, x.r.ID, owner, ContentSHA256([]byte("other")))
		wantErr(t, err, ErrDigestMismatch)
		_, err = e.s.ApproveReply(ctx, x.r.ID, owner, "")
		wantErr(t, err, ErrInvalid)
		if e.dump() != before {
			t.Fatal("a refused approval changed something")
		}
		approved, err := e.s.ApproveReply(ctx, x.r.ID, owner, x.digest)
		if err != nil || approved.State != RequestStateCompleted || approved.ReplyDigest != x.digest || approved.Reply != nil ||
			approved.Question != "" || approved.EndedAt == nil || approved.LeaseExpiresAt != nil || approved.Replayed {
			t.Fatalf("approve: %+v %v", approved, err)
		}
		got, err := e.s.RequestStatus(ctx, x.r.ID, x.sender)
		if err != nil || got.State != RequestStateCompleted || got.Question != x.question || got.Reply == nil || got.Reply.Text != x.answer ||
			got.Reply.Digest != x.digest || got.ReplyDigest != x.digest || got.Reply.Outcome != OutcomeAnswered ||
			!slices.Equal(got.Reply.Citations, x.in.Citations) || got.Reply.ApprovedAt == nil || !got.Reply.ApprovedAt.Equal(e.clock()) ||
			got.Snapshot != x.r.Snapshot || got.Evidence.GrantID == "" {
			t.Fatalf("sender after approval: %+v %+v %v", got, got.Reply, err)
		}
		if got := e.wantNoReply(x.r.ID, owner); got.State != RequestStateCompleted || got.Question != "" {
			t.Fatalf("recipient after approval: %+v", got)
		}
		_, err = e.s.RequestStatus(ctx, x.r.ID, third)
		wantErr(t, err, ErrRequestNotFound)
		// A completed request still shows its recipient what was approved.
		after, err := e.s.GetReplyPreviewFor(ctx, x.r.ID, owner)
		if err != nil || after.Request.Reply == nil || after.Request.Reply.Text != x.answer || after.Request.State != RequestStateCompleted {
			t.Fatalf("preview of a completed request: %+v %v", after, err)
		}
		for _, kind := range []string{"request_reply_staged", "request_completed"} {
			if n := e.events(x.r.ID, kind); n != 1 {
				t.Fatalf("%d %s events", n, kind)
			}
		}
	}
	// No content reaches an event.
	var events string
	if err := e.s.pool.QueryRow(ctx, `SELECT string_agg(row_to_json(v)::text, E'\n') FROM collab_events v`).Scan(&events); err != nil {
		t.Fatal(err)
	}
	for _, x := range exchanges {
		for _, secret := range []string{x.question, x.answer, x.digest, x.in.Citations[0].SourceID, x.in.Citations[0].ContentSHA256, "docs/adr.md", OutcomeAnswered} {
			if strings.Contains(events, secret) {
				t.Errorf("an event holds %q", secret)
			}
		}
	}
}

// What a reply may not be is refused and nothing of it is stored.
func TestPGStageReplyRefusals(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	elsewhere, _ := e.pair()
	r := e.start(e.claim(e.ask(p, b)))
	foreign := e.ask(elsewhere, e.sender(elsewhere))
	good := e.sentinelReply(r)
	cite := good.Citations[0]
	one := func(change func(c *Citation)) func(*ReplyInput) {
		return func(in *ReplyInput) {
			c := cite
			change(&c)
			in.Citations = []Citation{cite, c}
		}
	}
	const secret = `password = "hunter2hunter2"`
	before := e.dump()
	for name, c := range map[string]struct {
		change func(in *ReplyInput)
		want   error
	}{
		"outcome":                   {func(in *ReplyInput) { in.Outcome = "maybe" }, ErrInvalid},
		"answered without citation": {func(in *ReplyInput) { in.Citations = nil }, ErrInvalid},
		"empty text":                {func(in *ReplyInput) { in.Text = "" }, ErrInvalid},
		"text not UTF-8":            {func(in *ReplyInput) { in.Text = "\xff" }, ErrInvalid},
		"no fence":                  {func(in *ReplyInput) { in.ClaimFence = 0 }, ErrInvalid},
		"text too large":            {func(in *ReplyInput) { in.Text = strings.Repeat("a", MaxReplyBytes+1) }, ErrContentTooLarge},
		"too many citations": {func(in *ReplyInput) { in.Citations = slices.Repeat([]Citation{cite}, MaxReplyCitations+1) },
			ErrContentTooLarge},
		"range backwards":    {one(func(c *Citation) { c.StartLine, c.EndLine = 3, 2 }), ErrCitationInvalid},
		"range from zero":    {one(func(c *Citation) { c.StartLine = 0 }), ErrCitationInvalid},
		"range without end":  {one(func(c *Citation) { c.EndLine = 0 }), ErrCitationInvalid},
		"negative range":     {one(func(c *Citation) { c.StartLine, c.EndLine = -1, -1 }), ErrCitationInvalid},
		"source not UTF-8":   {one(func(c *Citation) { c.SourceID = "\xff" }), ErrCitationInvalid},
		"range past the end": {one(func(c *Citation) { c.EndLine = 4 }), ErrCitationInvalid},
		"wrong digest":       {one(func(c *Citation) { c.ContentSHA256 = ContentSHA256(nil) }), ErrCitationInvalid},
		"source of another project": {func(in *ReplyInput) {
			in.Citations = []Citation{e.gate.cite(foreign.Snapshot.SnapshotID, 1, 1)}
		}, ErrCitationInvalid},
		"prohibited text": {func(in *ReplyInput) { in.Text = "use " + secret }, ErrProhibitedContent},
		"NUL in text":     {func(in *ReplyInput) { in.Text = "a\x00b" }, ErrProhibitedContent},
		// A shape is refused ahead of anything the record could say.
		"text not UTF-8 under another fence": {func(in *ReplyInput) { in.Text, in.ClaimFence = "\xff", in.ClaimFence+1 }, ErrInvalid},
		"source not UTF-8 under another fence": {func(in *ReplyInput) {
			one(func(c *Citation) { c.SourceID = "\xff" })(in)
			in.ClaimFence++
		}, ErrCitationInvalid},
		"content digest not UTF-8 under another fence": {func(in *ReplyInput) {
			one(func(c *Citation) { c.ContentSHA256 = "\xff" })(in)
			in.ClaimFence++
		}, ErrCitationInvalid},
		"range past exact integers under another fence": {func(in *ReplyInput) {
			one(func(c *Citation) { c.EndLine = maxExactInteger + 1 })(in)
			in.ClaimFence++
		}, ErrCitationInvalid},
		// No claim ever has this fence, so it is a shape and not a stale one.
		"fence past exact integers": {func(in *ReplyInput) { in.ClaimFence = maxExactInteger + 1 }, ErrInvalid},
		// State and fence come before content.
		"prohibited text under another fence": {func(in *ReplyInput) { in.Text, in.ClaimFence = secret, in.ClaimFence+1 }, ErrStaleFence},
	} {
		in := good
		in.Citations = slices.Clone(good.Citations)
		c.change(&in)
		got, err := e.s.StageReply(ctx, in)
		if !errors.Is(err, c.want) || got != (Request{}) {
			t.Errorf("%s: %+v %v, want %v", name, got, err, c.want)
		}
		if err != nil && strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: the refusal repeats the text: %v", name, err)
		}
		if e.dump() != before {
			t.Fatalf("%s changed something", name)
		}
	}
	// A gate that answers without the source of a citation has not verified it.
	for name, answer := range map[string]func([]Source, error) ([]Source, error){
		"no source": func([]Source, error) ([]Source, error) { return nil, nil },
		"another digest": func(s []Source, err error) ([]Source, error) {
			s[0].ContentSHA256 = ContentSHA256(nil)
			return s, err
		},
	} {
		e.gate.onVerify(answer)
		if _, err := e.s.StageReply(ctx, good); err == nil || errors.Is(err, ErrCitationInvalid) {
			t.Errorf("%s: %v", name, err)
		}
		if e.dump() != before {
			t.Fatalf("%s changed something", name)
		}
	}
	e.gate.onVerify(nil)
	// A reply without evidence cites nothing.
	in := good
	in.Outcome, in.Citations = OutcomeInsufficientEvidence, nil
	staged, err := e.s.StageReply(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	preview, err := e.s.GetReplyPreviewFor(ctx, r.ID, p.OwnerPrincipal)
	if err != nil || preview.Request.Reply == nil || len(preview.Request.Reply.Citations) != 0 || preview.Cited != nil ||
		preview.Request.Reply.Outcome != OutcomeInsufficientEvidence {
		t.Fatalf("%+v %v", preview, err)
	}
	if _, err := e.s.ApproveReply(ctx, r.ID, p.OwnerPrincipal, staged.ReplyDigest); err != nil {
		t.Fatal(err)
	}
}

// A retry after a lost answer, on any replica, finds the stored draft; another
// reply under the fence does not replace it.
func TestPGStageReplyReplayAndConflict(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	r := e.start(e.claim(e.ask(p, b)))
	in := e.sentinelReply(r)
	in.Citations = []Citation{in.Citations[0], e.gate.cite(r.Snapshot.SnapshotID, 3, 3)}

	// The call dies ahead of its commit: nothing is stored and the same fence
	// stages it.
	before := e.dump()
	cancelled, cancel := context.WithCancel(ctx)
	defer cancel()
	e.s.fenceHook = func(point string) {
		if point == fencePointBeforeCommit {
			cancel()
		}
	}
	if _, err := e.s.StageReply(cancelled, in); err == nil {
		t.Fatal("a cancelled staging succeeded")
	}
	e.s.fenceHook = nil
	if e.dump() != before {
		t.Fatal("a failed staging changed something")
	}
	first, err := e.s.StageReply(ctx, in)
	if err != nil {
		t.Fatal(err)
	}

	other := e.replica(true)
	changes := map[string]func(in *ReplyInput){
		"text":           func(in *ReplyInput) { in.Text += "." },
		"outcome":        func(in *ReplyInput) { in.Outcome = OutcomeInsufficientEvidence },
		"citation order": func(in *ReplyInput) { in.Citations = []Citation{in.Citations[1], in.Citations[0]} },
		"citation range": func(in *ReplyInput) {
			in.Citations = []Citation{in.Citations[0], e.gate.cite(r.Snapshot.SnapshotID, 2, 3)}
		},
		"prohibited": func(in *ReplyInput) { in.Text = `token = "hunter2hunter2"` },
	}
	check := func(state string, conflict error) {
		t.Helper()
		// The lease and its time no longer matter to a replay.
		e.advance(RequestRunningLease)
		before := e.dump()
		got, err := other.StageReply(ctx, in)
		if err != nil || !got.Replayed || got.State != state || got.ReplyDigest != first.ReplyDigest || got.Question != "" || got.Reply != nil {
			t.Fatalf("%s replay: %+v %v", state, got, err)
		}
		for name, change := range changes {
			x := in
			x.Citations = slices.Clone(in.Citations)
			change(&x)
			if _, err := other.StageReply(ctx, x); !errors.Is(err, conflict) {
				t.Errorf("%s, other %s: %v, want %v", state, name, err, conflict)
			}
		}
		x := in
		x.ClaimFence++
		want := ErrStaleFence
		if state == RequestStateCompleted {
			want = ErrRequestClosed
		}
		_, err = other.StageReply(ctx, x)
		wantErr(t, err, want)
		if e.dump() != before {
			t.Fatalf("%s: a replay or refusal changed something", state)
		}
	}
	check(RequestStateAwaitingApproval, ErrIdempotencyConflict)
	if _, err := e.s.ApproveReply(ctx, r.ID, p.OwnerPrincipal, first.ReplyDigest); err != nil {
		t.Fatal(err)
	}
	check(RequestStateCompleted, ErrRequestClosed)
	// An approval that is repeated replays, and only with its own digest.
	before = e.dump()
	again, err := other.ApproveReply(ctx, r.ID, p.OwnerPrincipal, first.ReplyDigest)
	if err != nil || !again.Replayed || again.State != RequestStateCompleted || again.ReplyDigest != first.ReplyDigest {
		t.Fatalf("approve replay: %+v %v", again, err)
	}
	_, err = other.ApproveReply(ctx, r.ID, p.OwnerPrincipal, ContentSHA256(nil))
	wantErr(t, err, ErrRequestClosed)
	if e.dump() != before {
		t.Fatal("an approval replay changed something")
	}
}

// A rejected draft is deleted and its request starts over: the old key takes a
// new fence and the old fence holds nothing.
func TestPGRejectReply(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	r := e.ask(p, b)
	claimKey := key()
	claimed, err := e.s.Claim(ctx, ClaimInput{RequestID: r.ID, Recipient: p.OwnerPrincipal, IdempotencyKey: claimKey})
	if err != nil {
		t.Fatal(err)
	}
	old := e.sentinelReply(e.start(claimed))
	staged, err := e.s.StageReply(ctx, old)
	if err != nil {
		t.Fatal(err)
	}
	before := e.dump()
	_, err = e.s.RejectReply(ctx, r.ID, p.OwnerPrincipal, ContentSHA256(nil))
	wantErr(t, err, ErrDigestMismatch)
	_, err = e.s.RejectReply(ctx, r.ID, p.OwnerPrincipal, "sha256:")
	wantErr(t, err, ErrInvalid)
	if e.dump() != before {
		t.Fatal("a refused rejection changed something")
	}
	got, err := e.s.RejectReply(ctx, r.ID, p.OwnerPrincipal, staged.ReplyDigest)
	if err != nil || got.State != RequestStatePending || got.EffectiveState != RequestStatePending || got.Question != "" || got.Reply != nil ||
		got.ReplyDigest != "" || got.StartedAt != nil || got.LeaseExpiresAt != nil || got.ClaimFence != claimed.ClaimFence {
		t.Fatalf("reject: %+v %v", got, err)
	}
	row := e.row(r.ID)
	if row.claimKey != nil || row.startedAt != nil || row.leaseExpiresAt != nil || row.question == nil || e.replyDigest(r.ID) != nil {
		t.Fatalf("left %+v", row)
	}
	var left bool
	if err := e.s.pool.QueryRow(ctx, `SELECT reply_outcome IS NOT NULL OR reply_text IS NOT NULL OR reply_citations IS NOT NULL
		FROM collab_requests WHERE id = $1`, r.ID).Scan(&left); err != nil || left {
		t.Fatalf("draft left: %v %v", left, err)
	}
	preview, err := e.s.GetReplyPreviewFor(ctx, r.ID, p.OwnerPrincipal)
	if err != nil || preview.Request.Reply != nil || preview.Request.ReplyDigest != "" || preview.Cited != nil {
		t.Fatalf("preview without a draft: %+v %v", preview, err)
	}
	_, err = e.s.RejectReply(ctx, r.ID, p.OwnerPrincipal, staged.ReplyDigest)
	wantErr(t, err, ErrStateConflict)
	_, err = e.s.StageReply(ctx, old)
	wantErr(t, err, ErrStaleFence)
	again, err := e.s.Claim(ctx, ClaimInput{RequestID: r.ID, Recipient: p.OwnerPrincipal, IdempotencyKey: claimKey})
	if err != nil || again.Replayed || again.ClaimFence != claimed.ClaimFence+1 {
		t.Fatalf("claim with the old key: %+v %v", again, err)
	}
	_, err = e.s.StageReply(ctx, old)
	wantErr(t, err, ErrStateConflict) // claimed, not running
	again = e.start(again)
	_, err = e.s.StageReply(ctx, old)
	wantErr(t, err, ErrStaleFence)
	// The same text under the new fence is another draft.
	if next := e.stage(again); next.ReplyDigest == staged.ReplyDigest {
		t.Fatal("two fences share a digest")
	}
}

// A rejection only takes content away: it needs no authority, snapshot, turn or
// enabled operation.
func TestPGRejectReplyNeedsNoAuthority(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	dark := e.replica(false)
	p := e.shared(e.owner)
	b := e.sender(p)
	r, digest := e.awaiting(p, b)
	q := e.shared(e.owner)
	darkRequest, darkDigest := e.awaiting(q, e.sender(q))
	if _, err := e.s.ArchiveProject(ctx, p.ID, e.owner); err != nil {
		t.Fatal(err)
	}
	e.roles.set(nil, errors.New("unreadable"))
	e.gate.fail(ErrSnapshotUnavailable)
	release, err := e.s.slots.acquire(ctx, p.ID, e.s.globalFenceSlots, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	_, err = e.s.GetReplyPreviewFor(ctx, r.ID, e.owner)
	wantErr(t, err, ErrBusy)
	_, err = e.s.ApproveReply(ctx, r.ID, e.owner, digest)
	wantErr(t, err, ErrBusy)
	if got, err := e.s.RejectReply(ctx, r.ID, e.owner, digest); err != nil || got.State != RequestStatePending {
		t.Fatalf("reject in an archived project: %+v %v", got, err)
	}
	if got, err := dark.RejectReply(ctx, darkRequest.ID, e.owner, darkDigest); err != nil || got.State != RequestStatePending {
		t.Fatalf("reject on a store without the operation: %+v %v", got, err)
	}
}

// What cannot be read is neither held nor lost: no reply is staged, shown,
// approved or released, and nothing changes.
func TestPGUnobservedAuthorityStopsReplies(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	running := e.start(e.claim(e.ask(p, b)))
	waiting, digest := e.awaiting(p, b)
	done, doneDigest := e.completed(p, e.sender(p))
	doneSender := e.row(done.ID).sender
	calls := map[string]func() error{
		"stage": func() error { _, err := e.s.StageReply(ctx, e.sentinelReply(running)); return err },
		"preview": func() error {
			got, err := e.s.GetReplyPreviewFor(ctx, waiting.ID, p.OwnerPrincipal)
			if !reflect.DeepEqual(got, ReplyPreview{}) {
				t.Errorf("a failed preview released %+v", got)
			}
			return err
		},
		"preview of a completed one": func() error {
			got, err := e.s.GetReplyPreviewFor(ctx, done.ID, p.OwnerPrincipal)
			if !reflect.DeepEqual(got, ReplyPreview{}) {
				t.Errorf("a failed preview released %+v", got)
			}
			return err
		},
		"approve": func() error { _, err := e.s.ApproveReply(ctx, waiting.ID, p.OwnerPrincipal, digest); return err },
		"approve replay": func() error {
			_, err := e.s.ApproveReply(ctx, done.ID, p.OwnerPrincipal, doneDigest)
			return err
		},
		"release": func() error {
			got, err := e.s.RequestStatus(ctx, done.ID, doneSender)
			if got != (Request{}) {
				t.Errorf("a failed status released %+v", got)
			}
			return err
		},
	}
	boom := errors.New("snapshot read broke")
	for name, c := range map[string]struct {
		set  func()
		want error
	}{
		"snapshot unavailable": {func() { e.gate.fail(ErrSnapshotUnavailable) }, ErrSnapshotUnavailable},
		"snapshot read error":  {func() { e.gate.fail(boom) }, boom},
		"role unreadable":      {func() { e.roles.set(nil, errors.New("unreadable")) }, ErrOwnerRoleUnavailable},
	} {
		c.set()
		before := e.dump()
		for call, run := range calls {
			if err := run(); !errors.Is(err, c.want) {
				t.Errorf("%s / %s: %v", name, call, err)
			}
		}
		if e.dump() != before {
			t.Fatalf("%s changed something", name)
		}
		e.gate.fail(nil)
		e.roles.set([][]string{{"owner"}}, nil)
	}
	// Citations that cannot be verified, or no longer verify, stop what needs
	// them.
	for name, want := range map[string]error{"unreadable": boom, "invalid": ErrCitationInvalid} {
		e.gate.onVerify(func([]Source, error) ([]Source, error) { return nil, want })
		before := e.dump()
		for _, call := range []string{"stage", "preview", "preview of a completed one", "approve"} {
			if err := calls[call](); !errors.Is(err, want) {
				t.Errorf("citations %s / %s: %v", name, call, err)
			}
		}
		if e.dump() != before {
			t.Fatalf("citations %s changed something", name)
		}
	}
}

// A stored reply is released and approved only if it is whole and still matches
// its digest; it can still be rejected.
func TestPGStoredReplyIsVerified(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	tampering := map[string]struct {
		sql      string
		mismatch bool
	}{
		"text":            {`reply_text = 'ANOTHER'`, true},
		"outcome":         {`reply_outcome = 'insufficient_evidence'`, true},
		"citations":       {`reply_citations = '[]'`, true},
		"fence":           {`claim_fence = claim_fence + 1`, true},
		"no citations":    {`reply_citations = NULL`, false},
		"no text":         {`reply_text = NULL`, false},
		"no digest":       {`reply_digest = NULL`, false},
		"broken citation": {`reply_citations = '{"a":1}'`, false},
	}
	for name, c := range tampering {
		p, b := e.pair()
		waiting, digest := e.awaiting(p, b)
		done, doneDigest := e.completed(p, b)
		e.exec(`UPDATE collab_requests SET `+c.sql+` WHERE id = ANY($1)`, []string{waiting.ID, done.ID})
		before := e.dump()
		for call, run := range map[string]func() (bool, error){
			"preview": func() (bool, error) {
				got, err := e.s.GetReplyPreviewFor(ctx, waiting.ID, p.OwnerPrincipal)
				return !reflect.DeepEqual(got, ReplyPreview{}), err
			},
			"approve": func() (bool, error) {
				got, err := e.s.ApproveReply(ctx, waiting.ID, p.OwnerPrincipal, digest)
				return got != (Request{}), err
			},
			"approve replay": func() (bool, error) {
				got, err := e.s.ApproveReply(ctx, done.ID, p.OwnerPrincipal, doneDigest)
				return got != (Request{}), err
			},
			"release": func() (bool, error) {
				got, err := e.s.RequestStatus(ctx, done.ID, b)
				return got != (Request{}), err
			},
		} {
			released, err := run()
			if released || err == nil || errors.Is(err, ErrDigestMismatch) != c.mismatch {
				// A replay without a stored digest has nothing to compare.
				if name == "no digest" && call == "approve replay" && !released && err != nil {
					continue
				}
				t.Errorf("%s / %s: released %v, %v", name, call, released, err)
			}
		}
		if e.dump() != before {
			t.Fatalf("%s changed something", name)
		}
	}
	// A completed request that was never approved releases nothing.
	p, b := e.pair()
	done, _ := e.completed(p, b)
	e.exec(`UPDATE collab_requests SET reply_approved_at = NULL WHERE id = $1`, done.ID)
	if got, err := e.s.RequestStatus(ctx, done.ID, b); err == nil || got != (Request{}) {
		t.Fatalf("unapproved: %+v %v", got, err)
	}
	// A draft that no longer matches can be thrown away.
	p, b = e.pair()
	waiting, digest := e.awaiting(p, b)
	e.exec(`UPDATE collab_requests SET reply_text = 'ANOTHER' WHERE id = $1`, waiting.ID)
	if _, err := e.s.RejectReply(ctx, waiting.ID, p.OwnerPrincipal, digest); err != nil {
		t.Fatal(err)
	}
}

// A draft that screening refuses now is not approved, however it got there.
func TestPGApproveScreensAgain(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	r, _ := e.awaiting(p, b)
	const text = `password = "hunter2hunter2"`
	view := e.row(r.ID)
	in := e.sentinelReply(r)
	digest, err := replyDigest(view.view(e.clock()), Reply{Outcome: in.Outcome, Text: text, Citations: in.Citations})
	if err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE collab_requests SET reply_text = $2, reply_digest = $3 WHERE id = $1`, r.ID, text, digest)
	before := e.dump()
	_, err = e.s.ApproveReply(ctx, r.ID, p.OwnerPrincipal, digest)
	wantErr(t, err, ErrProhibitedContent)
	if e.dump() != before {
		t.Fatal("a refused approval changed something")
	}
}

// The deadline ends a draft that nobody decided, and time ends the content of
// an approved reply.
func TestPGReplyAndTime(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	r, digest := e.awaiting(p, b)
	in := e.sentinelReply(r)
	// A lapsed lease ends no draft.
	e.advance(RequestRunningLease)
	if got := e.wantNoReply(r.ID, b); got.EffectiveState != RequestStateAwaitingApproval {
		t.Fatalf("%+v", got)
	}
	e.advance(DefaultRequestDeadline - RequestRunningLease)
	before := e.dump()
	_, err := e.s.ApproveReply(ctx, r.ID, p.OwnerPrincipal, digest)
	wantErr(t, err, ErrRequestClosed)
	_, err = e.s.RejectReply(ctx, r.ID, p.OwnerPrincipal, digest)
	wantErr(t, err, ErrRequestClosed)
	_, err = e.s.StageReply(ctx, in)
	wantErr(t, err, ErrRequestClosed)
	if got := e.wantNoReply(r.ID, b); got.EffectiveState != StateExpired {
		t.Fatalf("%+v", got)
	}
	preview, err := e.s.GetReplyPreviewFor(ctx, r.ID, p.OwnerPrincipal)
	if err != nil || preview.Request.EffectiveState != StateExpired || preview.Request.Reply == nil {
		t.Fatalf("preview: %+v %v", preview, err)
	}
	if e.dump() != before {
		t.Fatal("an expired draft changed")
	}

	p, b = e.pair()
	done, doneDigest := e.completed(p, b)
	doneIn := e.sentinelReply(done)
	e.advance(RequestContentRetention)
	e.exec(`UPDATE collab_grants SET expires_at = $1 WHERE state = 'active'`, e.clock().Add(time.Hour))
	if _, err := e.s.PurgeRequestContent(ctx); err != nil {
		t.Fatal(err)
	}
	if got := e.wantNoReply(done.ID, b); got.State != RequestStateCompleted || got.Question != "" {
		t.Fatalf("after retention: %+v", got)
	}
	got, err := e.s.GetReplyPreviewFor(ctx, done.ID, p.OwnerPrincipal)
	if err != nil || got.Request.Reply != nil || got.Cited != nil {
		t.Fatalf("preview after retention: %+v %v", got, err)
	}
	before = e.dump()
	_, err = e.s.ApproveReply(ctx, done.ID, p.OwnerPrincipal, doneDigest)
	wantErr(t, err, ErrRequestClosed)
	_, err = e.s.StageReply(ctx, doneIn)
	wantErr(t, err, ErrRequestClosed)
	if e.dump() != before {
		t.Fatal("a purged reply changed")
	}
}

// A revocation and a reply operation hold the same project row: whichever
// commits first, nothing is staged, shown, approved or released after the
// revocation returned.
func TestPGRevokeVersusReply(t *testing.T) {
	ctx := context.Background()
	type call struct {
		prepare func(e *inboxEnv, p Project, sender string) (request string, run func() error)
		// after is what the call answers once it ran again after the
		// revocation: reads answer the lost request, writes find it closed or
		// lose it themselves.
		after error
	}
	// lostOr turns a released view of a request into the answer the test wants.
	lostOr := func(q Request, err error) error {
		if err != nil {
			return err
		}
		if q.State == RequestStateAuthorityLost {
			if q.Reply != nil || q.Question != "" || q.ReplyDigest != "" {
				return errors.New("a lost request released content")
			}
			return ErrAuthorityLost
		}
		return nil
	}
	calls := map[string]call{
		"stage": {after: ErrAuthorityLost, prepare: func(e *inboxEnv, p Project, sender string) (string, func() error) {
			r := e.start(e.claim(e.ask(p, sender)))
			return r.ID, func() error { _, err := e.s.StageReply(ctx, e.sentinelReply(r)); return err }
		}},
		"preview": {after: ErrAuthorityLost, prepare: func(e *inboxEnv, p Project, sender string) (string, func() error) {
			r, _ := e.awaiting(p, sender)
			return r.ID, func() error {
				got, err := e.s.GetReplyPreviewFor(ctx, r.ID, p.OwnerPrincipal)
				if got.AuthorityLost && got.Cited != nil {
					return errors.New("a lost preview cites")
				}
				return lostOr(got.Request, err)
			}
		}},
		"preview completed": {after: ErrAuthorityLost, prepare: func(e *inboxEnv, p Project, sender string) (string, func() error) {
			r, _ := e.completed(p, sender)
			return r.ID, func() error {
				got, err := e.s.GetReplyPreviewFor(ctx, r.ID, p.OwnerPrincipal)
				if err == nil && !got.AuthorityLost && got.Request.Reply == nil {
					return errors.New("a completed request previewed no reply")
				}
				if got.AuthorityLost && got.Cited != nil {
					return errors.New("a lost preview cites")
				}
				return lostOr(got.Request, err)
			}
		}},
		"approve": {after: ErrAuthorityLost, prepare: func(e *inboxEnv, p Project, sender string) (string, func() error) {
			r, digest := e.awaiting(p, sender)
			return r.ID, func() error { _, err := e.s.ApproveReply(ctx, r.ID, p.OwnerPrincipal, digest); return err }
		}},
		"release": {after: ErrAuthorityLost, prepare: func(e *inboxEnv, p Project, sender string) (string, func() error) {
			r, _ := e.completed(p, sender)
			return r.ID, func() error {
				got, err := e.s.RequestStatus(ctx, r.ID, sender)
				if err == nil && got.State == RequestStateCompleted && got.Reply == nil {
					return errors.New("a completed request released no reply")
				}
				return lostOr(got, err)
			}
		}},
	}
	for name, c := range calls {
		setup := func(t *testing.T) (e *inboxEnv, p Project, ask Grant, id string, run func() error) {
			t.Helper()
			e = newInbox(t)
			p = e.shared(e.prn())
			b := e.member(p)
			_, ask = e.allow(p, b)
			id, run = c.prepare(e, p, b)
			return e, p, ask, id, run
		}
		t.Run(name+" first", func(t *testing.T) {
			e, p, ask, id, run := setup(t)
			atCommit, proceed := make(chan struct{}), make(chan struct{})
			var once sync.Once
			e.s.fenceHook = func(point string) {
				if point == fencePointBeforeCommit {
					once.Do(func() { close(atCommit); <-proceed })
				}
			}
			ran, revoked := make(chan error, 1), make(chan error, 1)
			go func() { ran <- run() }()
			select {
			case <-atCommit:
			case err := <-ran:
				t.Fatalf("no commit: %v", err)
			}
			go func() {
				_, _, err := e.s.RevokeGrant(ctx, ask.ID, p.OwnerPrincipal, false)
				revoked <- err
			}()
			e.waitForLockWaiter()
			select {
			case err := <-revoked:
				close(proceed)
				t.Fatalf("revoke finished while the call held the lock: %v", err)
			default:
			}
			close(proceed)
			if err := recv(t, ran); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if err := recv(t, revoked); err != nil {
				t.Fatalf("revoke: %v", err)
			}
			// The call that went first left the request open or completed: run
			// again, it finds the revocation.
			wantErr(t, run(), c.after)
			e.wantLost(id)
		})
		t.Run("revoke before "+name, func(t *testing.T) {
			e, p, ask, id, run := setup(t)
			tx := e.lockRow(p.ID)
			for _, sql := range []string{
				`UPDATE collab_grants SET state = 'revoked', revoked_at = now() WHERE id = '` + ask.ID + `'`,
				`UPDATE collab_projects SET authority_revision = authority_revision + 1 WHERE id = '` + p.ID + `'`,
			} {
				if _, err := tx.Exec(ctx, sql); err != nil {
					t.Fatal(err)
				}
			}
			ran := make(chan error, 1)
			go func() { ran <- run() }()
			e.waitForLockWaiter()
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			wantErr(t, recv(t, ran), ErrAuthorityLost)
			e.wantLost(id)
		})
	}
}
