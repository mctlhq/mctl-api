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
	"strings"
	"testing"
	"time"
)

// releaseCase is a call that releases content of a request, ready to run.
type releaseCase func(e *inboxEnv, p Project, sender string) func(context.Context) (released bool, err error)

func releaseCases() map[string]releaseCase {
	previewOf := func(e *inboxEnv, p Project, id string) func(context.Context) (bool, error) {
		return func(ctx context.Context) (bool, error) {
			got, err := e.s.GetReplyPreviewFor(ctx, id, p.OwnerPrincipal)
			return !reflect.DeepEqual(got, ReplyPreview{}), err
		}
	}
	statusOf := func(e *inboxEnv, id, caller string) func(context.Context) (bool, error) {
		return func(ctx context.Context) (bool, error) {
			got, err := e.s.RequestStatus(ctx, id, caller)
			return got != (Request{}), err
		}
	}
	claimOf := func(e *inboxEnv, r Request, claimKey string) func(context.Context) (bool, error) {
		return func(ctx context.Context) (bool, error) {
			got, err := e.s.Claim(ctx, ClaimInput{RequestID: r.ID, Recipient: r.RecipientPrincipal, IdempotencyKey: claimKey})
			return got != (Request{}), err
		}
	}
	startOf := func(e *inboxEnv, r Request) func(context.Context) (bool, error) {
		return func(ctx context.Context) (bool, error) {
			got, err := e.s.StartRequest(ctx, r.ID, r.RecipientPrincipal, r.ClaimFence)
			return got != (Request{}), err
		}
	}
	claimed := func(e *inboxEnv, p Project, sender string) (Request, string) {
		r, claimKey := e.ask(p, sender), key()
		got, err := e.s.Claim(context.Background(), ClaimInput{RequestID: r.ID, Recipient: p.OwnerPrincipal, IdempotencyKey: claimKey})
		if err != nil {
			e.t.Fatal(err)
		}
		return got, claimKey
	}
	return map[string]releaseCase{
		"ask replay": func(e *inboxEnv, p Project, sender string) func(context.Context) (bool, error) {
			in := askInput(p, sender)
			if _, err := e.s.Ask(context.Background(), in); err != nil {
				e.t.Fatal(err)
			}
			return func(ctx context.Context) (bool, error) {
				got, err := e.s.Ask(ctx, in)
				return got != (Request{}), err
			}
		},
		"status question": func(e *inboxEnv, p Project, sender string) func(context.Context) (bool, error) {
			return statusOf(e, e.ask(p, sender).ID, sender)
		},
		"status reply": func(e *inboxEnv, p Project, sender string) func(context.Context) (bool, error) {
			r, _ := e.completed(p, sender)
			return statusOf(e, r.ID, sender)
		},
		"claim": func(e *inboxEnv, p Project, sender string) func(context.Context) (bool, error) {
			return claimOf(e, e.ask(p, sender), key())
		},
		"claim replay": func(e *inboxEnv, p Project, sender string) func(context.Context) (bool, error) {
			r, claimKey := claimed(e, p, sender)
			return claimOf(e, r, claimKey)
		},
		"claim replay of a running one": func(e *inboxEnv, p Project, sender string) func(context.Context) (bool, error) {
			r, claimKey := claimed(e, p, sender)
			e.start(r)
			return claimOf(e, r, claimKey)
		},
		"start": func(e *inboxEnv, p Project, sender string) func(context.Context) (bool, error) {
			r, _ := claimed(e, p, sender)
			return startOf(e, r)
		},
		"start again": func(e *inboxEnv, p Project, sender string) func(context.Context) (bool, error) {
			r, _ := claimed(e, p, sender)
			return startOf(e, e.start(r))
		},
		"preview of a draft": func(e *inboxEnv, p Project, sender string) func(context.Context) (bool, error) {
			r, _ := e.awaiting(p, sender)
			return previewOf(e, p, r.ID)
		},
		"preview of a completed one": func(e *inboxEnv, p Project, sender string) func(context.Context) (bool, error) {
			r, _ := e.completed(p, sender)
			return previewOf(e, p, r.ID)
		},
		"preview after a rejection": func(e *inboxEnv, p Project, sender string) func(context.Context) (bool, error) {
			r, digest := e.awaiting(p, sender)
			if _, err := e.s.RejectReply(context.Background(), r.ID, p.OwnerPrincipal, digest); err != nil {
				e.t.Fatal(err)
			}
			return previewOf(e, p, r.ID)
		},
	}
}

// A release linearizes at the commit of its fence, and the end of the grants and
// of the retention of the pinned snapshot are compared with the clock again
// after it (contract C8).
func TestPGReleaseRechecksTimeAfterCommit(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	grantExpired := func(err error) bool {
		var denied *DeniedError
		return errors.As(err, &denied) && denied.Reason == ReasonGrantExpired
	}
	busy := func(err error) bool { return errors.Is(err, ErrBusy) }
	endGrant := func(operation string) func(p Project, sender string) {
		return func(p Project, sender string) {
			e.exec(`UPDATE collab_grants SET expires_at = $4 WHERE project_id = $1 AND grantee_principal = $2 AND operation = $3`,
				p.ID, sender, operation, e.clock().Add(time.Second))
		}
	}
	endSnapshot := func(after time.Duration) func(p Project, sender string) {
		return func(p Project, _ string) { e.gate.endAt(p.ID, e.clock().Add(after)) }
	}
	cases := map[string]struct {
		arrange func(p Project, sender string)
		passes  time.Duration // between the decision and the end of the commit
		refused func(error) bool
	}{
		// The control: nothing ends before the commit.
		"nothing ends":          {func(Project, string) {}, time.Second, nil},
		"query grant ends":      {endGrant(OperationQuery), time.Second, grantExpired},
		"ask grant ends":        {endGrant(OperationAsk), time.Second, grantExpired},
		"retention ends":        {endSnapshot(time.Second), time.Second, busy},
		"retention ends late":   {endSnapshot(3 * time.Second), 3 * time.Second, busy},
		"commit comes too late": {func(Project, string) {}, admissionWindow + time.Millisecond, busy},
	}
	for path, prepare := range releaseCases() {
		for name, c := range cases {
			p, b := e.pair()
			run := prepare(e, p, b)
			c.arrange(p, b)
			e.s.fenceHook = func(point string) {
				if point == fencePointBeforeCommit {
					e.advance(c.passes)
				}
			}
			released, err := run(ctx)
			e.s.fenceHook = nil
			switch {
			case c.refused == nil:
				if !released || err != nil {
					t.Errorf("%s / %s: released %v, %v", path, name, released, err)
				}
			case released || err == nil || !c.refused(err):
				t.Errorf("%s / %s: released %v, %v", path, name, released, err)
			}
		}
	}
}

// A refused or cancelled request is over: its preview is that and nothing else,
// whatever authority is left or can be read.
func TestPGPreviewOfAnEndedRequestTellsNothing(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	refused, _ := e.awaiting(p, b)
	if _, err := e.s.RefuseRequest(ctx, refused.ID, p.OwnerPrincipal, RefusalDeclined); err != nil {
		t.Fatal(err)
	}
	cancelled := e.ask(p, b)
	if _, err := e.s.CancelRequest(ctx, cancelled.ID, b); err != nil {
		t.Fatal(err)
	}
	check := func(when string) {
		t.Helper()
		before := e.dump()
		for _, id := range []string{refused.ID, cancelled.ID} {
			got, err := e.s.GetReplyPreviewFor(ctx, id, p.OwnerPrincipal)
			if !errors.Is(err, ErrRequestClosed) || !reflect.DeepEqual(got, ReplyPreview{}) {
				t.Errorf("%s: %+v %v", when, got, err)
			}
			_, err = e.s.GetReplyPreviewFor(ctx, id, b)
			wantErr(t, err, ErrRequestNotFound)
		}
		if e.dump() != before {
			t.Fatalf("%s: a preview changed something", when)
		}
	}
	check("with authority")
	if _, err := e.s.RemoveMember(ctx, p.ID, b, p.OwnerPrincipal); err != nil {
		t.Fatal(err)
	}
	check("sender removed")
	e.roles.set([][]string{{"viewer"}}, nil)
	check("owner role lost")
	e.gate.fail(ErrSnapshotUnavailable)
	check("snapshot unreadable")
}

// The preview of a request that is not over shows its question, draft or none:
// the decide page of a rejected reply is opened again.
func TestPGPreviewWithoutADraftShowsTheQuestion(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	r := e.ask(p, b)
	check := func(state string) {
		t.Helper()
		got, err := e.s.GetReplyPreviewFor(ctx, r.ID, p.OwnerPrincipal)
		if err != nil || got.Request.State != state || got.Request.Question != askInput(p, b).Question || got.Request.Reply != nil ||
			got.Request.ReplyDigest != "" || got.Cited != nil || got.Project.Title != p.Title {
			t.Fatalf("%s: %+v %v", state, got, err)
		}
	}
	check(RequestStatePending)
	claimed := e.claim(r)
	check(RequestStateClaimed)
	running := e.start(claimed)
	check(RequestStateRunning)
	if _, err := e.s.RejectReply(ctx, r.ID, p.OwnerPrincipal, e.stage(running).ReplyDigest); err != nil {
		t.Fatal(err)
	}
	check(RequestStatePending)
}

// Content a request must hold in its state, within the retention, is never read
// as none.
func TestPGIncompleteStoredContentIsAFailedRead(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	incomplete := func(where string, released bool, err error) {
		t.Helper()
		if released || err == nil || errors.Is(err, ErrDigestMismatch) || errors.Is(err, ErrRequestClosed) ||
			errors.Is(err, ErrIdempotencyConflict) || errors.Is(err, ErrStaleFence) || errors.Is(err, ErrStateConflict) {
			t.Errorf("%s: released %v, %v", where, released, err)
		}
	}
	status := func(id, caller string) (bool, error) {
		got, err := e.s.RequestStatus(ctx, id, caller)
		return got != (Request{}), err
	}
	preview := func(id, owner string) (bool, error) {
		got, err := e.s.GetReplyPreviewFor(ctx, id, owner)
		return !reflect.DeepEqual(got, ReplyPreview{}), err
	}
	const noReply = `reply_outcome = NULL, reply_text = NULL, reply_citations = NULL, reply_digest = NULL`

	// A completed request that lost its reply, and one that lost all content.
	for name, set := range map[string]string{
		"completed without a reply":    noReply,
		"completed without content":    noReply + `, question = NULL`,
		"completed without a question": `question = NULL`,
		"completed without approval":   `reply_approved_at = NULL`,
		"completed without an outcome": `reply_outcome = NULL`,
		"citations null":               `reply_citations = 'null'`,
	} {
		p, b := e.pair()
		r := e.start(e.claim(e.ask(p, b)))
		in := e.sentinelReply(r)
		in.Outcome, in.Citations = OutcomeInsufficientEvidence, nil
		staged, err := e.s.StageReply(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.s.ApproveReply(ctx, r.ID, p.OwnerPrincipal, staged.ReplyDigest); err != nil {
			t.Fatal(err)
		}
		e.exec(`UPDATE collab_requests SET `+set+` WHERE id = $1`, r.ID)
		before := e.dump()
		released, err := status(r.ID, b)
		incomplete(name+" / status", released, err)
		released, err = preview(r.ID, p.OwnerPrincipal)
		incomplete(name+" / preview", released, err)
		got, err := e.s.ApproveReply(ctx, r.ID, p.OwnerPrincipal, staged.ReplyDigest)
		incomplete(name+" / approve", got != (Request{}), err)
		got, err = e.s.StageReply(ctx, in)
		incomplete(name+" / stage", got != (Request{}), err)
		if e.dump() != before {
			t.Fatalf("%s changed something", name)
		}
	}

	// A draft that lost its reply or its question.
	for name, set := range map[string]string{
		"waiting without a reply":    noReply,
		"waiting without content":    noReply + `, question = NULL`,
		"waiting without a question": `question = NULL`,
		"waiting without an outcome": `reply_outcome = NULL`,
	} {
		p, b := e.pair()
		r, digest := e.awaiting(p, b)
		e.exec(`UPDATE collab_requests SET `+set+` WHERE id = $1`, r.ID)
		before := e.dump()
		released, err := preview(r.ID, p.OwnerPrincipal)
		incomplete(name+" / preview", released, err)
		got, err := e.s.ApproveReply(ctx, r.ID, p.OwnerPrincipal, digest)
		incomplete(name+" / approve", got != (Request{}), err)
		got, err = e.s.StageReply(ctx, e.sentinelReply(r))
		incomplete(name+" / stage", got != (Request{}), err)
		if e.dump() != before {
			t.Fatalf("%s changed something", name)
		}
	}

	// An open request that lost its question, or holds a reply it cannot have.
	for name, set := range map[string]string{
		"question deleted": `question = NULL`,
		"question empty":   `question = ''`,
	} {
		p, b := e.pair()
		in := askInput(p, b)
		r, err := e.s.Ask(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		claimKey := key()
		claim := ClaimInput{RequestID: r.ID, Recipient: p.OwnerPrincipal, IdempotencyKey: claimKey}
		e.exec(`UPDATE collab_requests SET `+set+` WHERE id = $1`, r.ID)
		before := e.dump()
		released, err := status(r.ID, b)
		incomplete(name+" / status", released, err)
		released, err = preview(r.ID, p.OwnerPrincipal)
		incomplete(name+" / preview", released, err)
		got, err := e.s.Ask(ctx, in)
		incomplete(name+" / ask replay", got != (Request{}), err)
		got, err = e.s.Claim(ctx, claim)
		incomplete(name+" / claim", got != (Request{}), err)
		if e.dump() != before {
			t.Fatalf("%s changed something", name)
		}
		e.exec(`UPDATE collab_requests SET question = $2 WHERE id = $1`, r.ID, in.Question)
		claimed, err := e.s.Claim(ctx, claim)
		if err != nil {
			t.Fatal(err)
		}
		e.exec(`UPDATE collab_requests SET `+set+` WHERE id = $1`, r.ID)
		before = e.dump()
		got, err = e.s.Claim(ctx, claim)
		incomplete(name+" / claim replay", got != (Request{}), err)
		got, err = e.s.StartRequest(ctx, r.ID, p.OwnerPrincipal, claimed.ClaimFence)
		incomplete(name+" / start", got != (Request{}), err)
		if e.dump() != before {
			t.Fatalf("%s changed something", name)
		}
	}
	p, b := e.pair()
	r, _ := e.awaiting(p, b)
	e.exec(`UPDATE collab_requests SET state = 'running', lease_expires_at = $2 WHERE id = $1`, r.ID, e.clock().Add(time.Hour))
	released, err := preview(r.ID, p.OwnerPrincipal)
	incomplete("a running request with a reply / preview", released, err)

	// Any one column of a reply is a part of one, never none.
	for _, set := range []string{
		`reply_outcome = 'answered'`,
		`reply_text = 'ANOTHER'`,
		`reply_citations = '[]'`,
		`reply_digest = 'ANOTHER'`,
	} {
		p, b := e.pair()
		r := e.start(e.claim(e.ask(p, b)))
		e.exec(`UPDATE collab_requests SET `+set+` WHERE id = $1`, r.ID)
		before := e.dump()
		released, err := preview(r.ID, p.OwnerPrincipal)
		incomplete("a running request with only "+set+" / preview", released, err)
		if e.dump() != before {
			t.Fatalf("only %s changed something", set)
		}
	}

	// An answer cites: stored without a citation under its own digest.
	p, b = e.pair()
	r, _ = e.awaiting(p, b)
	row := e.row(r.ID)
	digest, err := replyDigest(row.view(e.clock()), Reply{Outcome: OutcomeAnswered, Text: "SENTINEL REPLY"})
	if err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE collab_requests SET reply_citations = '[]', reply_digest = $2 WHERE id = $1`, r.ID, digest)
	released, err = preview(r.ID, p.OwnerPrincipal)
	incomplete("an answer without a citation / preview", released, err)
	got, err := e.s.ApproveReply(ctx, r.ID, p.OwnerPrincipal, digest)
	incomplete("an answer without a citation / approve", got != (Request{}), err)

	// A citation that lacks a member is not one of the whole source.
	p, b = e.pair()
	r = e.start(e.claim(e.ask(p, b)))
	in := e.sentinelReply(r)
	in.Citations = []Citation{e.gate.cite(r.Snapshot.SnapshotID, 0, 0)}
	staged, err := e.s.StageReply(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	var whole string
	if err := e.s.pool.QueryRow(ctx, `SELECT reply_citations::text FROM collab_requests WHERE id = $1`, r.ID).Scan(&whole); err != nil {
		t.Fatal(err)
	}
	if released, err := preview(r.ID, p.OwnerPrincipal); !released || err != nil {
		t.Fatalf("a whole-source citation: %v %v", released, err)
	}
	for _, set := range []string{
		`reply_citations #- '{0,source_id}'`,
		`reply_citations #- '{0,content_sha256}'`,
		`reply_citations #- '{0,start_line}'`,
		`reply_citations #- '{0,end_line}'`,
		`jsonb_set(reply_citations, '{0,end_line}', 'null')`,
		`'[null]'::jsonb`,
	} {
		e.exec(`UPDATE collab_requests SET reply_citations = `+set+` WHERE id = $1`, r.ID)
		released, err = preview(r.ID, p.OwnerPrincipal)
		incomplete(set+" / preview", released, err)
		got, err = e.s.ApproveReply(ctx, r.ID, p.OwnerPrincipal, staged.ReplyDigest)
		incomplete(set+" / approve", got != (Request{}), err)
		e.exec(`UPDATE collab_requests SET reply_citations = $2 WHERE id = $1`, r.ID, whole)
	}
}

// Content time has deleted is none, from the moment its retention ends.
func TestPGContentIsAbsentOnlyOnceItsRetentionEnded(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	done, _ := e.completed(p, b)
	e.exec(`UPDATE collab_requests SET `+deleteRequestContentSQL+` WHERE id = $1`, done.ID)
	renew := func() {
		e.exec(`UPDATE collab_grants SET expires_at = $1 WHERE state = 'active'`, e.clock().Add(time.Hour))
	}
	e.advance(RequestContentRetention - time.Microsecond)
	renew()
	if got, err := e.s.RequestStatus(ctx, done.ID, b); err == nil {
		t.Fatalf("within the retention: %+v", got)
	}
	e.advance(time.Microsecond)
	e.wantNoReply(done.ID, b)

	// Time deletes the question and the reply together: one without the other
	// is incomplete at any age.
	for name, set := range map[string]string{
		"reply without a question": `question = NULL`,
		"question without a reply": `reply_outcome = NULL, reply_text = NULL, reply_citations = NULL, reply_digest = NULL`,
	} {
		p, b := e.pair()
		done, _ := e.completed(p, b)
		e.exec(`UPDATE collab_requests SET `+set+` WHERE id = $1`, done.ID)
		e.advance(RequestContentRetention)
		renew()
		if got, err := e.s.RequestStatus(ctx, done.ID, b); err == nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// A replay answers from what is stored only if that is still what was asked or
// staged.
func TestPGReplayOverChangedStoredBytes(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	for name, set := range map[string]string{
		"text":      `reply_text = 'ANOTHER'`,
		"outcome":   `reply_outcome = 'insufficient_evidence'`,
		"citations": `reply_citations = '[]'`,
	} {
		p, b := e.pair()
		waiting := e.start(e.claim(e.ask(p, b)))
		in := e.sentinelReply(waiting)
		if _, err := e.s.StageReply(ctx, in); err != nil {
			t.Fatal(err)
		}
		e.exec(`UPDATE collab_requests SET `+set+` WHERE id = $1`, waiting.ID)
		for _, state := range []string{RequestStateAwaitingApproval, RequestStateCompleted} {
			if state == RequestStateCompleted {
				e.exec(`UPDATE collab_requests SET state = 'completed', reply_approved_at = $2, ended_at = $2,
					lease_expires_at = NULL, claim_key = NULL WHERE id = $1`, waiting.ID, e.clock())
			}
			before := e.dump()
			got, err := e.s.StageReply(ctx, in)
			if !errors.Is(err, ErrDigestMismatch) || got != (Request{}) {
				t.Errorf("%s, %s: %+v %v", name, state, got, err)
			}
			if e.dump() != before {
				t.Fatalf("%s, %s changed something", name, state)
			}
		}
	}
	p, b := e.pair()
	in := askInput(p, b)
	r, err := e.s.Ask(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE collab_requests SET question = 'ANOTHER' WHERE id = $1`, r.ID)
	got, err := e.s.Ask(ctx, in)
	if !errors.Is(err, ErrDigestMismatch) || got != (Request{}) {
		t.Errorf("ask replay: %+v %v", got, err)
	}
}

// What a decoder says about a stored value does not travel in the error, which
// callers log.
func TestPGStoredCitationErrorsRepeatNoValue(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	r, digest := e.completed(p, b)
	const sentinel = "918273645546372819"
	for name, citations := range map[string]string{
		"number out of range": `[{"source_id":"s","content_sha256":"d","start_line":` + sentinel + sentinel + `,"end_line":1}]`,
		"fraction":            `[{"source_id":"s","content_sha256":"d","start_line":1.` + sentinel + `,"end_line":1}]`,
		"number for a string": `[{"source_id":` + sentinel + `,"content_sha256":"d","start_line":1,"end_line":1}]`,
		"not an array":        `"` + sentinel + `"`,
	} {
		e.exec(`UPDATE collab_requests SET reply_citations = $2 WHERE id = $1`, r.ID, citations)
		_, statusErr := e.s.RequestStatus(ctx, r.ID, b)
		_, previewErr := e.s.GetReplyPreviewFor(ctx, r.ID, p.OwnerPrincipal)
		_, approveErr := e.s.ApproveReply(ctx, r.ID, p.OwnerPrincipal, digest)
		for _, err := range []error{statusErr, previewErr, approveErr} {
			if !errors.Is(err, errStoredCitations) || strings.Contains(err.Error(), sentinel[:6]) {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
}
