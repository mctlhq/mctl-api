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

package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/collab"
)

// The reply decide page over the real Postgres store. Only the snapshot side is
// a fake.

// oneSnapshot is a gate with one current snapshot of one source, in every
// project.
type oneSnapshot struct {
	mu     sync.Mutex
	broken error // what every check answers instead, if set
	ref    collab.SnapshotRef
	source collab.Source
}

func newOneSnapshot() *oneSnapshot {
	content := []byte("# ADR 1\nWe use PostgreSQL.\n")
	return &oneSnapshot{
		ref: collab.SnapshotRef{SnapshotID: rpSnapshot, Version: 1, ManifestDigest: rpManifest},
		source: collab.Source{SourceID: collab.SourceID(rpProject, rpPath, ""), Path: rpPath,
			Kind: collab.SourceKindOriginal, Classification: collab.ClassificationInternal,
			Size: len(content), Lines: collab.LineCount(content), ContentSHA256: collab.ContentSHA256(content)},
	}
}

func (g *oneSnapshot) ResolveForReader(context.Context, pgx.Tx, collab.Project, string, string, time.Time) (collab.SnapshotRef, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.ref, nil
}

func (g *oneSnapshot) CheckForReader(_ context.Context, _ pgx.Tx, _ collab.Project, _ string, ref collab.SnapshotRef, _ time.Time) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.broken != nil {
		return g.broken
	}
	if ref != g.ref {
		return collab.ErrSnapshotSuperseded
	}
	return nil
}

func (g *oneSnapshot) VerifyCitations(ctx context.Context, tx pgx.Tx, p collab.Project, ref collab.SnapshotRef, cites []collab.Citation, now time.Time) ([]collab.Source, error) {
	if err := g.CheckForReader(ctx, tx, p, "", ref, now); err != nil {
		return nil, err
	}
	for _, c := range cites {
		if c.SourceID != g.source.SourceID || c.ContentSHA256 != g.source.ContentSHA256 {
			return nil, collab.ErrCitationInvalid
		}
	}
	if len(cites) == 0 {
		return nil, nil
	}
	return []collab.Source{g.source}, nil
}

// realReplies is a question of a sender to the owner of a project, in a real
// store of its own schema, and the reply page over that store.
type realReplies struct {
	*replyEnv
	store         *collab.Store
	roles         *pgRoles
	gate          *oneSnapshot
	db            *pgx.Conn
	owner, sender string
	request       collab.Request
}

const realQuestion = "question-sentinel: which database?"

func newRealReplies(t *testing.T) *realReplies {
	t.Helper()
	conn := os.Getenv("TEST_DATABASE_URL")
	if conn == "" {
		if os.Getenv("COLLAB_E2E_REQUIRE_DB") == "1" {
			t.Fatal("TEST_DATABASE_URL not set and COLLAB_E2E_REQUIRE_DB=1")
		}
		t.Skip("TEST_DATABASE_URL not set; skipping Postgres-backed collab page test")
	}
	ctx := context.Background()
	e := &realReplies{owner: randPrn(t), sender: randPrn(t), roles: &pgRoles{roles: map[string][][]string{}}, gate: newOneSnapshot()}
	e.roles.set("ta", e.owner, [][]string{{"owner"}})

	db, err := pgx.Connect(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	schema := "collab_page_" + strings.ToLower(randPrn(t)[4:])
	if _, err := db.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.Exec(context.Background(), `DROP SCHEMA `+schema+` CASCADE`)
		_ = db.Close(context.Background())
	})
	if _, err := db.Exec(ctx, `SET search_path = `+schema); err != nil {
		t.Fatal(err)
	}
	e.db = db
	scoped, err := url.Parse(conn)
	if err != nil {
		t.Fatal(err)
	}
	query := scoped.Query()
	query.Set("search_path", schema)
	scoped.RawQuery = query.Encode()
	s, err := collab.NewStore(ctx, scoped.String(), collab.WithOwnerRoleReader(e.roles), collab.WithInbox(),
		collab.WithSnapshotGate(e.gate))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(s.Close)
	s.EnableAskOperation()
	e.store = s

	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	p, err := s.CreateProject(ctx, e.owner, "ta", rpTitle)
	must(err)
	inv, err := s.RequestInvitation(ctx, p.ID, e.owner, e.sender, collabFuture(), "inv")
	must(err)
	_, err = s.ConfirmInvitation(ctx, inv.ID, e.owner)
	must(err)
	_, err = s.AcceptInvitation(ctx, inv.ID, e.sender)
	must(err)
	for i, op := range []string{collab.OperationQuery, collab.OperationAsk} {
		g, err := s.RequestGrant(ctx, p.ID, e.owner, e.sender, op, collabFuture(), "grant-"+string(rune('a'+i)))
		must(err)
		_, err = s.ConfirmGrant(ctx, g.ID, e.owner)
		must(err)
	}
	e.request, err = s.Ask(ctx, collab.AskInput{ProjectID: p.ID, Sender: e.sender, Question: realQuestion, IdempotencyKey: "ask"})
	must(err)

	page := &replyEnv{collabPageEnv: newCollabPageEnv(t), log: audit.NewLogger()}
	page.h.opts.AuditLog = page.log
	page.opts.Principals = &fakeSignInPrincipals{ids: map[string]string{"z-owner": e.owner}}
	page.opts.Replies = s
	page.page = page.h.collabPageRoutes()
	e.replyEnv = page
	return e
}

// draft claims and starts the request under claimKey and stages a reply.
func (e *realReplies) draft(claimKey, text string) collab.Request {
	e.t.Helper()
	ctx := context.Background()
	claimed, err := e.store.Claim(ctx, collab.ClaimInput{RequestID: e.request.ID, Recipient: e.owner, IdempotencyKey: claimKey})
	if err != nil {
		e.t.Fatalf("Claim: %v", err)
	}
	if _, err := e.store.StartRequest(ctx, claimed.ID, e.owner, claimed.ClaimFence); err != nil {
		e.t.Fatalf("StartRequest: %v", err)
	}
	staged, err := e.store.StageReply(ctx, collab.ReplyInput{RequestID: claimed.ID, Recipient: e.owner, ClaimFence: claimed.ClaimFence,
		Outcome: collab.OutcomeAnswered, Text: text,
		Citations: []collab.Citation{{SourceID: e.gate.source.SourceID, ContentSHA256: e.gate.source.ContentSHA256, StartLine: 1, EndLine: 2}}})
	if err != nil {
		e.t.Fatalf("StageReply: %v", err)
	}
	return staged
}

// shown opens the page and checks its status and what it holds. It returns what
// a decision on it needs, if it offers one.
func (e *realReplies) shown(status int, decisions []string, holds ...string) (*http.Cookie, url.Values, string) {
	e.t.Helper()
	rec, ck, form := e.signIn(collabKindReply, e.request.ID, "z-owner")
	body := rec.Body.String()
	if rec.Code != status || !slices.Equal(replyDecisions(e.t, body), decisions) {
		e.t.Fatalf("page = %d %q %s", rec.Code, replyDecisions(e.t, body), body)
	}
	for _, s := range holds {
		if !strings.Contains(body, s) {
			e.t.Fatalf("the page lacks %q: %s", s, body)
		}
	}
	return ck, form, body
}

func (e *realReplies) decide(ck *http.Cookie, form url.Values, decision string) {
	e.t.Helper()
	got := e.confirm(ck, form, decision)
	if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), "Your decision was recorded.") {
		e.t.Fatalf("%s = %d %s", decision, got.Code, got.Body.String())
	}
}

// A draft is rejected on the page, the link is opened again, and the next draft
// is approved there.
func TestCollabPGReplyPageRejectReopenApprove(t *testing.T) {
	e := newRealReplies(t)
	both := []string{"approve", "reject"}

	e.draft("first", "reply-sentinel: first draft")
	ck, form, _ := e.shown(http.StatusOK, both, realQuestion, "first draft", rpTitle)
	e.decide(ck, form, "reject")

	_, _, body := e.shown(http.StatusOK, nil, realQuestion, "State: pending", collabReplyNoDraft)
	if strings.Contains(body, "first draft") {
		t.Fatalf("the rejected draft is shown: %s", body)
	}

	staged := e.draft("second", "reply-sentinel: second draft")
	ck, form, _ = e.shown(http.StatusOK, both, realQuestion, "second draft", staged.ReplyDigest)
	e.decide(ck, form, "approve")
	e.shown(http.StatusOK, nil, realQuestion, "second draft", "State: completed")

	got, err := e.store.RequestStatus(context.Background(), e.request.ID, e.sender)
	if err != nil || got.Reply == nil || got.Reply.Text != "reply-sentinel: second draft" || got.ReplyDigest != staged.ReplyDigest {
		t.Fatalf("status: %+v %v", got, err)
	}
}

// The link of a refused or cancelled request tells that it is closed, and
// nothing of the request or its project.
func TestCollabPGReplyPageOfAnEndedRequest(t *testing.T) {
	for _, end := range []string{"refused", "cancelled"} {
		t.Run(end, func(t *testing.T) {
			e := newRealReplies(t)
			e.draft("first", "reply-sentinel: draft")
			var err error
			if end == "refused" {
				_, err = e.store.RefuseRequest(context.Background(), e.request.ID, e.owner, collab.RefusalDeclined)
			} else {
				_, err = e.store.CancelRequest(context.Background(), e.request.ID, e.sender)
			}
			if err != nil {
				t.Fatal(err)
			}
			e.roles.set("ta", e.owner, nil)
			_, _, body := e.shown(http.StatusConflict, nil, collabReplyClosed)
			replyNoSentinel(t, "the page", body)
			for _, s := range []string{rpSnapshot, rpManifest, e.request.ProjectID} {
				if strings.Contains(body, s) {
					t.Errorf("the page holds %q: %s", s, body)
				}
			}
		})
	}
}

// A stored citation that does not decode is a failed read, and no value of it
// reaches a log, neither from the page nor from a route.
func TestCollabPGReplyMalformedCitationIsNotLogged(t *testing.T) {
	e := newRealReplies(t)
	e.draft("first", "reply-sentinel: draft")
	const value = "918273645546372819918273645546372819"
	if _, err := e.db.Exec(context.Background(), `UPDATE collab_requests SET reply_citations =
		'[{"source_id":"s","content_sha256":"d","start_line":`+value+`,"end_line":1}]' WHERE id = $1`, e.request.ID); err != nil {
		t.Fatal(err)
	}
	routes := newCollabHarnessWith(t, e.store, e.roles, func(o *Options) { o.CollabInbox = e.store })
	logs := &lockedBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	_, _, body := e.shown(http.StatusServiceUnavailable, nil)
	// The sender reads no draft, so the route that decodes it is the preview of
	// its recipient and, once completed, the status.
	if _, err := e.db.Exec(context.Background(), `UPDATE collab_requests SET state = 'completed',
		reply_approved_at = now(), ended_at = now() WHERE id = $1`, e.request.ID); err != nil {
		t.Fatal(err)
	}
	rec := routes.do(e.sender, http.MethodGet, "/requests/"+e.request.ID, "")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d %s", rec.Code, rec.Body.String())
	}
	out := logs.String()
	if strings.Count(out, "stored citations are malformed") != 2 {
		t.Fatalf("logs: %s", out)
	}
	for where, s := range map[string]string{"a log": out, "the page": body, "the answer": rec.Body.String()} {
		if strings.Contains(s, value[:6]) {
			t.Errorf("%s holds the stored value: %s", where, s)
		}
	}
}

// replacedDraft stands for a replica that replaces the draft between the page's
// own reading of it and the decision the page then takes.
type replacedDraft struct {
	collab.ReplyApprovalService
	replace func(digest string)
}

func (s replacedDraft) ApproveReply(ctx context.Context, requestID, signer, digest string) (collab.Request, error) {
	s.replace(digest)
	return s.ReplyApprovalService.ApproveReply(ctx, requestID, signer, digest)
}

func (s replacedDraft) RejectReply(ctx context.Context, requestID, signer, digest string) (collab.Request, error) {
	s.replace(digest)
	return s.ReplyApprovalService.RejectReply(ctx, requestID, signer, digest)
}

// The store answers a decision on a replaced draft as a digest mismatch. The
// page says what that can mean here, not that stored data is damaged, and
// neither draft is decided.
func TestCollabPGReplyPageDraftReplacedAtDecision(t *testing.T) {
	for _, decision := range []string{"approve", "reject"} {
		t.Run(decision, func(t *testing.T) {
			e := newRealReplies(t)
			ctx := context.Background()
			var next collab.Request
			e.opts.Replies = replacedDraft{ReplyApprovalService: e.store, replace: func(digest string) {
				if _, err := e.store.RejectReply(ctx, e.request.ID, e.owner, digest); err != nil {
					t.Fatalf("reject: %v", err)
				}
				next = e.draft("second", "reply-sentinel: second draft")
			}}
			e.page = e.h.collabPageRoutes()
			e.draft("first", "reply-sentinel: first draft")
			ck, form, _ := e.shown(http.StatusOK, []string{"approve", "reject"}, "first draft")
			got := e.confirm(ck, form, decision)
			body := got.Body.String()
			if got.Code != http.StatusConflict || !strings.Contains(body, collabReplyDecisionRefused) || strings.Contains(body, collabReplyMismatch) {
				t.Fatalf("%s = %d %s", decision, got.Code, body)
			}
			replyNoSentinel(t, "the refusal", body)
			var state, digest string
			if err := e.db.QueryRow(ctx, `SELECT state, reply_digest FROM collab_requests WHERE id = $1`, e.request.ID).Scan(&state, &digest); err != nil {
				t.Fatal(err)
			}
			if state != collab.RequestStateAwaitingApproval || next.ReplyDigest == "" || digest != next.ReplyDigest {
				t.Fatalf("after: %s %s, want the second draft %s undecided", state, digest, next.ReplyDigest)
			}
		})
	}
}

func (g *oneSnapshot) breakWith(err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.broken = err
}

// Rejecting deletes the draft that was shown also when the snapshot it cites
// can no longer be read: it needs no authority to release. Approving does, and a
// draft that replaced the shown one is not deleted.
func TestCollabPGReplyRejectWithAnUnreadableSnapshot(t *testing.T) {
	stored := func(t *testing.T, e *realReplies) (state, digest string) {
		t.Helper()
		if err := e.db.QueryRow(context.Background(), `SELECT state, COALESCE(reply_digest, '') FROM collab_requests WHERE id = $1`,
			e.request.ID).Scan(&state, &digest); err != nil {
			t.Fatal(err)
		}
		return state, digest
	}
	for name, broken := range map[string]error{"unavailable": errors.New("the snapshot tables are away"),
		"does not match": collab.ErrDigestMismatch} {
		t.Run(name, func(t *testing.T) {
			e := newRealReplies(t)
			e.draft("first", "reply-sentinel: first draft")
			ck, form, _ := e.shown(http.StatusOK, []string{"approve", "reject"}, "first draft")
			ck2, approve, _ := e.shown(http.StatusOK, []string{"approve", "reject"}, "first draft")
			e.gate.breakWith(broken)
			got := e.confirm(ck2, approve, "approve")
			if got.Code == http.StatusOK {
				t.Fatalf("approve = %d %s", got.Code, got.Body.String())
			}
			replyNoSentinel(t, "the refused approval", got.Body.String())
			if state, digest := stored(t, e); state != collab.RequestStateAwaitingApproval || digest == "" {
				t.Fatalf("after the approval: %s %s", state, digest)
			}
			got = e.confirm(ck, form, "reject")
			if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), "Done: reject") {
				t.Fatalf("reject = %d %s", got.Code, got.Body.String())
			}
			replyNoSentinel(t, "the answer", got.Body.String())
			if state, digest := stored(t, e); state != collab.RequestStatePending || digest != "" {
				t.Fatalf("after the rejection: %s %s", state, digest)
			}
			entry := e.log.List(1)[0]
			if entry.Operation != "collab.page.reply.reject" || entry.Status != "succeeded" ||
				entry.Parameters["request_id"] != e.request.ID || entry.Parameters["snapshot_id"] != rpSnapshot {
				t.Errorf("audit = %+v", entry)
			}
		})
	}
	t.Run("a newer draft", func(t *testing.T) {
		e := newRealReplies(t)
		first := e.draft("first", "reply-sentinel: first draft")
		ck, form, _ := e.shown(http.StatusOK, []string{"approve", "reject"}, "first draft")
		if _, err := e.store.RejectReply(context.Background(), e.request.ID, e.owner, first.ReplyDigest); err != nil {
			t.Fatal(err)
		}
		next := e.draft("second", "reply-sentinel: second draft")
		e.gate.breakWith(errors.New("the snapshot tables are away"))
		got := e.confirm(ck, form, "reject")
		if got.Code != http.StatusConflict || !strings.Contains(got.Body.String(), collabReplyDecisionRefused) {
			t.Fatalf("reject = %d %s", got.Code, got.Body.String())
		}
		if state, digest := stored(t, e); state != collab.RequestStateAwaitingApproval || digest != next.ReplyDigest {
			t.Fatalf("after: %s %s, want the second draft %s", state, digest, next.ReplyDigest)
		}
	})
}

// A rejection is bound to the draft that was shown, not to the rest of the page:
// something else that changed refuses an approval and not a rejection.
func TestCollabPGReplyRejectAfterAnUnrelatedChange(t *testing.T) {
	e := newRealReplies(t)
	ctx := context.Background()
	e.draft("first", "reply-sentinel: first draft")
	ck, form, _ := e.shown(http.StatusOK, []string{"approve", "reject"}, "first draft")
	ck2, approve, _ := e.shown(http.StatusOK, []string{"approve", "reject"}, "first draft")
	if _, err := e.db.Exec(ctx, `UPDATE collab_projects SET title = 'Renamed' WHERE id = $1`, e.request.ProjectID); err != nil {
		t.Fatal(err)
	}
	got := e.confirm(ck2, approve, "approve")
	if got.Code != http.StatusConflict || !strings.Contains(got.Body.String(), "What you were shown changed; nothing was decided.") {
		t.Fatalf("approve = %d %s", got.Code, got.Body.String())
	}
	got = e.confirm(ck, form, "reject")
	if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), "Done: reject") {
		t.Fatalf("reject = %d %s", got.Code, got.Body.String())
	}
	var state, digest string
	if err := e.db.QueryRow(ctx, `SELECT state, COALESCE(reply_digest, '') FROM collab_requests WHERE id = $1`, e.request.ID).
		Scan(&state, &digest); err != nil {
		t.Fatal(err)
	}
	if state != collab.RequestStatePending || digest != "" {
		t.Fatalf("after: %s %s", state, digest)
	}
	// The page decides once.
	if got = e.confirm(ck, form, "reject"); got.Code != http.StatusBadRequest {
		t.Fatalf("again = %d %s", got.Code, got.Body.String())
	}
}

// Contract C14 lets a recipient reject a draft in an archived project, and the
// store does. The page never has one to offer: archiving raises the authority
// revision, so reading the draft for the page voids the request and deletes it.
func TestCollabPGReplyPageOfAnArchivedProject(t *testing.T) {
	for _, when := range []string{"before the link is opened", "after the draft was shown"} {
		t.Run(when, func(t *testing.T) {
			e := newRealReplies(t)
			ctx := context.Background()
			e.draft("first", "reply-sentinel: draft")
			var ck *http.Cookie
			var form url.Values
			if when == "after the draft was shown" {
				ck, form, _ = e.shown(http.StatusOK, []string{"approve", "reject"}, "reply-sentinel: draft")
			}
			if _, err := e.store.ArchiveProject(ctx, e.request.ProjectID, e.owner); err != nil {
				t.Fatal(err)
			}
			if form != nil {
				got := e.confirm(ck, form, "reject")
				// The read for the decision has voided the request, which the
				// rejection then finds closed.
				if got.Code != http.StatusConflict || strings.Contains(got.Body.String(), "was recorded") {
					t.Fatalf("reject = %d %s", got.Code, got.Body.String())
				}
				replyNoSentinel(t, "the refusal", got.Body.String())
			}
			_, _, body := e.shown(http.StatusOK, nil, collabReplyLost, "State: "+collab.RequestStateAuthorityLost)
			replyNoSentinel(t, "the page", body)
			var state string
			var content int
			if err := e.db.QueryRow(ctx, `SELECT state, num_nonnulls(question, reply_outcome, reply_text, reply_citations, reply_digest)
				FROM collab_requests WHERE id = $1`, e.request.ID).Scan(&state, &content); err != nil {
				t.Fatal(err)
			}
			if state != collab.RequestStateAuthorityLost || content != 0 {
				t.Errorf("stored: %s with %d content columns", state, content)
			}
		})
	}
}
