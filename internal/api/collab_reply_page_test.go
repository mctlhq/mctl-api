package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/html"

	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/collab"
)

// The recipient of a reply is the project owner (cpOwner, z-owner), its sender
// a member (cpRecipient, z-recipient).

const (
	rpID       = "creq_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	rpUnknown  = "creq_01ARZ3NDEKTSV4RRFFQ69G5FAW"
	rpProject  = "cprj_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	rpSnapshot = "csn_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	rpManifest = "sha256:cf735e9fc57d27b4b0da41d4a18598007a00e7fb40ac69c6bb82b9a71478d7b3"

	// Sentinels of stored text, which no audit row, log line or page without
	// authority may hold.
	rpTitle    = "title-sentinel"
	rpQuestion = "question-sentinel: which database?\nsecond line"
	rpReply    = "reply-sentinel: PostgreSQL.\n"
	rpPath     = "docs/path-sentinel.md"
	rpSection  = "section-sentinel"
	rpRevision = "revision-sentinel"
)

var rpSentinels = []string{"title-sentinel", "question-sentinel", "reply-sentinel", "path-sentinel", "section-sentinel", "revision-sentinel"}

// rpDigest sets the reply digests of p to those of what it holds.
func rpDigest(t *testing.T, p *collab.ReplyPreview) {
	t.Helper()
	q := &p.Request
	d, err := collab.ReplyDigest(collab.ReplyDigestInput{RequestID: q.ID, ProjectID: q.ProjectID, Sender: q.SenderPrincipal,
		Recipient: q.RecipientPrincipal, Snapshot: q.Snapshot, ClaimFence: q.ClaimFence,
		Outcome: q.Reply.Outcome, Text: q.Reply.Text, Citations: q.Reply.Citations})
	if err != nil {
		t.Fatal(err)
	}
	q.ReplyDigest, q.Reply.Digest = d, d
}

// rpPreview is a staged reply as the service previews it to its recipient.
func rpPreview(t *testing.T) collab.ReplyPreview {
	t.Helper()
	content := []byte("# ADR 1\nWe use PostgreSQL.\n")
	first := collab.Source{SourceID: collab.SourceID(rpProject, rpPath, rpSection), Path: rpPath, Section: rpSection,
		Revision: rpRevision, Kind: collab.SourceKindOriginal, Classification: collab.ClassificationInternal,
		Size: len(content), Lines: collab.LineCount(content), ContentSHA256: collab.ContentSHA256(content)}
	second := first
	second.Path, second.Section, second.Kind = "docs/summary-path-sentinel.md", "", collab.SourceKindSummary
	second.SourceID = collab.SourceID(rpProject, second.Path, second.Section)
	created := time.Date(2099, 1, 2, 3, 4, 5, 6000, time.UTC)
	p := collab.ReplyPreview{
		Project: collab.ProjectFacts{ID: rpProject, Title: rpTitle, OwnerPrincipal: cpOwner, OwnerTenant: "acme", AuthorityRevision: 7},
		Request: collab.Request{ID: rpID, ProjectID: rpProject, SenderPrincipal: cpRecipient, RecipientPrincipal: cpOwner,
			State: collab.RequestStateAwaitingApproval, EffectiveState: collab.RequestStateAwaitingApproval,
			Snapshot: collab.SnapshotRef{SnapshotID: rpSnapshot, Version: 3, ManifestDigest: rpManifest},
			Hop:      1, ClaimFence: 2, CreatedAt: created, Deadline: created.Add(24 * time.Hour), Question: rpQuestion,
			Reply: &collab.Reply{Outcome: collab.OutcomeAnswered, Text: rpReply, Citations: []collab.Citation{
				{SourceID: second.SourceID, ContentSHA256: second.ContentSHA256},
				{SourceID: first.SourceID, ContentSHA256: first.ContentSHA256, StartLine: 1, EndLine: 2},
			}},
			Evidence: collab.AccessEvidence{AuthorityRevision: 7},
		},
		Cited: []collab.Source{first, second},
	}
	rpDigest(t, &p)
	return p
}

// fakeReplies is an in-memory ReplyApprovalService that binds the request to its
// recipient as the store does and records what was decided.
type fakeReplies struct {
	mu       sync.Mutex
	preview  collab.ReplyPreview
	unbound  bool // previews to anybody
	readErr  error
	applyErr error
	answer   *collab.Request // of a decision without an error
	calls    []string
}

func (f *fakeReplies) GetReplyPreviewFor(_ context.Context, id, signer string) (collab.ReplyPreview, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.readErr != nil:
		return collab.ReplyPreview{}, f.readErr
	case id != rpID:
		return collab.ReplyPreview{}, collab.ErrRequestNotFound
	case !f.unbound && signer != cpOwner:
		return collab.ReplyPreview{}, collab.ErrRequestNotFound
	}
	return f.preview, nil
}

func (f *fakeReplies) decide(call, state string) (collab.Request, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
	if f.applyErr != nil {
		return collab.Request{}, f.applyErr
	}
	if f.answer != nil {
		return *f.answer, nil
	}
	return collab.Request{ID: rpID, State: state, EffectiveState: state}, nil
}

func (f *fakeReplies) ApproveReply(_ context.Context, id, signer, digest string) (collab.Request, error) {
	return f.decide("approve "+id+" "+signer+" "+digest, collab.RequestStateCompleted)
}

func (f *fakeReplies) RejectReply(_ context.Context, id, signer, digest string) (collab.Request, error) {
	return f.decide("reject "+id+" "+signer+" "+digest, collab.RequestStatePending)
}

func (f *fakeReplies) decided() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func (f *fakeReplies) change(fn func(*fakeReplies)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

type replyEnv struct {
	*collabPageEnv
	svc *fakeReplies
	log *audit.Logger
}

func newReplyEnv(t *testing.T, p collab.ReplyPreview) *replyEnv {
	t.Helper()
	e := &replyEnv{collabPageEnv: newCollabPageEnv(t), svc: &fakeReplies{preview: p}, log: audit.NewLogger()}
	e.h.opts.AuditLog = e.log
	e.opts.Replies = e.svc
	e.page = e.h.collabPageRoutes()
	return e
}

func (e *replyEnv) open() (*httptest.ResponseRecorder, *http.Cookie, url.Values) {
	e.t.Helper()
	return e.signIn(collabKindReply, rpID, "z-owner")
}

// offer opens the page of a request that offers the decision.
func (e *replyEnv) offer() (*http.Cookie, url.Values) {
	e.t.Helper()
	rec, ck, form := e.open()
	if rec.Code != http.StatusOK || form.Get("challenge") == "" {
		e.t.Fatalf("callback = %d %s", rec.Code, rec.Body.String())
	}
	return ck, form
}

// replyElements are the elements of body named name, in document order.
func replyElements(t *testing.T, body, name string) []*html.Node {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var out []*html.Node
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == name {
			out = append(out, n)
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return out
}

func replyText(n *html.Node) string {
	if n.Type == html.TextNode {
		return n.Data
	}
	var b strings.Builder
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		b.WriteString(replyText(c))
	}
	return b.String()
}

// replyDecisions are the values of the decision buttons of a page.
func replyDecisions(t *testing.T, body string) []string {
	t.Helper()
	var out []string
	for _, b := range replyElements(t, body, "button") {
		attrs := map[string]string{}
		for _, a := range b.Attr {
			attrs[a.Key] = a.Val
		}
		if attrs["name"] == "decision" {
			out = append(out, attrs["value"])
		}
	}
	return out
}

// replyBlocks maps each block heading to the exact text it shows.
func replyBlocks(t *testing.T, body string) (headings []string, texts map[string]string) {
	t.Helper()
	shown, _ := preBlocks(t, body)
	titles := replyElements(t, body, "h2")
	if len(titles) != len(shown) {
		t.Fatalf("%d headings, %d blocks", len(titles), len(shown))
	}
	texts = map[string]string{}
	for i, h := range titles {
		headings = append(headings, replyText(h))
		texts[replyText(h)] = shown[i]
	}
	return headings, texts
}

// replyLines are the paragraphs of a page that are no part of a block.
func replyLines(t *testing.T, body string) []string {
	t.Helper()
	var out []string
	for _, p := range replyElements(t, body, "p") {
		if p.Parent == nil || p.Parent.Data != "section" {
			out = append(out, replyText(p))
		}
	}
	return out
}

func replyNoSentinel(t *testing.T, where, s string) {
	t.Helper()
	for _, sentinel := range rpSentinels {
		if strings.Contains(s, sentinel) {
			t.Errorf("%s holds %s:\n%s", where, sentinel, s)
		}
	}
}

func TestCollabReplyPageShows(t *testing.T) {
	p := rpPreview(t)
	e := newReplyEnv(t, p)
	link := e.send(http.MethodGet, "/collab/replies/"+rpID, nil, nil)
	if link.Code != http.StatusOK || !strings.Contains(link.Body.String(), `value="reply"`) {
		t.Fatalf("link = %d %s", link.Code, link.Body.String())
	}
	replyNoSentinel(t, "the link page", link.Body.String())
	if got := e.send(http.MethodGet, "/collab/replies/"+rpSnapshot, nil, nil); got.Code != http.StatusBadRequest {
		t.Fatalf("malformed link = %d", got.Code)
	}
	rec, _, _ := e.open()
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "Approve or reject this reply") || !strings.Contains(body, `class="card wide"`) {
		t.Fatalf("callback = %d %s", rec.Code, body)
	}
	if got := replyDecisions(t, body); !slices.Equal(got, []string{"approve", "reject"}) {
		t.Fatalf("decisions = %q", got)
	}
	wantLines := []string{
		"Signed in as dmitrii.",
		"Request: " + rpID,
		"State: awaiting_approval",
		"Project: " + rpProject + ", owner team: acme. Its title is shown below.",
		"Recipient (the project owner, who answers): " + cpOwner,
		"Sender (the destination: the reply is released to this person only): " + cpRecipient,
		"Pinned snapshot: " + rpSnapshot + ", version 3",
		"Snapshot manifest digest: " + rpManifest,
		"Claim fence: 2",
		"Authority revision: 7",
		"Asked: 2099-01-02T03:04:05.000006Z, deadline: 2099-01-03T03:04:05.000006Z",
		"Outcome: answered.",
		"Cited sources: 2, in the order the reply gives them.",
		"Reply digest: " + p.Request.ReplyDigest,
		collabReplyConsequence,
		collabReplyUntrusted,
		collabReplyNoRecall,
	}
	// The framework may add its own note about the blocks after the lines.
	if got := replyLines(t, body); len(got) < len(wantLines) || len(got) > len(wantLines)+1 || !slices.Equal(got[:len(wantLines)], wantLines) {
		t.Fatalf("lines = %q\nwant %q", replyLines(t, body), wantLines)
	}
	headings, texts := replyBlocks(t, body)
	if !slices.Equal(headings, []string{"Project title", "Question", "Reply", "Citation 1 of 2", "Citation 2 of 2"}) {
		t.Fatalf("headings = %q", headings)
	}
	if texts["Project title"] != rpTitle || texts["Question"] != rpQuestion || texts["Reply"] != rpReply {
		t.Fatalf("texts = %q", texts)
	}
	// The citations keep the submitted order, each with the metadata of the
	// source it names.
	summary, original := p.Cited[1], p.Cited[0]
	want1 := "source_id: " + summary.SourceID + "\ncited lines: the whole source\npath: " + summary.Path +
		"\nsection: \nrevision: " + rpRevision + "\nkind: summary\nclassification: internal\nsize: 27 bytes\nlines: 2\ncontent_sha256: " +
		summary.ContentSHA256 + "\nnote: a summary is generated text, not authored evidence"
	want2 := "source_id: " + original.SourceID + "\ncited lines: 1 to 2\npath: " + rpPath +
		"\nsection: " + rpSection + "\nrevision: " + rpRevision + "\nkind: original\nclassification: internal\nsize: 27 bytes\nlines: 2\ncontent_sha256: " +
		original.ContentSHA256
	if texts["Citation 1 of 2"] != want1 || texts["Citation 2 of 2"] != want2 {
		t.Fatalf("citations = %q\n%q", texts["Citation 1 of 2"], texts["Citation 2 of 2"])
	}
	if got := e.svc.decided(); len(got) != 0 {
		t.Fatalf("showing decided %q", got)
	}
}

func TestCollabReplyPageInsufficientEvidence(t *testing.T) {
	p := rpPreview(t)
	p.Request.Reply.Outcome, p.Request.Reply.Citations, p.Cited = collab.OutcomeInsufficientEvidence, nil, nil
	rpDigest(t, &p)
	e := newReplyEnv(t, p)
	rec, _, _ := e.open()
	body := rec.Body.String()
	if got := replyDecisions(t, body); !slices.Equal(got, []string{"approve", "reject"}) {
		t.Fatalf("decisions = %q: %d %s", got, rec.Code, body)
	}
	if !strings.Contains(body, "does not hold enough to answer") || !strings.Contains(body, "Cited sources: 0,") {
		t.Fatalf("body = %s", body)
	}
}

func TestCollabReplyPageDecides(t *testing.T) {
	for _, c := range []struct{ decision, state string }{
		{"approve", collab.RequestStateCompleted},
		{"reject", collab.RequestStatePending},
	} {
		t.Run(c.decision, func(t *testing.T) {
			p := rpPreview(t)
			e := newReplyEnv(t, p)
			ck, form := e.offer()
			got := e.confirm(ck, form, c.decision)
			if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), "Your decision was recorded.") {
				t.Fatalf("confirm = %d %s", got.Code, got.Body.String())
			}
			want := c.decision + " " + rpID + " " + cpOwner + " " + p.Request.ReplyDigest
			if calls := e.svc.decided(); !slices.Equal(calls, []string{want}) {
				t.Fatalf("calls = %q, want %q", calls, want)
			}
			last := e.log.List(1)[0]
			wantParams := map[string]string{
				"caller_principal": cpOwner, "owner_principal": cpOwner, "recipient_principal": cpOwner,
				"project_id": rpProject, "request_id": rpID, "sender_principal": cpRecipient,
				"snapshot_id": rpSnapshot, "snapshot_version": "3", "claim_fence": "2", "citation_count": "2",
				"authority_revision_observed": "7", "state": c.state,
				"surface": "collab-decide-page", "provider": "zitadel", "subject": "z-owner",
			}
			if last.Operation != "collab.page.reply."+c.decision || last.Status != "succeeded" || last.RefusalCode != "" {
				t.Fatalf("audit = %+v", last)
			}
			for k, v := range wantParams {
				if last.Parameters[k] != v {
					t.Errorf("audit %s = %q, want %q", k, last.Parameters[k], v)
				}
			}
			for k := range last.Parameters {
				if _, ok := wantParams[k]; !ok {
					t.Errorf("audit has the parameter %s", k)
				}
			}
		})
	}
}

// replyNotFoundPage is the one not-found page, from a kind older than replies.
func replyNotFoundPage(t *testing.T) string {
	t.Helper()
	rec, _, _ := newCollabPageEnv(t).signIn("invitation", "cinv_01ARZ3NDEKTSV4RRFFQ69G5FAW", "z-owner")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown invitation = %d", rec.Code)
	}
	return rec.Body.String()
}

func TestCollabReplyPageNotYours(t *testing.T) {
	want := replyNotFoundPage(t)
	for _, c := range []struct {
		name, id, subject, code string
		unbound                 bool
	}{
		{"the sender", rpID, "z-recipient", collabCodeRequestNotFound, false},
		{"a stranger", rpID, "z-stranger", collabCodeRequestNotFound, false},
		{"a platform admin", rpID, "z-admin", collabCodeRequestNotFound, false},
		{"an unknown id", rpUnknown, "z-owner", collabCodeRequestNotFound, false},
		// A service that previews to anybody is not believed.
		{"the sender, unbound service", rpID, "z-recipient", collabCodeRequestNotFound, true},
		{"an admin, unbound service", rpID, "z-admin", collabCodeRequestNotFound, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newReplyEnv(t, rpPreview(t))
			e.svc.unbound = c.unbound
			rec, _, form := e.signIn(collabKindReply, c.id, c.subject)
			if rec.Code != http.StatusNotFound || rec.Body.String() != want || form.Get("challenge") != "" {
				t.Fatalf("callback = %d %s", rec.Code, rec.Body.String())
			}
			last := e.log.List(1)[0]
			if last.Status != "denied" || last.RefusalCode != c.code || last.Parameters["request_id"] != c.id ||
				last.Parameters["project_id"] != "" || last.Parameters["recipient_principal"] != "" {
				t.Fatalf("audit = %+v", last)
			}
		})
	}
	// A preview of a lost authority that names another recipient says nothing
	// either.
	p := rpPreview(t)
	p.AuthorityLost = true
	e := newReplyEnv(t, p)
	e.svc.unbound = true
	if rec, _, _ := e.signIn(collabKindReply, rpID, "z-stranger"); rec.Code != http.StatusNotFound || rec.Body.String() != want {
		t.Fatalf("lost, stranger = %d %s", rec.Code, rec.Body.String())
	}
	// Whoever stops being the recipient between show and confirm decides
	// nothing.
	e = newReplyEnv(t, rpPreview(t))
	ck, form := e.offer()
	e.svc.change(func(f *fakeReplies) { f.readErr = collab.ErrRequestNotFound })
	if got := e.confirm(ck, form, "approve"); got.Code != http.StatusNotFound || got.Body.String() != want {
		t.Fatalf("confirm = %d %s", got.Code, got.Body.String())
	}
	if calls := e.svc.decided(); len(calls) != 0 {
		t.Fatalf("calls = %q", calls)
	}
}

func TestCollabReplyPageChangedSinceShown(t *testing.T) {
	changes := map[string]func(t *testing.T, p *collab.ReplyPreview){
		"draft replaced": func(t *testing.T, p *collab.ReplyPreview) {
			r := *p.Request.Reply
			r.Text, p.Request.Reply, p.Request.ClaimFence = "another reply", &r, p.Request.ClaimFence+1
			rpDigest(t, p)
		},
		// The reply digest covers neither of these.
		"question":      func(_ *testing.T, p *collab.ReplyPreview) { p.Request.Question = "another question" },
		"project title": func(_ *testing.T, p *collab.ReplyPreview) { p.Project.Title = "Renamed" },
		"cited path": func(_ *testing.T, p *collab.ReplyPreview) {
			p.Cited = slices.Clone(p.Cited)
			p.Cited[0].Path = "docs/other.md"
		},
		"authority revision": func(_ *testing.T, p *collab.ReplyPreview) { p.Project.AuthorityRevision++ },
		"draft rejected elsewhere": func(_ *testing.T, p *collab.ReplyPreview) {
			p.Request.State, p.Request.EffectiveState = collab.RequestStatePending, collab.RequestStatePending
			p.Request.Reply, p.Request.ReplyDigest, p.Cited = nil, "", nil
		},
		"deadline passed": func(_ *testing.T, p *collab.ReplyPreview) { p.Request.EffectiveState = collab.StateExpired },
		"authority lost":  func(_ *testing.T, p *collab.ReplyPreview) { p.AuthorityLost = true },
	}
	for name, change := range changes {
		for _, decision := range []string{"approve", "reject"} {
			t.Run(name+"/"+decision, func(t *testing.T) {
				p := rpPreview(t)
				shown := p.Request.ReplyDigest
				e := newReplyEnv(t, p)
				ck, form := e.offer()
				e.svc.change(func(f *fakeReplies) { change(t, &f.preview) })
				got := e.confirm(ck, form, decision)
				// A rejection only takes content away: it goes to the service
				// with the digest of the draft that was shown, which decides.
				if decision == "reject" {
					want := []string{"reject " + rpID + " " + cpOwner + " " + shown}
					if calls := e.svc.decided(); !slices.Equal(calls, want) {
						t.Fatalf("calls = %q, want %q", calls, want)
					}
					return
				}
				if got.Code != http.StatusConflict || !strings.Contains(got.Body.String(), "What you were shown changed; nothing was decided.") {
					t.Fatalf("confirm = %d %s", got.Code, got.Body.String())
				}
				if calls := e.svc.decided(); len(calls) != 0 {
					t.Fatalf("calls = %q", calls)
				}
				if last := e.log.List(1)[0]; last.Status != "denied" || last.RefusalCode != "collab_changed_since_shown" {
					t.Fatalf("audit = %+v", last)
				}
			})
		}
	}
}

// A revocation that the service observes only at the decision completes
// nothing, however the service words it.
func TestCollabReplyPageRevokedBeforeApprove(t *testing.T) {
	for _, c := range []struct {
		name   string
		revoke func(*fakeReplies)
	}{
		{"error", func(f *fakeReplies) { f.applyErr = fmt.Errorf("approve: %w", collab.ErrAuthorityLost) }},
		{"record", func(f *fakeReplies) {
			f.answer = &collab.Request{ID: rpID, State: collab.RequestStateAuthorityLost, EffectiveState: collab.RequestStateAuthorityLost}
		}},
	} {
		for _, decision := range []string{"approve", "reject"} {
			t.Run(c.name+"/"+decision, func(t *testing.T) {
				e := newReplyEnv(t, rpPreview(t))
				ck, form := e.offer()
				e.svc.change(c.revoke)
				got := e.confirm(ck, form, decision)
				body := got.Body.String()
				if got.Code != http.StatusConflict || !strings.Contains(body, collabReplyAuthorityGone) || strings.Contains(body, "was recorded") {
					t.Fatalf("confirm = %d %s", got.Code, body)
				}
				replyNoSentinel(t, "the refusal", body)
				last := e.log.List(1)[0]
				// A record answered is the state the audit names; an error
				// leaves that of the record as read.
				state := collab.RequestStateAwaitingApproval
				if c.name == "record" {
					state = collab.RequestStateAuthorityLost
				}
				if last.Operation != "collab.page.reply."+decision || last.Status != "failed" || last.RefusalCode != "collab_authority_lost" ||
					last.Parameters["state"] != state {
					t.Fatalf("audit = %+v", last)
				}
			})
		}
	}
}

// A decision the service answers without an error but not with the record that
// decision leaves is no success: the page neither says it was recorded nor
// names a refusal, and the audit does not take the answer for the state.
func TestCollabReplyPageUnexpectedAnswer(t *testing.T) {
	answer := func(id, state string) collab.Request {
		return collab.Request{ID: id, State: state, EffectiveState: state}
	}
	for _, c := range []struct {
		name, decision string
		answer         collab.Request
	}{
		{"nothing", "approve", collab.Request{}},
		{"nothing", "reject", collab.Request{}},
		{"still waiting", "approve", answer(rpID, collab.RequestStateAwaitingApproval)},
		{"still waiting", "reject", answer(rpID, collab.RequestStateAwaitingApproval)},
		{"pending", "approve", answer(rpID, collab.RequestStatePending)},
		{"completed", "reject", answer(rpID, collab.RequestStateCompleted)},
		{"effectively expired", "approve", collab.Request{ID: rpID, State: collab.RequestStateCompleted, EffectiveState: collab.StateExpired}},
		{"another request", "approve", answer(rpUnknown, collab.RequestStateCompleted)},
		{"another request", "reject", answer(rpUnknown, collab.RequestStatePending)},
	} {
		t.Run(c.decision+"/"+c.name, func(t *testing.T) {
			e := newReplyEnv(t, rpPreview(t))
			ck, form := e.offer()
			e.svc.change(func(f *fakeReplies) { f.answer = &c.answer })
			got := e.confirm(ck, form, c.decision)
			body := got.Body.String()
			// The answer says nothing of what the service did.
			if got.Code != http.StatusServiceUnavailable || !strings.Contains(body, collabOutcomeUnknown) ||
				strings.Contains(strings.ToLower(body), "nothing was decided") || strings.Contains(body, "was recorded") || strings.Contains(body, "Done:") {
				t.Fatalf("confirm = %d %s", got.Code, body)
			}
			if calls := e.svc.decided(); len(calls) != 1 {
				t.Fatalf("calls = %q", calls)
			}
			last := e.log.List(1)[0]
			if last.Operation != "collab.page.reply."+c.decision || last.Status != "error" || last.RefusalCode != collabCodeStoreUnavail ||
				last.Parameters["state"] != collab.RequestStateAwaitingApproval {
				t.Fatalf("audit = %+v", last)
			}
		})
	}
}

// The page that offers the decision releases the question and the reply, so it
// is audited whether or not a decision follows (contract C15).
func TestCollabReplyPageOfferAudited(t *testing.T) {
	e := newReplyEnv(t, rpPreview(t))
	e.offer()
	entries := e.log.List(10)
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	last := entries[0]
	want := map[string]string{
		"caller_principal": cpOwner, "owner_principal": cpOwner, "recipient_principal": cpOwner,
		"project_id": rpProject, "request_id": rpID, "sender_principal": cpRecipient,
		"snapshot_id": rpSnapshot, "snapshot_version": "3", "claim_fence": "2", "citation_count": "2",
		"authority_revision_observed": "7", "state": collab.RequestStateAwaitingApproval,
		"surface": "collab-decide-page", "provider": "zitadel", "subject": "z-owner",
	}
	if last.Operation != "collab.page.signin" || last.Status != "succeeded" || last.RefusalCode != "" || !maps.Equal(last.Parameters, want) {
		t.Fatalf("audit = %+v", last)
	}
}

// The labels of a cited source stand beside other text: every component of the
// path is isolated, the section and the revision too, and a block with
// right-to-left text says so, the question and the reply included.
func TestCollabReplyPageIsolatesLabels(t *testing.T) {
	const alef, bet = "\u05d0", "\u05d1"
	p := rpPreview(t)
	p.Request.Question, p.Request.Reply.Text = alef+" 1", "one "+bet
	p.Cited[0].Path, p.Cited[0].Section, p.Cited[0].Revision = "docs/"+alef+"/"+bet+".md", alef+" 1", bet
	rpDigest(t, &p)
	e := newReplyEnv(t, p)
	rec, _, _ := e.open()
	body := rec.Body.String()
	texts := elements(t, body, "pre")
	if rec.Code != http.StatusOK || len(texts) != 5 {
		t.Fatalf("page = %d, %d texts", rec.Code, len(texts))
	}
	// The second citation names the first source.
	meta := drawnApart(texts[4])
	want := "\npath: [docs]/[" + alef + "]/[" + bet + ".md]\nsection: [" + alef + " 1]\nrevision: [" + bet + "]\nkind: original\n"
	if !strings.Contains(meta, want) {
		t.Errorf("metadata %q has no %q", meta, want)
	}
	// So is a summary's, which has no section.
	if got := drawnApart(texts[3]); !strings.Contains(got, "\npath: [docs]/[summary-path-sentinel.md]\nsection: \nrevision: [revision-sentinel]\n") {
		t.Errorf("metadata %q", got)
	}
	counts := []int{0, 1, 1, 0, 4}
	sections := elements(t, body, "section")
	if len(sections) != len(counts) {
		t.Fatalf("%d sections", len(sections))
	}
	for i, section := range sections {
		line := ""
		for c := section.FirstChild; c != nil; c = c.NextSibling {
			if c.Type == html.ElementNode && c.Data == "p" && len(c.Attr) == 1 && c.Attr[0].Val == "direction" {
				line = c.FirstChild.Data
			}
		}
		wantLine := ""
		if counts[i] != 0 {
			wantLine = fmt.Sprintf("Right-to-left characters in this block: %d.", counts[i])
		}
		if (wantLine == "") != (line == "") || !strings.HasPrefix(line, wantLine) {
			t.Errorf("section %d: line %q, want %q", i, line, wantLine)
		}
	}
}

// A request without authority is shown without question, reply, citations or
// title, whatever the preview holds, and offers nothing.
func TestCollabReplyPageAuthorityLost(t *testing.T) {
	cases := map[string]func(*collab.ReplyPreview){
		"flag":            func(p *collab.ReplyPreview) { p.AuthorityLost = true },
		"stored state":    func(p *collab.ReplyPreview) { p.Request.State = collab.RequestStateAuthorityLost },
		"effective state": func(p *collab.ReplyPreview) { p.Request.EffectiveState = collab.RequestStateAuthorityLost },
		"bare record": func(p *collab.ReplyPreview) {
			*p = collab.ReplyPreview{AuthorityLost: true, Request: collab.Request{ID: rpID, ProjectID: rpProject}}
		},
		"flag, archived": func(p *collab.ReplyPreview) { p.AuthorityLost, p.Project.Archived = true, true },
	}
	for name, lose := range cases {
		t.Run(name, func(t *testing.T) {
			p := rpPreview(t)
			digest := p.Request.ReplyDigest
			lose(&p)
			e := newReplyEnv(t, p)
			rec, _, form := e.open()
			body := rec.Body.String()
			if rec.Code != http.StatusOK || form.Get("challenge") != "" || len(replyDecisions(t, body)) != 0 {
				t.Fatalf("callback = %d %s", rec.Code, body)
			}
			replyNoSentinel(t, "the page", body)
			if texts, _ := preBlocks(t, body); len(texts) != 0 {
				t.Fatalf("blocks = %q", texts)
			}
			want := []string{"Signed in as dmitrii.", "Request: " + rpID, "Project: " + rpProject,
				"State: authority_lost", collabReplyLost, "There is nothing to decide here."}
			if got := replyLines(t, body); !slices.Equal(got, want) {
				t.Fatalf("lines = %q", got)
			}
			if strings.Contains(body, digest) {
				t.Fatal("the page holds the reply digest")
			}
			for k := range e.flow.m {
				if strings.HasPrefix(k, collabKindDecide+"|") {
					t.Fatal("a decision was stored")
				}
			}
			last := e.log.List(1)[0]
			wantFence := ""
			if p.Request.ClaimFence != 0 {
				wantFence = "2"
			}
			if last.Status != "succeeded" || last.Parameters["state"] != "authority_lost" || last.Parameters["request_id"] != rpID ||
				last.Parameters["project_id"] != rpProject || last.Parameters["claim_fence"] != wantFence ||
				last.Parameters["recipient_principal"] != p.Request.RecipientPrincipal {
				t.Fatalf("audit = %+v", last)
			}
		})
	}
}

func TestCollabReplyPageArchived(t *testing.T) {
	p := rpPreview(t)
	p.Project.Archived = true
	e := newReplyEnv(t, p)
	rec, _, form := e.open()
	body := rec.Body.String()
	if rec.Code != http.StatusConflict || form.Get("challenge") != "" || !strings.Contains(body, collabReplyArchived) {
		t.Fatalf("callback = %d %s", rec.Code, body)
	}
	replyNoSentinel(t, "the page", body)
	if texts, _ := preBlocks(t, body); len(texts) != 0 || strings.Contains(body, "shown below") {
		t.Fatalf("blocks = %q: %s", texts, body)
	}
	// Content that an archived project no longer holds does not make the
	// page a failed read.
	p.Request.Question, p.Request.Reply, p.Request.ReplyDigest, p.Cited = "", nil, "", nil
	if rec, _, _ := newReplyEnv(t, p).open(); rec.Code != http.StatusConflict {
		t.Fatalf("emptied = %d %s", rec.Code, rec.Body.String())
	}
}

// Only a draft awaiting approval within its deadline is offered for a decision.
func TestCollabReplyPageOffers(t *testing.T) {
	state := func(stored, effective string, draft bool) func(*collab.ReplyPreview) {
		return func(p *collab.ReplyPreview) {
			p.Request.State, p.Request.EffectiveState = stored, effective
			if !draft {
				p.Request.Reply, p.Request.ReplyDigest, p.Cited = nil, "", nil
			}
		}
	}
	emptied := func(stored, effective string, fence int64) func(*collab.ReplyPreview) {
		return func(p *collab.ReplyPreview) {
			state(stored, effective, false)(p)
			p.Request.Question, p.Request.ClaimFence = "", fence
		}
	}
	for _, c := range []struct {
		name            string
		set             func(*collab.ReplyPreview)
		headings        int
		line            string
		missingQuestion bool
	}{
		{"completed", state("completed", "completed", true), 5, "State: completed", false},
		{"expired draft", state("awaiting_approval", "expired", true), 5, "State: expired (stored as awaiting_approval)", false},
		{"completed, content deleted", func(p *collab.ReplyPreview) {
			state("completed", "completed", false)(p)
			p.Request.Question = ""
		}, 1, collabReplyNoDraft, true},
		{"pending", state("pending", "pending", false), 2, collabReplyNoDraft, false},
		{"claimed", state("claimed", "claimed", false), 2, collabReplyNoDraft, false},
		{"running", state("running", "running", false), 2, collabReplyNoDraft, false},
		{"outcome unknown", state("running", "outcome_unknown", false), 2, "State: outcome_unknown (stored as running)", false},
		{"refused", func(p *collab.ReplyPreview) {
			state("refused", "refused", false)(p)
			p.Request.Question = ""
		}, 1, collabReplyNoQuestion, true},
		// Over, so the question may be deleted; never claimed where it can be.
		{"cancelled", emptied("cancelled", "cancelled", 0), 1, collabReplyNoQuestion, true},
		{"refused unclaimed", emptied("refused", "refused", 0), 1, collabReplyNoQuestion, true},
		{"unavailable", emptied("pending", "unavailable", 0), 1, "State: unavailable (stored as pending)", true},
		{"expired, purged", emptied("awaiting_approval", "expired", 2), 1, "State: expired (stored as awaiting_approval)", true},
		{"outcome unknown, purged", emptied("running", "outcome_unknown", 2), 1, "State: outcome_unknown (stored as running)", true},
		{"pending unclaimed", func(p *collab.ReplyPreview) {
			state("pending", "pending", false)(p)
			p.Request.ClaimFence = 0
		}, 2, "Claim fence: 0", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := rpPreview(t)
			c.set(&p)
			e := newReplyEnv(t, p)
			rec, _, form := e.open()
			body := rec.Body.String()
			if rec.Code != http.StatusOK || form.Get("challenge") != "" || len(replyDecisions(t, body)) != 0 {
				t.Fatalf("callback = %d %s", rec.Code, body)
			}
			headings, _ := replyBlocks(t, body)
			lines := replyLines(t, body)
			if len(headings) != c.headings || !slices.Contains(lines, c.line) || slices.Contains(lines, collabReplyConsequence) ||
				slices.Contains(lines, collabReplyNoQuestion) != c.missingQuestion {
				t.Fatalf("headings %q, lines %q", headings, lines)
			}
			last := e.log.List(1)[0]
			count := ""
			if p.Request.Reply != nil {
				count = "2"
			}
			if last.Status != "succeeded" || last.Parameters["citation_count"] != count {
				t.Fatalf("audit = %+v", last)
			}
		})
	}
}

// A preview that lacks a part, or whose digest is not that of what it holds, is
// a failed read: nothing of it is shown and nothing is offered.
func TestCollabReplyPageIncomplete(t *testing.T) {
	redigest := func(fn func(*collab.ReplyPreview)) func(*testing.T, *collab.ReplyPreview) {
		return func(t *testing.T, p *collab.ReplyPreview) { fn(p); rpDigest(t, p) }
	}
	plain := func(fn func(*collab.ReplyPreview)) func(*testing.T, *collab.ReplyPreview) {
		return func(_ *testing.T, p *collab.ReplyPreview) { fn(p) }
	}
	// noDraft leaves a request in the states with its question and no draft.
	noDraft := func(stored, effective string) func(*collab.ReplyPreview) {
		return func(p *collab.ReplyPreview) {
			p.Request.State, p.Request.EffectiveState = stored, effective
			p.Request.Reply, p.Request.ReplyDigest, p.Cited = nil, "", nil
		}
	}
	unclaimed := func(stored, effective string) func(*testing.T, *collab.ReplyPreview) {
		return plain(func(p *collab.ReplyPreview) {
			noDraft(stored, effective)(p)
			p.Request.ClaimFence = 0
		})
	}
	unasked := func(stored, effective string) func(*testing.T, *collab.ReplyPreview) {
		return plain(func(p *collab.ReplyPreview) {
			noDraft(stored, effective)(p)
			p.Request.Question = ""
		})
	}
	const unread = http.StatusServiceUnavailable
	cases := []struct {
		name   string
		damage func(*testing.T, *collab.ReplyPreview)
		status int
	}{
		{"nothing", plain(func(p *collab.ReplyPreview) { *p = collab.ReplyPreview{} }), unread},
		{"another request", redigest(func(p *collab.ReplyPreview) { p.Request.ID = rpUnknown }), unread},
		{"no state", plain(func(p *collab.ReplyPreview) { p.Request.State = "" }), unread},
		{"no project", redigest(func(p *collab.ReplyPreview) { p.Request.ProjectID, p.Project.ID = "", "" }), unread},
		{"another project", plain(func(p *collab.ReplyPreview) { p.Project.ID = "cprj_01ARZ3NDEKTSV4RRFFQ69G5FAW" }), unread},
		{"no owner", plain(func(p *collab.ReplyPreview) { p.Project.OwnerPrincipal = "" }), unread},
		{"no sender", redigest(func(p *collab.ReplyPreview) { p.Request.SenderPrincipal = "" }), unread},
		{"no recipient", redigest(func(p *collab.ReplyPreview) { p.Request.RecipientPrincipal = "" }), unread},
		{"no snapshot id", redigest(func(p *collab.ReplyPreview) { p.Request.Snapshot.SnapshotID = "" }), unread},
		{"no snapshot version", redigest(func(p *collab.ReplyPreview) { p.Request.Snapshot.Version = 0 }), unread},
		{"no manifest digest", redigest(func(p *collab.ReplyPreview) { p.Request.Snapshot.ManifestDigest = "" }), unread},
		{"no question", plain(func(p *collab.ReplyPreview) { p.Request.Question = "" }), unread},
		{"no reply", plain(func(p *collab.ReplyPreview) { p.Request.Reply = nil }), unread},
		{"unknown outcome", redigest(func(p *collab.ReplyPreview) { p.Request.Reply.Outcome = "other" }), unread},
		{"answered without citations", redigest(func(p *collab.ReplyPreview) { p.Request.Reply.Citations = nil }), unread},
		{"no reply digest", plain(func(p *collab.ReplyPreview) { p.Request.ReplyDigest, p.Request.Reply.Digest = "", "" }), unread},
		{"two reply digests", plain(func(p *collab.ReplyPreview) { p.Request.Reply.Digest = rpManifest }), unread},
		{"a cited source missing", plain(func(p *collab.ReplyPreview) { p.Cited = p.Cited[:1] }), unread},
		{"no cited sources", plain(func(p *collab.ReplyPreview) { p.Cited = nil }), unread},
		{"a cited source of other content", plain(func(p *collab.ReplyPreview) { p.Cited[0].ContentSHA256 = rpManifest }), unread},
		{"a cited source without a path", plain(func(p *collab.ReplyPreview) { p.Cited[0].Path = "" }), unread},
		{"undigestable", plain(func(p *collab.ReplyPreview) { p.Request.Reply.Text = "reply-sentinel \xff" }), unread},
		{"other text than digested", plain(func(p *collab.ReplyPreview) { p.Request.Reply.Text += " and more" }), http.StatusConflict},
		{"other fence than digested", plain(func(p *collab.ReplyPreview) { p.Request.ClaimFence++ }), http.StatusConflict},
		{"other citation than digested", plain(func(p *collab.ReplyPreview) { p.Request.Reply.Citations[1].EndLine = 1 }), http.StatusConflict},
		{"other sender than digested", plain(func(p *collab.ReplyPreview) { p.Request.SenderPrincipal = cpStranger }), http.StatusConflict},
		// What the reply digest does not cover is just as much a part.
		{"no creation time", plain(func(p *collab.ReplyPreview) { p.Request.CreatedAt = time.Time{} }), unread},
		{"no deadline", plain(func(p *collab.ReplyPreview) { p.Request.Deadline = time.Time{} }), unread},
		{"no project title", plain(func(p *collab.ReplyPreview) { p.Project.Title = "" }), unread},
		{"no owner team", plain(func(p *collab.ReplyPreview) { p.Project.OwnerTenant = "" }), unread},
		{"no authority revision", plain(func(p *collab.ReplyPreview) { p.Project.AuthorityRevision = 0 }), unread},
		{"archived, no owner team", plain(func(p *collab.ReplyPreview) { p.Project.Archived, p.Project.OwnerTenant = true, "" }), unread},
		{"no effective state", plain(func(p *collab.ReplyPreview) { p.Request.EffectiveState = "" }), unread},
		{"unknown effective state", plain(func(p *collab.ReplyPreview) { p.Request.EffectiveState = "other" }), unread},
		{"unknown stored state", plain(func(p *collab.ReplyPreview) { p.Request.State = "other" }), unread},
		{"a derived state as stored", plain(func(p *collab.ReplyPreview) { p.Request.State = collab.StateExpired }), unread},
		{"a draft without a claim fence", redigest(func(p *collab.ReplyPreview) { p.Request.ClaimFence = 0 }), unread},
		{"a draft of a refused request without a claim fence", redigest(func(p *collab.ReplyPreview) {
			p.Request.State, p.Request.EffectiveState, p.Request.ClaimFence = collab.RequestStateRefused, collab.RequestStateRefused, 0
		}), unread},
		{"a negative claim fence", plain(func(p *collab.ReplyPreview) {
			noDraft(collab.RequestStatePending, collab.RequestStatePending)(p)
			p.Request.ClaimFence = -1
		}), unread},
		{"claimed without a claim fence", unclaimed(collab.RequestStateClaimed, collab.RequestStateClaimed), unread},
		{"running without a claim fence", unclaimed(collab.RequestStateRunning, collab.RequestStateRunning), unread},
		{"outcome unknown without a claim fence", unclaimed(collab.RequestStateRunning, collab.RequestStateOutcomeUnknown), unread},
		{"completed without a claim fence", unclaimed(collab.RequestStateCompleted, collab.RequestStateCompleted), unread},
		{"expired claim without a claim fence", unclaimed(collab.RequestStateClaimed, collab.StateExpired), unread},
		{"pending without a question", unasked(collab.RequestStatePending, collab.RequestStatePending), unread},
		{"claimed without a question", unasked(collab.RequestStateClaimed, collab.RequestStateClaimed), unread},
		{"running without a question", unasked(collab.RequestStateRunning, collab.RequestStateRunning), unread},
		{"lapsed claim without a question", unasked(collab.RequestStateClaimed, collab.RequestStatePending), unread},
		{"a cited source without a kind", plain(func(p *collab.ReplyPreview) { p.Cited[1].Kind = "" }), unread},
		{"a cited source of an unknown kind", plain(func(p *collab.ReplyPreview) { p.Cited[1].Kind = "other" }), unread},
		{"a cited source without a classification", plain(func(p *collab.ReplyPreview) { p.Cited[0].Classification = "" }), unread},
		{"a cited source of an unknown classification", plain(func(p *collab.ReplyPreview) { p.Cited[0].Classification = "secret" }), unread},
		{"a cited source without a size", plain(func(p *collab.ReplyPreview) { p.Cited[0].Size = 0 }), unread},
		{"a cited source without lines", plain(func(p *collab.ReplyPreview) { p.Cited[0].Lines = 0 }), unread},
		{"a citation ending before it starts", redigest(func(p *collab.ReplyPreview) {
			p.Request.Reply.Citations[0].StartLine, p.Request.Reply.Citations[0].EndLine = 2, 1
		}), unread},
		{"a citation with only an end line", redigest(func(p *collab.ReplyPreview) {
			p.Request.Reply.Citations[0].StartLine, p.Request.Reply.Citations[0].EndLine = 0, 1
		}), unread},
		{"a citation with only a start line", redigest(func(p *collab.ReplyPreview) {
			p.Request.Reply.Citations[0].StartLine, p.Request.Reply.Citations[0].EndLine = 1, 0
		}), unread},
		{"a citation past the end of its source", redigest(func(p *collab.ReplyPreview) {
			p.Request.Reply.Citations[0].StartLine, p.Request.Reply.Citations[0].EndLine = 1, p.Cited[0].Lines+1
		}), unread},
		{"a citation without a source id", redigest(func(p *collab.ReplyPreview) {
			p.Request.Reply.Citations[1].SourceID, p.Cited[0].SourceID = "", ""
		}), unread},
		{"a citation without a content digest", redigest(func(p *collab.ReplyPreview) {
			p.Request.Reply.Citations[1].ContentSHA256, p.Cited[0].ContentSHA256 = "", ""
		}), unread},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := rpPreview(t)
			c.damage(t, &p)
			e := newReplyEnv(t, p)
			rec, _, form := e.open()
			body := rec.Body.String()
			message, status, code := "cannot be read right now", "error", collabCodeStoreUnavail
			if c.status == http.StatusConflict {
				message, status, code = collabReplyMismatch, "denied", "collab_digest_mismatch"
			}
			if rec.Code != c.status || form.Get("challenge") != "" || !strings.Contains(body, message) {
				t.Fatalf("callback = %d %s", rec.Code, body)
			}
			replyNoSentinel(t, "the page", body)
			if last := e.log.List(1)[0]; last.Status != status || last.RefusalCode != code {
				t.Fatalf("audit = %+v", last)
			}
		})
	}
}

func TestCollabReplyPageReadRefusals(t *testing.T) {
	unknown := replyNotFoundPage(t)
	for _, c := range []struct {
		err                    error
		status                 int
		message, audit, refuse string
	}{
		{collab.ErrRequestNotFound, 404, "", "denied", "collab_request_not_found"},
		{collab.ErrNotFound, 404, "", "denied", "collab_request_not_found"},
		{collab.ErrWrongSigner, 404, "", "denied", "collab_request_not_found"},
		{collab.ErrNotOwner, 404, "", "denied", "collab_request_not_found"},
		{collab.ErrAuthorityLost, 409, collabReplyAuthorityGone, "denied", "collab_authority_lost"},
		{collab.ErrBusy, 503, collabReplyBusy, "error", "collab_busy"},
		{collab.ErrOwnerRoleUnavailable, 503, collabReplyRoleUnknown, "error", "collab_role_unavailable"},
		{collab.ErrSnapshotUnavailable, 503, collabReplySnapshotUnread, "error", "collab_snapshot_unavailable"},
		{collab.ErrDigestMismatch, 409, collabReplyMismatch, "denied", "collab_digest_mismatch"},
		{&collab.DeniedError{Reason: collab.ReasonOperationNotAllowed}, 403, collabReplyDenied, "denied", "collab_access_denied"},
		{context.DeadlineExceeded, 503, "cannot be read right now", "error", "collab_store_unavailable"},
	} {
		t.Run(c.err.Error(), func(t *testing.T) {
			e := newReplyEnv(t, rpPreview(t))
			e.svc.readErr = fmt.Errorf("preview: %w", c.err)
			rec, _, form := e.open()
			body := rec.Body.String()
			if rec.Code != c.status || form.Get("challenge") != "" {
				t.Fatalf("callback = %d %s", rec.Code, body)
			}
			if c.status == http.StatusNotFound && body != unknown {
				t.Fatalf("not the not-found page: %s", body)
			}
			if !strings.Contains(body, c.message) {
				t.Fatalf("body = %s", body)
			}
			if last := e.log.List(1)[0]; last.Operation != "collab.page.signin" || last.Status != c.audit || last.RefusalCode != c.refuse ||
				last.Parameters["request_id"] != rpID {
				t.Fatalf("audit = %+v", last)
			}
		})
	}
}

// A preview that does not match its digest may mean damage in the request or in
// the snapshot it pins: the log line sends an operator to both, as the page does.
func TestCollabReplyPageDigestMismatchIsLogged(t *testing.T) {
	logs := &bytes.Buffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	e := newReplyEnv(t, rpPreview(t))
	e.svc.readErr = fmt.Errorf("preview: %w", collab.ErrDigestMismatch)
	e.open()
	want := `level=ERROR msg="collab page: stored reply or its pinned snapshot does not match its digest" request_id=` + rpID
	if !strings.Contains(logs.String(), want) {
		t.Errorf("log = %s, want %s", logs.String(), want)
	}
}

func TestCollabReplyPageDecisionRefusals(t *testing.T) {
	unknown := replyNotFoundPage(t)
	for _, c := range []struct {
		err                  error
		status               int
		message, audit, code string
	}{
		{collab.ErrRequestNotFound, 404, collabNotFoundMessage, "denied", "collab_request_not_found"},
		{collab.ErrNotFound, 404, collabNotFoundMessage, "denied", "collab_request_not_found"},
		{collab.ErrWrongSigner, 404, collabNotFoundMessage, "denied", "collab_request_not_found"},
		{collab.ErrNotOwner, 404, collabNotFoundMessage, "denied", "collab_request_not_found"},
		{collab.ErrAuthorityLost, 409, collabReplyAuthorityGone, "failed", "collab_authority_lost"},
		{collab.ErrSnapshotSuperseded, 409, collabReplySuperseded, "failed", "collab_snapshot_superseded"},
		{collab.ErrSnapshotNotFound, 409, collabReplySnapshotGone, "failed", "collab_snapshot_not_found"},
		{collab.ErrExpired, 409, collabReplyExpired, "failed", "collab_expired"},
		{collab.ErrRequestClosed, 409, collabReplyClosed, "failed", "collab_request_closed"},
		{collab.ErrStateConflict, 409, collabReplyStale, "failed", "collab_state_conflict"},
		{collab.ErrStaleFence, 409, collabReplyStale, "failed", "collab_stale_fence"},
		{collab.ErrIdempotencyConflict, 409, collabReplyStale, "failed", "collab_idempotency_conflict"},
		{collab.ErrDigestMismatch, 409, collabReplyDecisionRefused, "failed", "collab_digest_mismatch"},
		{collab.ErrCitationInvalid, 422, collabReplyCitation, "failed", "collab_citation_invalid"},
		{&collab.ContentError{Rule: "token"}, 422, collabReplyProhibited, "failed", "collab_prohibited_content"},
		{collab.ErrArchived, 409, collabReplyProjectArchived, "failed", "collab_project_archived"},
		{&collab.DeniedError{Reason: collab.ReasonOperationNotAllowed}, 403, collabReplyDenied, "failed", "collab_access_denied"},
		{collab.ErrOperationNotAllowed, 422, collabReplyDenied, "failed", "collab_operation_not_allowed"},
		{collab.ErrOwnerRoleUnavailable, 503, collabReplyRoleUnknown, "failed", "collab_role_unavailable"},
		{collab.ErrSnapshotUnavailable, 503, collabReplySnapshotUnread, "failed", "collab_snapshot_unavailable"},
		{collab.ErrBusy, 503, collabReplyBusy, "failed", "collab_busy"},
		// A decision that failed without a name may have been applied.
		{context.DeadlineExceeded, 503, collabOutcomeUnknown, "error", "collab_store_unavailable"},
	} {
		t.Run(c.err.Error(), func(t *testing.T) {
			e := newReplyEnv(t, rpPreview(t))
			ck, form := e.offer()
			e.svc.change(func(f *fakeReplies) { f.applyErr = fmt.Errorf("decide: %w", c.err) })
			got := e.confirm(ck, form, "approve")
			body := got.Body.String()
			// html/template writes none of these sentences differently.
			if got.Code != c.status || !strings.Contains(body, c.message) || strings.Contains(body, "was recorded") {
				t.Fatalf("confirm = %d %s", got.Code, body)
			}
			if c.status == http.StatusNotFound && body != unknown {
				t.Fatalf("not the not-found page: %s", body)
			}
			if calls := e.svc.decided(); len(calls) != 1 {
				t.Fatalf("calls = %q", calls)
			}
			if last := e.log.List(1)[0]; last.Operation != "collab.page.reply.approve" || last.Status != c.audit || last.RefusalCode != c.code {
				t.Fatalf("audit = %+v", last)
			}
		})
	}
}

func TestCollabReplyPageReplayAndBrowserBinding(t *testing.T) {
	e := newReplyEnv(t, rpPreview(t))
	ck, form := e.offer()
	other := &http.Cookie{Name: ck.Name, Value: "other"}
	if got := e.confirm(other, form, "approve"); got.Code != http.StatusBadRequest {
		t.Fatalf("other browser = %d", got.Code)
	}
	if got := e.confirm(nil, form, "approve"); got.Code != http.StatusBadRequest {
		t.Fatalf("no cookie = %d", got.Code)
	}
	if calls := e.svc.decided(); len(calls) != 0 {
		t.Fatalf("calls = %q", calls)
	}
	if got := e.confirm(ck, form, "approve"); got.Code != http.StatusOK {
		t.Fatalf("confirm = %d %s", got.Code, got.Body.String())
	}
	for _, decision := range []string{"approve", "reject"} {
		if got := e.confirm(ck, form, decision); got.Code != http.StatusBadRequest {
			t.Fatalf("replayed %s = %d", decision, got.Code)
		}
	}
	if calls := e.svc.decided(); len(calls) != 1 {
		t.Fatalf("calls = %q", calls)
	}
	// A decision the page never offered is none.
	e = newReplyEnv(t, rpPreview(t))
	ck, form = e.offer()
	if got := e.confirm(ck, form, "publish"); got.Code != http.StatusBadRequest || len(e.svc.decided()) != 0 {
		t.Fatalf("publish = %d %q", got.Code, e.svc.decided())
	}
}

func TestCollabReplyPageNeedsService(t *testing.T) {
	e := newCollabPageEnv(t)
	got := e.send(http.MethodGet, "/collab/replies/"+rpID, nil, nil)
	if got.Code != http.StatusNotFound || got.Body.String() != replyNotFoundPage(t) {
		t.Fatalf("link without a service = %d %s", got.Code, got.Body.String())
	}
	start := e.send(http.MethodPost, collabStartPath, nil, url.Values{"kind": {collabKindReply}, "id": {rpID}})
	if start.Code != http.StatusNotFound {
		t.Fatalf("start without a service = %d", start.Code)
	}
}

// What the recipient reads is exactly what is stored: nothing hidden,
// reordered or turned into markup, in the question, the reply, the title or a
// label of a source.
func TestCollabReplyPageFidelity(t *testing.T) {
	const (
		question = "\nq <script>alert(1)</script> \u202e right-to-left\r\n</pre><form action=x>"
		reply    = "\r\nr zero\u200bwidth\ufeff <mark>U+202E</mark> \x00\u2028end\n"
		title    = "t <script>alert(2)</script> \u2066iso\u2069"
		path     = "docs/</pre><img src=x>.md"
	)
	p := rpPreview(t)
	p.Project.Title, p.Request.Question, p.Request.Reply.Text = title, question, reply
	p.Cited[0].Path = path
	rpDigest(t, &p)
	e := newReplyEnv(t, p)
	rec, _, _ := e.open()
	body := rec.Body.String()
	if got := replyDecisions(t, body); !slices.Equal(got, []string{"approve", "reject"}) {
		t.Fatalf("callback = %d %s", rec.Code, body)
	}
	_, texts := replyBlocks(t, body)
	if texts["Question"] != question || texts["Reply"] != reply || texts["Project title"] != title {
		t.Fatalf("texts = %q", texts)
	}
	if !strings.Contains(texts["Citation 2 of 2"], "path: "+path+"\n") {
		t.Fatalf("citation = %q", texts["Citation 2 of 2"])
	}
	_, markers := preBlocks(t, body)
	if !slices.Equal(markers, []int{2, 2, 5, 0, 0}) {
		t.Fatalf("markers = %v", markers)
	}
	for _, n := range []int{2, 5} {
		if !strings.Contains(body, "Characters shown as markers in this block: "+strconv.Itoa(n)+".") {
			t.Fatalf("no count line for %d", n)
		}
	}
	for _, el := range []string{"script", "img"} {
		if got := replyElements(t, body, el); len(got) != 0 {
			t.Fatalf("content became <%s>", el)
		}
	}
	if forms := replyElements(t, body, "form"); len(forms) != 1 {
		t.Fatalf("forms = %d", len(forms))
	}
	// No line and no heading carries stored text, which they would not mark.
	for _, line := range append(replyLines(t, body), func() (out []string) {
		for _, h := range replyElements(t, body, "h2") {
			out = append(out, replyText(h))
		}
		return out
	}()...) {
		for _, stored := range []string{"alert(", "zero", "docs/", "sentinel"} {
			if strings.Contains(line, stored) {
				t.Fatalf("%q carries stored text", line)
			}
		}
	}
}

func TestCollabReplyPageLargest(t *testing.T) {
	p := rpPreview(t)
	p.Request.Question = strings.Repeat("q", collab.MaxQuestionBytes)
	p.Request.Reply.Text = strings.Repeat("<", collab.MaxReplyBytes)
	p.Request.Reply.Citations, p.Cited = nil, nil
	for i := range collab.MaxReplyCitations {
		s := collab.Source{SourceID: collab.SourceID(rpProject, "docs/"+strconv.Itoa(i), ""), Path: "docs/" + strconv.Itoa(i),
			Kind: collab.SourceKindExcerpt, Classification: collab.ClassificationPublic, Size: 1, Lines: 1,
			ContentSHA256: collab.ContentSHA256([]byte("x"))}
		p.Cited = append(p.Cited, s)
		p.Request.Reply.Citations = append(p.Request.Reply.Citations, collab.Citation{SourceID: s.SourceID, ContentSHA256: s.ContentSHA256})
	}
	rpDigest(t, &p)
	e := newReplyEnv(t, p)
	ck, form := e.offer()
	rec, _, _ := newReplyEnv(t, p).open()
	_, texts := replyBlocks(t, rec.Body.String())
	if texts["Question"] != p.Request.Question || texts["Reply"] != p.Request.Reply.Text || texts["Citation 20 of 20"] == "" {
		t.Fatal("not whole")
	}
	if got := e.confirm(ck, form, "approve"); got.Code != http.StatusOK {
		t.Fatalf("confirm = %d", got.Code)
	}
}

// No audit row of the reply pages holds the question, the reply, a title, a
// label of a source or the digest of the reply.
func TestCollabReplyPageAuditRedaction(t *testing.T) {
	p := rpPreview(t)
	digest := p.Request.ReplyDigest
	e := newReplyEnv(t, p)
	ck, form := e.offer()
	e.confirm(ck, form, "approve")
	ck, form = e.offer()
	e.svc.change(func(f *fakeReplies) { f.applyErr = collab.ErrRequestClosed })
	e.confirm(ck, form, "reject")
	e.svc.change(func(f *fakeReplies) { f.applyErr = nil })
	ck, form = e.offer()
	e.svc.change(func(f *fakeReplies) { f.preview.Request.Question = "another question-sentinel" })
	e.confirm(ck, form, "approve")
	e.signIn(collabKindReply, rpID, "z-recipient")
	e.svc.change(func(f *fakeReplies) { f.preview.AuthorityLost = true })
	e.open()
	e.svc.change(func(f *fakeReplies) { f.preview.AuthorityLost, f.preview.Cited = false, nil })
	e.open()
	entries := e.log.List(100)
	// At least the three decisions and the three sign-ins that offer none.
	if len(entries) < 6 {
		t.Fatalf("entries = %d", len(entries))
	}
	for i := range entries {
		b, err := json.Marshal(entries[i])
		if err != nil {
			t.Fatal(err)
		}
		replyNoSentinel(t, entries[i].Operation, string(b))
		if strings.Contains(string(b), digest) || strings.Contains(string(b), p.Cited[0].SourceID) {
			t.Errorf("%s holds a digest or a source: %s", entries[i].Operation, b)
		}
	}
}

// A failed read never reaches the decision: the record is read again at the
// confirmation, and a failure there applies nothing.
func TestCollabReplyPageUnreadableAtDecision(t *testing.T) {
	e := newReplyEnv(t, rpPreview(t))
	ck, form := e.offer()
	e.svc.change(func(f *fakeReplies) { f.readErr = errors.New("read failed") })
	got := e.confirm(ck, form, "approve")
	if got.Code != http.StatusServiceUnavailable || len(e.svc.decided()) != 0 {
		t.Fatalf("confirm = %d %q", got.Code, e.svc.decided())
	}
}
