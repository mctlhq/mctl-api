package api

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"

	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/collab"
)

// drawnApart is the text of a node with every isolate written in brackets, so
// that what is isolated from what can be compared as a string.
func drawnApart(n *html.Node) string {
	if n.Type == html.TextNode {
		return n.Data
	}
	var b strings.Builder
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		b.WriteString(drawnApart(c))
	}
	if isIsolate(n) {
		return "[" + b.String() + "]"
	}
	return b.String()
}

// Two right-to-left names beside each other would change places. Every
// component of a path is isolated wherever the path is shown, the separators
// stand between the isolates, and the other labels are isolated too.
func TestCollabPublicationPageIsolatesLabels(t *testing.T) {
	const alef, bet = "\u05d0", "\u05d1"
	p := cpPreview(t,
		cpDoc{path: "docs/" + alef + "/" + bet + ".txt", section: alef + " 1", revision: bet, content: "plain\n"},
		cpDoc{path: "docs/plain.txt", content: "one " + alef + " " + bet + " two\n\u0627 \u0661\u0662\n"})
	e := newPublicationEnv(t, p)
	rec, _, _ := e.open()
	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("page = %d", rec.Code)
	}
	path := "[docs]/[" + alef + "]/[" + bet + ".txt]"
	headings, texts := elements(t, body, "h2"), elements(t, body, "pre")
	if len(headings) != 5 || len(texts) != 5 {
		t.Fatalf("%d headings, %d texts", len(headings), len(texts))
	}
	if got, want := drawnApart(headings[2]), "Document 1 of 2: content of "+path; got != want {
		t.Errorf("heading = %q, want %q", got, want)
	}
	meta := drawnApart(texts[1])
	for _, line := range []string{"\npath: " + path + "\n", "\nsection: [" + alef + " 1]\n", "\nrevision: [" + bet + "]\n"} {
		if !strings.Contains(meta, line) {
			t.Errorf("metadata %q has no %q", meta, line)
		}
	}
	// What is shown is still exactly what is stored.
	if rebuilt, stated := manifestDigestFromPage(t, body); rebuilt != stated {
		t.Errorf("manifest from the page digests to %s, page states %s", rebuilt, stated)
	}
	// The title, the first metadata, heading and content blocks and the second
	// content block hold right-to-left characters or not, and say which.
	counts := []int{0, 4, 2, 0, 5}
	for i, section := range elements(t, body, "section") {
		class, line := "", ""
		for _, a := range section.Attr {
			if a.Key == "class" {
				class = a.Val
			}
		}
		for c := section.FirstChild; c != nil; c = c.NextSibling {
			if c.Type == html.ElementNode && c.Data == "p" && len(c.Attr) == 1 && c.Attr[0].Val == "direction" {
				line = c.FirstChild.Data
			}
		}
		wantClass, wantLine := "block", ""
		if counts[i] != 0 {
			wantClass = "block rtl"
			wantLine = fmt.Sprintf("Right-to-left characters in this block: %d. They, and the digits, spaces and punctuation among them, are drawn from right to left, so what stands side by side on screen may be stored in another order.", counts[i])
		}
		if class != wantClass || line != wantLine {
			t.Errorf("section %d: class %q, line %q, want %q, %q", i, class, line, wantClass, wantLine)
		}
	}
	for _, rule := range []string{
		".block bdi,.block mark{direction:ltr;unicode-bidi:isolate}",
		".block.rtl h2,.block.rtl pre{border-left:.25rem solid var(--warn);",
	} {
		if !strings.Contains(body, rule) {
			t.Errorf("no %q in the page", rule)
		}
	}
}

func TestCollabPageBlockDirectionLine(t *testing.T) {
	for name, text := range map[string]string{
		"hebrew": "\u05d0", "arabic": "\u0627", "syriac": "\u0710", "thaana": "\u0780", "nko": "\u07ca",
		"adlam": "\U0001e900", "phoenician": "\U00010900", "hebrew presentation form": "\ufb1d",
		"arabic presentation form": "\ufe8d", "arabic-indic digit": "\u0661", "arabic decimal separator": "\u066b",
	} {
		for _, b := range []collabPageBlock{newCollabPageBlock("h", "a"+text+"b"), newCollabPageBlock("h"+text, "ab")} {
			if got := b.DirectionLine(); !strings.HasPrefix(got, "Right-to-left characters in this block: 1.") {
				t.Errorf("%s: %q", name, got)
			}
		}
	}
	// A marker is drawn as its label, and a combining mark takes the direction
	// of what it combines with.
	for _, text := range []string{"", "plain 12 + (3)", "\u043f \u03bb \u4e2d \u00e9 e\u0301", "\u200f\u202e\u0600", "\u05b0"} {
		if got := newCollabPageBlock("h", text).DirectionLine(); got != "" {
			t.Errorf("%+q: %q", text, got)
		}
	}
}

// The title of an invitation or grant page stands in a line with the ids of the
// project, which it must not be able to reorder. A title that closes the
// isolate or ends the paragraph would leave an override loose in that line, so
// no such character reaches it: each is a marker.
func TestCollabPageM1TitleIsolated(t *testing.T) {
	for name, c := range map[string]struct {
		title, drawn string
		marked       bool
	}{
		"override":            {"\u05d0 \u202e) x(\u05d1", "\u05d0 <U+202E>) x(\u05d1", true},
		"isolate closed":      {"Acme\u2069\u202e", "Acme<U+2069><U+202E>", true},
		"paragraph separator": {"Acme\u2029\u202e", "Acme<U+2029><U+202E>", true},
		"next line":           {"Acme\u0085\u202e", "Acme<U+0085><U+202E>", true},
		"file separator":      {"Acme\u001c\u202e", "Acme<U+001C><U+202E>", true},
		"carriage return":     {"Acme\r\u202e", "Acme<U+000D><U+202E>", true},
		"imitated marker":     {"\u05d0 U+202E <mark>", "\u05d0 U+202E <mark>", false},
	} {
		for _, k := range []struct{ kind, id string }{{"invitation", cpInvID}, {"grant", cpGrantID}} {
			t.Run(k.kind+" "+name, func(t *testing.T) {
				e := newCollabPageEnv(t)
				e.store.inv.Project.Title, e.store.grant.Project.Title = c.title, c.title
				rec, _, _ := e.signIn(k.kind, k.id, "z-owner")
				body := rec.Body.String()
				found := elements(t, body, "bdi")
				if rec.Code != http.StatusOK || len(found) != 1 ||
					found[0].PrevSibling == nil || found[0].PrevSibling.Data != "Project: " ||
					found[0].NextSibling == nil || !strings.HasPrefix(found[0].NextSibling.Data, " (cprj_") {
					t.Fatalf("page = %d %s", rec.Code, body)
				}
				var drawn strings.Builder
				for n := found[0].FirstChild; n != nil; n = n.NextSibling {
					switch {
					case n.Type == html.TextNode:
						drawn.WriteString(n.Data)
					case n.Data == "mark" && n.FirstChild != nil:
						drawn.WriteString("<" + n.FirstChild.Data + ">")
					default:
						t.Fatalf("title holds %q", n.Data)
					}
				}
				if drawn.String() != c.drawn {
					t.Errorf("title = %+q, want %+q", drawn.String(), c.drawn)
				}
				line := drawnApart(found[0].Parent)
				if i := strings.IndexFunc(line, collabMarked); i >= 0 {
					t.Errorf("line %+q holds a character that must be a marker", line)
				}
				const style = "p bdi mark{direction:ltr;unicode-bidi:isolate;"
				if got := strings.Contains(body, style); got != c.marked {
					t.Errorf("marker style drawn = %v, want %v", got, c.marked)
				}
			})
		}
	}
}

// A caller reads the audit rows that name them. On no page kind does such a row
// tell a record that exists and is somebody else's from one that does not.
func TestCollabPageAuditHidesExistence(t *testing.T) {
	type outcome struct {
		status, code, operation string
		params                  map[string]string
	}
	row := func(log *audit.Logger) outcome {
		e := log.List(1)[0]
		p := maps.Clone(e.Parameters)
		return outcome{status: e.Status, code: e.RefusalCode, operation: e.Operation, params: p}
	}
	refusals := []error{collab.ErrNotFound, collab.ErrWrongSigner, collab.ErrNotOwner, collab.ErrRequestNotFound}
	for _, k := range []struct{ kind, id, code, decision string }{
		{collabKindInvitation, cpInvID, "collab_invitation_not_found", "confirm"},
		{collabKindGrant, cpGrantID, "collab_grant_not_found", "confirm"},
		{collabKindPublication, cpSnapID, "collab_snapshot_not_found", "publish"},
		{collabKindReply, rpID, "collab_request_not_found", "approve"},
	} {
		for _, atDecision := range []bool{false, true} {
			var rows []outcome
			// Only the reply service answers that a request was not found.
			refusals := refusals
			if k.kind != collabKindReply {
				refusals = refusals[:3]
			}
			for _, refusal := range refusals {
				e := newPublicationEnv(t, cpDefaultPreview(t))
				replies := &fakeReplies{preview: rpPreview(t)}
				e.opts.Replies = replies
				e.page = e.h.collabPageRoutes()
				wrapped := fmt.Errorf("wrapped: %w", refusal)
				if !atDecision {
					switch k.kind {
					case collabKindInvitation:
						e.store.readErr = wrapped
					case collabKindGrant:
						e.opts.Store = grantReadStore{pageStore: e.store, err: wrapped}
						e.page = e.h.collabPageRoutes()
					case collabKindReply:
						replies.readErr = wrapped
					default:
						e.svc.readErr = wrapped
					}
				}
				_, ck, form := e.signIn(k.kind, k.id, "z-owner")
				if atDecision {
					e.store.writeErr, e.svc.applyErr, replies.applyErr = wrapped, wrapped, wrapped
					if got := e.confirm(ck, form, k.decision); got.Code != http.StatusNotFound {
						t.Fatalf("%s: confirm = %d", k.kind, got.Code)
					}
				}
				rows = append(rows, row(e.log))
			}
			for i, got := range rows {
				if got.code != k.code || got.status != "denied" || got.status != rows[0].status ||
					got.operation != rows[0].operation || !maps.Equal(got.params, rows[0].params) {
					t.Errorf("%s at decision %v, %v: row = %+v, of an unknown id %+v", k.kind, atDecision, refusals[i], got, rows[0])
				}
			}
		}
	}
}

// gatedWriter holds the first write of a response until it is let go, as a
// client that does not read would.
type gatedWriter struct {
	http.ResponseWriter
	held, let chan struct{}
	waited    bool
}

func (w *gatedWriter) Write(b []byte) (int, error) {
	if !w.waited {
		w.waited = true
		w.held <- struct{}{}
		<-w.let
	}
	return w.ResponseWriter.Write(b)
}

// Only so many pages that hold whole documents are worked on at once, and each
// keeps its place until its response is written.
func TestCollabPublicationPageAdmission(t *testing.T) {
	e := newPublicationEnv(t, cpDefaultPreview(t))
	e.opts.largeWait = 50 * time.Millisecond
	e.opts.Replies = &fakeReplies{preview: rpPreview(t)}
	routes := e.h.collabPageRoutes()
	held, let := make(chan struct{}), make(chan struct{})
	gate := func(path string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == path {
				w = &gatedWriter{ResponseWriter: w, held: held, let: let}
			}
			routes.ServeHTTP(w, r)
		})
	}
	done := make(chan int, collabPageLargeSlots)
	// A decision that waits to be taken while the slots fill up.
	e.page = routes
	_, waitingCk, waitingForm := e.open()
	// One slot is held by a decision, the others by pages, all of them while
	// their responses are written.
	_, ck, form := e.open()
	e.page = gate(collabConfirmPath)
	go func() { done <- e.confirm(ck, form, "discard").Code }()
	<-held
	e.page = gate(collabCallbackPath)
	for range collabPageLargeSlots - 1 {
		go func() {
			rec, _, _ := e.open()
			done <- rec.Code
		}()
		<-held
	}
	e.page = routes
	reads, decided := e.svc.read(), len(e.svc.decided())
	// The refusal must not invite a repeat of the request: its one-time entry
	// is gone.
	busy := func(what string, got int, body, retry string) {
		t.Helper()
		if got != http.StatusServiceUnavailable || !strings.Contains(body, collabPageLargeBusy) || retry != "" ||
			!strings.Contains(body, "reloading will not help") || !strings.Contains(body, "sign in again") ||
			strings.Contains(body, "secret body") {
			t.Fatalf("%s while full = %d %q %s", what, got, retry, body)
		}
		if last := e.log.List(1)[0]; last.RefusalCode != "collab_busy" || last.Status != "error" || last.Parameters["snapshot_id"] != cpSnapID ||
			last.Parameters["project_id"] != "" {
			t.Fatalf("%s: audit = %+v", what, last)
		}
		if e.svc.read() != reads || len(e.svc.decided()) != decided {
			t.Fatalf("%s while full read or decided", what)
		}
	}
	rec, _, _ := e.open()
	busy("a page", rec.Code, rec.Body.String(), rec.Header().Get("Retry-After"))
	got := e.confirm(waitingCk, waitingForm, "publish")
	busy("a decision", got.Code, got.Body.String(), got.Header().Get("Retry-After"))
	// Pages that hold no documents do not wait.
	if rec, _, _ := e.signIn(collabKindGrant, cpGrantID, "z-owner"); rec.Code != http.StatusOK {
		t.Fatalf("grant page while full = %d", rec.Code)
	}
	if rec, _, _ := e.signIn(collabKindReply, rpID, "z-owner"); rec.Code != http.StatusOK {
		t.Fatalf("reply page while full = %d", rec.Code)
	}
	for range collabPageLargeSlots {
		let <- struct{}{}
		if code := <-done; code != http.StatusOK {
			t.Fatalf("held response = %d", code)
		}
	}
	// As the refusal says, the refused decision cannot be sent again.
	if got := e.confirm(waitingCk, waitingForm, "publish"); got.Code != http.StatusBadRequest ||
		!strings.Contains(got.Body.String(), collabUnknownConfirm) || len(e.svc.decided()) != decided {
		t.Fatalf("refused decision sent again = %d %s", got.Code, got.Body.String())
	}
	// Every slot is free again, after refusals and failed reads too.
	e.svc.setReadErr(errors.New("boom"))
	for range 2 * collabPageLargeSlots {
		if rec, _, _ := e.open(); !strings.Contains(rec.Body.String(), "cannot be read right now") {
			t.Fatalf("failed read = %d %s", rec.Code, rec.Body.String())
		}
	}
	e.svc.setReadErr(nil)
	for range 2 * collabPageLargeSlots {
		rec, ck, form := e.open()
		if rec.Code != http.StatusOK || !slices.Equal(offeredDecisions(t, rec.Body.String()), []string{"publish", "discard"}) {
			t.Fatalf("after = %d %s", rec.Code, rec.Body.String())
		}
		if got := e.confirm(ck, form, "publish"); got.Code != http.StatusOK {
			t.Fatalf("decision after = %d", got.Code)
		}
	}
}

// meanwhile is the store with something done between the page's read of the
// record and its publication, as another session of the owner could.
type meanwhile struct {
	*collab.Store
	do func()
}

func (m meanwhile) PublishSnapshot(ctx context.Context, id, signer, digest string) (collab.Snapshot, error) {
	m.do()
	return m.Store.PublishSnapshot(ctx, id, signer, digest)
}

// What changes after the page has compared the record with what was shown and
// before the publication takes the project lock either is refused under that
// lock, or is something that has the same result one moment after a
// publication.
func TestCollabPGPublicationBetweenReadAndPublish(t *testing.T) {
	ctx := context.Background()
	type world struct {
		p              *pgPublication
		project, other string
		grant, pending collab.Grant
		snap           collab.Snapshot
	}
	// state is what is left that decides who can read what.
	state := func(w world) string {
		p := w.p
		preview := p.preview(w.snap.ID)
		out := fmt.Sprintf("%s title=%q rev=%d", preview.Snapshot.State, preview.Project.Title, preview.Project.AuthorityRevision)
		for _, who := range []string{p.b, w.other} {
			d, err := p.s.Access(ctx, w.project, who, collab.OperationQuery, time.Now())
			p.must(err)
			out += fmt.Sprintf(" %s=%v/%s", preview.AudienceGrant[who], d.Allowed, d.Reason)
		}
		return out
	}
	run := func(t *testing.T, change func(world), before bool) (string, string) {
		// A world of its own each time: an owner may hold only so many
		// projects.
		p := newPGPublication(t)
		w := world{p: p}
		w.project, w.grant = p.setup("window")
		w.other = randPrn(t)
		p.join(w.project, w.other)
		w.pending = p.requestQuery(w.project, w.other)
		w.snap = p.stage(w.project, []string{p.b, w.other})
		e := p.page()
		m := meanwhile{Store: p.s, do: func() {}}
		if before {
			m.do = func() { change(w) }
		}
		e.opts.Publications = m
		e.page = e.h.collabPageRoutes()
		_, ck, form := e.signIn(collabKindPublication, w.snap.ID, "z-owner")
		got := e.confirm(ck, form, "publish")
		code := fmt.Sprintf("%d %s", got.Code, p.log.List(1)[0].RefusalCode)
		if !before {
			change(w)
		}
		return code, state(w)
	}
	// The same end either side of the publication.
	for name, change := range map[string]func(world){
		"audience grant confirmed": func(w world) {
			p := w.p
			_, err := p.s.ConfirmGrant(ctx, w.pending.ID, p.a)
			p.must(err)
		},
		"audience grant revoked": func(w world) {
			p := w.p
			_, _, err := p.s.RevokeGrant(ctx, w.grant.ID, p.a, false)
			p.must(err)
		},
		"project renamed": func(w world) {
			p := w.p
			_, err := p.s.RenameProject(ctx, w.project, p.a, "renamed")
			p.must(err)
		},
	} {
		t.Run(name, func(t *testing.T) {
			during, left := run(t, change, true)
			after, want := run(t, change, false)
			if during != "200 " || after != "200 " || left != want || !strings.HasPrefix(left, "published ") {
				t.Fatalf("before the lock: %s, %s; after publication: %s, %s", during, left, after, want)
			}
		})
	}
	// Refused under the lock.
	for name, c := range map[string]struct {
		change func(world)
		want   string
	}{
		"audience member removed": {func(w world) {
			p := w.p
			_, err := p.s.RemoveMember(ctx, w.project, w.other, p.a)
			p.must(err)
		}, "409 collab_not_member"},
		"audience member rejoined": {func(w world) {
			p := w.p
			_, err := p.s.RemoveMember(ctx, w.project, w.other, p.a)
			p.must(err)
			p.join(w.project, w.other)
		}, "409 collab_not_member"},
		"project archived": {func(w world) {
			p := w.p
			_, err := p.s.ArchiveProject(ctx, w.project, p.a)
			p.must(err)
		}, "409 collab_project_archived"},
		"unshared": {func(w world) {
			p := w.p
			_, err := p.s.UnshareProject(ctx, w.project, p.a)
			p.must(err)
		}, "409 collab_state_conflict"},
		"another version published": {func(w world) {
			p := w.p
			next := w.p.stage(w.project, []string{p.b})
			_, err := p.s.PublishSnapshot(ctx, next.ID, p.a, next.ManifestDigest)
			p.must(err)
		}, "409 collab_state_conflict"},
	} {
		t.Run(name, func(t *testing.T) {
			if got, left := run(t, c.change, true); got != c.want || strings.HasPrefix(left, "published ") {
				t.Fatalf("confirm = %s, %s", got, left)
			}
		})
	}
}

// The owner of an archived project can still discard a stage of it, sees none
// of its documents and cannot publish it.
func TestCollabPGPublicationArchivedDiscard(t *testing.T) {
	p := newPGPublication(t)
	projectID, _ := p.setup("archived discard")
	snap := p.stage(projectID, []string{p.b})
	_, err := p.s.ArchiveProject(context.Background(), projectID, p.a)
	p.must(err)
	e := p.page()
	rec, ck, form := e.signIn(collabKindPublication, snap.ID, "z-owner")
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !slices.Equal(offeredDecisions(t, body), []string{"discard"}) ||
		strings.Contains(body, "alpha") || strings.Contains(body, "docs/a.md") || !strings.Contains(body, snap.ManifestDigest) {
		t.Fatalf("page = %d %s", rec.Code, body)
	}
	if got := e.confirm(ck, form, "publish"); got.Code != http.StatusBadRequest || p.stored(snap.ID) != "staged" {
		t.Fatalf("publish = %d %s", got.Code, p.stored(snap.ID))
	}
	_, ck, form = e.signIn(collabKindPublication, snap.ID, "z-owner")
	if got := e.confirm(ck, form, "discard"); got.Code != http.StatusOK || p.stored(snap.ID) != "discarded" {
		t.Fatalf("discard = %d %s", got.Code, got.Body.String())
	}
}
