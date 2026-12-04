package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	"github.com/mctlhq/mctl-api/internal/jcs"
)

const (
	cpSnapID   = "csn_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	cpSnapPage = "/collab/publications/" + cpSnapID
	cpSalt     = "000102030405060708090a0b0c0d0e0f"
	cpProject  = "cprj_01ARZ3NDEKTSV4RRFFQ69G5FAV"
)

// cpDoc is one document of a preview.
type cpDoc struct{ path, section, revision, kind, content string }

// cpPreview is a staged snapshot of cpOwner as the store previews it.
func cpPreview(t *testing.T, docs ...cpDoc) collab.SnapshotPreview {
	t.Helper()
	created := time.Date(2099, 1, 2, 3, 4, 5, 6000, time.UTC)
	p := collab.SnapshotPreview{
		Project: collab.ProjectFacts{ID: cpProject, Title: "Synthetic title", OwnerPrincipal: cpOwner, OwnerTenant: "acme", AuthorityRevision: 7},
		Snapshot: collab.Snapshot{
			ID: cpSnapID, ProjectID: cpProject, OwnerPrincipal: cpOwner,
			State: collab.SnapshotStateStaged, EffectiveState: collab.SnapshotStateStaged,
			AudienceCount: 2, RetainDays: 14, CreatedAt: created,
			Owner: &collab.SnapshotOwnerFacts{Audience: []string{cpRecipient, cpStranger}, BaseVersion: 4, Salt: cpSalt,
				StageExpiresAt: created.Add(collab.SnapshotStageTTL)},
		},
		Contents:        map[string]string{},
		AudienceGrant:   map[string]string{cpRecipient: collab.StateActive, cpStranger: collab.AudienceGrantNone},
		ReplacesVersion: 4,
	}
	for _, d := range docs {
		kind := d.kind
		if kind == "" {
			kind = collab.SourceKindOriginal
		}
		content := []byte(d.content)
		src := collab.Source{SourceID: collab.SourceID(cpProject, d.path, d.section), Path: d.path, Section: d.section,
			Revision: d.revision, Kind: kind, Classification: collab.ClassificationInternal,
			Size: len(content), Lines: collab.LineCount(content), ContentSHA256: collab.ContentSHA256(content)}
		p.Snapshot.Sources = append(p.Snapshot.Sources, src)
		p.Contents[src.SourceID] = d.content
	}
	digest, err := collab.ManifestDigest(collab.ManifestInput{ProjectID: cpProject, Salt: cpSalt, BaseVersion: 4,
		RetainDays: 14, Audience: p.Snapshot.Owner.Audience, Documents: p.Snapshot.Sources})
	if err != nil {
		t.Fatal(err)
	}
	p.Snapshot.ManifestDigest = digest
	return p
}

func cpDefaultPreview(t *testing.T) collab.SnapshotPreview {
	t.Helper()
	return cpPreview(t,
		cpDoc{path: "notes/zeta-label.md", section: "section-label", revision: "revision-label", content: "secret body one\n"},
		cpDoc{path: "notes/summary.md", kind: collab.SourceKindSummary, content: "secret body two"})
}

// fakePublications is an in-memory PublicationService that binds a record to
// its owner as the store does and records what was decided.
type fakePublications struct {
	mu       sync.Mutex
	reads    int
	preview  collab.SnapshotPreview
	readErr  error
	applyErr error
	calls    []string
}

func (f *fakePublications) GetSnapshotPreviewFor(_ context.Context, id, signer string) (collab.SnapshotPreview, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	switch {
	case f.readErr != nil:
		return collab.SnapshotPreview{}, f.readErr
	case id != cpSnapID:
		return collab.SnapshotPreview{}, collab.ErrNotFound
	case signer != cpOwner:
		return collab.SnapshotPreview{}, collab.ErrWrongSigner
	}
	return f.preview, nil
}

func (f *fakePublications) decide(call, state string, version int64) (collab.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
	if f.applyErr != nil {
		return collab.Snapshot{}, f.applyErr
	}
	return collab.Snapshot{ID: cpSnapID, State: state, EffectiveState: state, Version: version}, nil
}

func (f *fakePublications) PublishSnapshot(_ context.Context, id, signer, digest string) (collab.Snapshot, error) {
	return f.decide("publish "+id+" "+signer+" "+digest, collab.SnapshotStatePublished, 5)
}

func (f *fakePublications) DiscardSnapshot(_ context.Context, id, signer string) (collab.Snapshot, error) {
	return f.decide("discard "+id+" "+signer, collab.SnapshotStateDiscarded, 0)
}

func (f *fakePublications) read() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reads
}

func (f *fakePublications) setReadErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.readErr = err
}

func (f *fakePublications) decided() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

type publicationEnv struct {
	*collabPageEnv
	svc *fakePublications
	log *audit.Logger
}

func newPublicationEnv(t *testing.T, p collab.SnapshotPreview) *publicationEnv {
	t.Helper()
	e := &publicationEnv{collabPageEnv: newCollabPageEnv(t), svc: &fakePublications{preview: p}, log: audit.NewLogger()}
	e.h.opts.AuditLog = e.log
	e.opts.Publications = e.svc
	e.page = e.h.collabPageRoutes()
	return e
}

func (e *publicationEnv) open() (*httptest.ResponseRecorder, *http.Cookie, url.Values) {
	e.t.Helper()
	return e.signIn(collabKindPublication, cpSnapID, "z-owner")
}

// offeredDecisions are the values of the decision buttons of a page.
func offeredDecisions(t *testing.T, body string) []string {
	t.Helper()
	var out []string
	for _, b := range elements(t, body, "button") {
		name, value := "", ""
		for _, a := range b.Attr {
			switch a.Key {
			case "name":
				name = a.Val
			case "value":
				value = a.Val
			}
		}
		if name == "decision" {
			out = append(out, value)
		}
	}
	return out
}

// pageLines are the paragraphs of a page that are no part of a block.
func pageLines(t *testing.T, body string) []string {
	t.Helper()
	var out []string
	for _, p := range elements(t, body, "p") {
		if p.Parent != nil && p.Parent.Data == "section" {
			continue
		}
		var b strings.Builder
		for c := p.FirstChild; c != nil; c = c.NextSibling {
			if c.Type != html.TextNode {
				t.Fatalf("a line holds <%s>", c.Data)
			}
			b.WriteString(c.Data)
		}
		out = append(out, b.String())
	}
	return out
}

func lineValue(t *testing.T, lines []string, prefix string) string {
	t.Helper()
	for _, l := range lines {
		if v, ok := strings.CutPrefix(l, prefix); ok {
			return v
		}
	}
	t.Fatalf("no line %q in %q", prefix, lines)
	return ""
}

// manifestDigestFromPage rebuilds the canonical manifest of contract C4 from
// nothing but what the page shows, and the content digests from the content it
// shows. It returns that manifest digest and the one the page states.
func manifestDigestFromPage(t *testing.T, body string) (rebuilt, stated string) {
	t.Helper()
	lines := pageLines(t, body)
	number := func(s string) int64 {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	project, _, _ := strings.Cut(lineValue(t, lines, "Project: "), ",")
	retain, _, _ := strings.Cut(lineValue(t, lines, "Retention: "), " days")
	var audience []string
	for _, l := range lines {
		if v, ok := strings.CutPrefix(l, "Audience member: "); ok {
			prn, _, _ := strings.Cut(v, ",")
			audience = append(audience, prn)
		}
	}
	slices.Sort(audience)
	blocks := pageBlocks(t, body)
	if len(blocks) == 0 || blocks[0].heading != "Project title" || len(blocks)%2 != 1 {
		t.Fatalf("blocks = %d", len(blocks))
	}
	var docs []map[string]any
	for i := 1; i < len(blocks); i += 2 {
		meta := map[string]string{}
		for _, l := range strings.Split(blocks[i].text, "\n") {
			k, v, ok := strings.Cut(l, ": ")
			if !ok {
				t.Fatalf("metadata line %q", l)
			}
			meta[k] = v
		}
		content := []byte(blocks[i+1].text)
		if got := collab.ContentSHA256(content); got != meta["content_sha256"] {
			t.Fatalf("%s: the content shown digests to %s, not %s", meta["path"], got, meta["content_sha256"])
		}
		size, _ := strings.CutSuffix(meta["size"], " bytes")
		if number(size) != int64(len(content)) || number(meta["lines"]) != int64(collab.LineCount(content)) {
			t.Fatalf("%s: size %s, lines %s", meta["path"], meta["size"], meta["lines"])
		}
		doc := map[string]any{"size": number(size), "lines": number(meta["lines"])}
		for _, k := range []string{"source_id", "path", "section", "revision", "kind", "classification", "content_sha256"} {
			v, ok := meta[k]
			if !ok {
				t.Fatalf("metadata without %s", k)
			}
			doc[k] = v
		}
		docs = append(docs, doc)
	}
	slices.SortFunc(docs, func(a, b map[string]any) int {
		return strings.Compare(a["source_id"].(string), b["source_id"].(string))
	})
	raw, err := json.Marshal(map[string]any{
		"schema": lineValue(t, lines, "Manifest schema: "), "project_id": project,
		"salt":         lineValue(t, lines, "Salt (shown to you only): "),
		"base_version": number(lineValue(t, lines, "Base version: ")), "retain_days": number(retain),
		"audience": audience, "documents": docs,
	})
	if err != nil {
		t.Fatal(err)
	}
	canon, err := jcs.Canonicalize(raw)
	if err != nil {
		t.Fatal(err)
	}
	return collab.ContentSHA256(canon), lineValue(t, lines, "Manifest digest: ")
}

func TestCollabPublicationPageShows(t *testing.T) {
	p := cpDefaultPreview(t)
	e := newPublicationEnv(t, p)
	link := e.send(http.MethodGet, cpSnapPage, nil, nil)
	if link.Code != http.StatusOK || !strings.Contains(link.Body.String(), `value="publication"`) || strings.Contains(link.Body.String(), "secret body") {
		t.Fatalf("link = %d %s", link.Code, link.Body.String())
	}
	if got := e.send(http.MethodGet, "/collab/publications/csn_bad", nil, nil); got.Code != http.StatusBadRequest {
		t.Fatalf("malformed link = %d", got.Code)
	}
	rec, _, form := e.open()
	body := rec.Body.String()
	if rec.Code != http.StatusOK || form.Get("challenge") == "" || !strings.Contains(body, `class="card wide"`) ||
		!strings.Contains(body, "<h1>Publish or discard this snapshot</h1>") {
		t.Fatalf("decide page = %d %s", rec.Code, body)
	}
	if got := offeredDecisions(t, body); !slices.Equal(got, []string{"publish", "discard"}) {
		t.Fatalf("offered %v", got)
	}
	lines := pageLines(t, body)
	for _, want := range []string{
		"Snapshot: " + cpSnapID,
		"State: staged",
		"Project: " + cpProject + ", owner team: acme. Its title is shown below.",
		"Owner: " + cpOwner,
		"Authority revision: 7",
		"Manifest schema: mctl.collab.snapshot.v1",
		"Manifest digest: " + p.Snapshot.ManifestDigest,
		"Salt (shown to you only): " + cpSalt,
		"Base version: 4",
		"Replaces: published version 4. Publishing deletes its documents.",
		"Retention: 14 days. A publication is kept for 14 times 24 hours from the moment it is published, then its documents are deleted.",
		"Staged: 2099-01-02T03:04:05.000006Z, stage expires: 2099-01-03T03:04:05.000006Z",
		"Audience: 2. A member named here can read the publication only while holding a live agent.context.query grant.",
		"Audience member: " + cpRecipient + ", agent.context.query grant: active",
		"Audience member: " + cpStranger + ", agent.context.query grant: none",
		"Documents: 2, 31 bytes in total. The labels, digest and exact content of each are shown below; a character the page would hide or alter is shown as a marker.",
		"Content that has been delivered cannot be recalled: unsharing, a new version or the end of retention stops further reads only, and removes nothing a member or their client already received.",
	} {
		if !slices.Contains(lines, want) {
			t.Errorf("no line %q in %q", want, lines)
		}
	}
	first, second := p.Snapshot.Sources[0], p.Snapshot.Sources[1]
	want := []pageBlock{
		{heading: "Project title", text: "Synthetic title"},
		{heading: "Document 1 of 2: metadata", text: "source_id: " + first.SourceID + "\npath: notes/zeta-label.md\nsection: section-label\nrevision: revision-label\nkind: original\nclassification: internal\nsize: 16 bytes\nlines: 1\ncontent_sha256: " + first.ContentSHA256},
		{heading: "Document 1 of 2: content of notes/zeta-label.md", text: "secret body one\n"},
		{heading: "Document 2 of 2: metadata", text: "source_id: " + second.SourceID + "\npath: notes/summary.md\nsection: \nrevision: \nkind: summary\nclassification: internal\nsize: 15 bytes\nlines: 1\ncontent_sha256: " + second.ContentSHA256 + "\nnote: a summary is generated text, not authored evidence"},
		{heading: "Document 2 of 2: content of notes/summary.md", text: "secret body two"},
	}
	if got := pageBlocks(t, body); !slices.Equal(got, want) {
		t.Fatalf("blocks = %#v", got)
	}
	if rebuilt, stated := manifestDigestFromPage(t, body); rebuilt != stated || stated != p.Snapshot.ManifestDigest {
		t.Fatalf("manifest from the page digests to %s, page states %s", rebuilt, stated)
	}
	if len(e.svc.decided()) != 0 {
		t.Fatal("showing decided something")
	}
}

// A snapshot with nothing published says that it replaces nothing.
func TestCollabPublicationPageReplacesNothing(t *testing.T) {
	p := cpDefaultPreview(t)
	p.ReplacesVersion = 0
	rec, _, _ := newPublicationEnv(t, p).open()
	if !slices.Contains(pageLines(t, rec.Body.String()), "Replaces: nothing; no version of this project is published now.") {
		t.Fatal(rec.Body.String())
	}
}

func TestCollabPublicationPageDecides(t *testing.T) {
	for _, c := range []struct{ decision, call, state, version string }{
		{"publish", "publish " + cpSnapID + " " + cpOwner + " ", "published", "5"},
		{"discard", "discard " + cpSnapID + " " + cpOwner, "discarded", ""},
	} {
		t.Run(c.decision, func(t *testing.T) {
			p := cpDefaultPreview(t)
			e := newPublicationEnv(t, p)
			_, ck, form := e.open()
			// The page that offers the decision has released the documents.
			if rows := e.log.List(0); len(rows) != 1 || rows[0].Operation != "collab.page.signin" || rows[0].Status != "succeeded" ||
				!maps.Equal(rows[0].Parameters, map[string]string{
					"caller_principal": cpOwner, "owner_principal": cpOwner, "project_id": cpProject, "snapshot_id": cpSnapID,
					"snapshot_state": "staged", "audience_count": "2", "document_count": "2", "authority_revision_observed": "7",
					"surface": "collab-decide-page", "provider": "zitadel", "subject": "z-owner",
				}) {
				t.Fatalf("sign-in audit = %+v", rows)
			}
			other := &http.Cookie{Name: ck.Name, Value: "other-browser"}
			if got := e.confirm(other, form, c.decision); got.Code != http.StatusBadRequest || len(e.svc.decided()) != 0 {
				t.Fatalf("other browser = %d %v", got.Code, e.svc.decided())
			}
			got := e.confirm(ck, form, c.decision)
			if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), "Done: "+c.decision) {
				t.Fatalf("confirm = %d %s", got.Code, got.Body.String())
			}
			if replay := e.confirm(ck, form, c.decision); replay.Code != http.StatusBadRequest {
				t.Fatalf("replay = %d", replay.Code)
			}
			call := c.call
			if c.decision == "publish" {
				call += p.Snapshot.ManifestDigest
			}
			if calls := e.svc.decided(); !slices.Equal(calls, []string{call}) {
				t.Fatalf("calls = %q, want %q", calls, call)
			}
			last := e.log.List(1)[0]
			want := map[string]string{
				"caller_principal": cpOwner, "owner_principal": cpOwner, "project_id": cpProject, "snapshot_id": cpSnapID,
				"snapshot_state": c.state, "audience_count": "2", "document_count": "2", "authority_revision_observed": "7",
				"surface": "collab-decide-page", "provider": "zitadel", "subject": "z-owner",
			}
			if c.version != "" {
				want["snapshot_version"] = c.version
			}
			if last.Operation != "collab.page.publication."+c.decision || last.Status != "succeeded" || !maps.Equal(last.Parameters, want) {
				t.Fatalf("audit = %s %s %v", last.Operation, last.Status, last.Parameters)
			}
		})
	}
}

// Whatever of the record changes between what was shown and the decision,
// nothing is decided.
func TestCollabPublicationPageChangedSinceShown(t *testing.T) {
	first := func(p *collab.SnapshotPreview) *collab.Source { return &p.Snapshot.Sources[0] }
	changes := map[string]func(*collab.SnapshotPreview){
		"audience grant": func(p *collab.SnapshotPreview) { p.AudienceGrant[cpStranger] = collab.StateActive },
		"audience":       func(p *collab.SnapshotPreview) { p.Snapshot.Owner.Audience = []string{cpRecipient} },
		"content": func(p *collab.SnapshotPreview) {
			p.Contents[first(p).SourceID] = "secret body 0ne\n"
		},
		"state": func(p *collab.SnapshotPreview) {
			p.Snapshot.State, p.Snapshot.EffectiveState = collab.SnapshotStatePublished, collab.SnapshotStatePublished
		},
		"expiry": func(p *collab.SnapshotPreview) { p.Snapshot.EffectiveState = collab.StateExpired },
		"discarded": func(p *collab.SnapshotPreview) {
			p.Snapshot.State, p.Snapshot.EffectiveState = "discarded", "discarded"
		},
		"replaced version":   func(p *collab.SnapshotPreview) { p.ReplacesVersion = 5 },
		"authority revision": func(p *collab.SnapshotPreview) { p.Project.AuthorityRevision++ },
		"archived":           func(p *collab.SnapshotPreview) { p.Project.Archived = true },
		"title":              func(p *collab.SnapshotPreview) { p.Project.Title = "Another title" },
		"tenant":             func(p *collab.SnapshotPreview) { p.Project.OwnerTenant = "other" },
		"salt":               func(p *collab.SnapshotPreview) { p.Snapshot.Owner.Salt = strings.Repeat("f", 32) },
		"manifest digest": func(p *collab.SnapshotPreview) {
			p.Snapshot.ManifestDigest = "sha256:" + strings.Repeat("a", 64)
		},
		"base version": func(p *collab.SnapshotPreview) { p.Snapshot.Owner.BaseVersion = 5 },
		"retention":    func(p *collab.SnapshotPreview) { p.Snapshot.RetainDays = 30 },
		"stage expiry": func(p *collab.SnapshotPreview) {
			p.Snapshot.Owner.StageExpiresAt = p.Snapshot.Owner.StageExpiresAt.Add(time.Microsecond)
		},
		"path":           func(p *collab.SnapshotPreview) { first(p).Path = "notes/other.md" },
		"section":        func(p *collab.SnapshotPreview) { first(p).Section = "section-label " },
		"revision label": func(p *collab.SnapshotPreview) { first(p).Revision = "" },
		"classification": func(p *collab.SnapshotPreview) { first(p).Classification = collab.ClassificationPublic },
		"content digest": func(p *collab.SnapshotPreview) {
			first(p).ContentSHA256 = "sha256:" + strings.Repeat("b", 64)
		},
	}
	for name, change := range changes {
		for _, decision := range []string{"publish", "discard"} {
			t.Run(name+"/"+decision, func(t *testing.T) {
				e := newPublicationEnv(t, cpDefaultPreview(t))
				_, ck, form := e.open()
				change(&e.svc.preview)
				got := e.confirm(ck, form, decision)
				if got.Code != http.StatusConflict || !strings.Contains(got.Body.String(), "What you were shown changed; nothing was decided.") {
					t.Fatalf("confirm = %d %s", got.Code, got.Body.String())
				}
				if calls := e.svc.decided(); len(calls) != 0 {
					t.Fatalf("decided %v", calls)
				}
				if last := e.log.List(1)[0]; last.Status != "denied" || last.RefusalCode != "collab_changed_since_shown" {
					t.Fatalf("audit = %+v", last)
				}
			})
		}
	}
}

func TestCollabPublicationPageOffers(t *testing.T) {
	for _, c := range []struct {
		name, state, effective string
		archived               bool
		status                 int
		offered                []string
		documents              bool
	}{
		{"staged", "staged", "staged", false, 200, []string{"publish", "discard"}, true},
		{"expired stage", "staged", "expired", false, 200, []string{"discard"}, false},
		{"published", "published", "published", false, 200, nil, true},
		{"expired publication", "published", "expired", false, 200, nil, false},
		{"superseded", "superseded", "superseded", false, 200, nil, false},
		{"unshared", "unshared", "unshared", false, 200, nil, false},
		{"discarded", "discarded", "discarded", false, 200, nil, false},
		{"stage of an archived project", "staged", "staged", true, 200, []string{"discard"}, false},
		{"expired stage of an archived project", "staged", "expired", true, 200, []string{"discard"}, false},
		{"publication of an archived project", "published", "published", true, 409, nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			// The fake hands over documents whatever the state: the page shows
			// them of a live stage or publication only.
			p := cpDefaultPreview(t)
			p.Snapshot.State, p.Snapshot.EffectiveState, p.Project.Archived = c.state, c.effective, c.archived
			e := newPublicationEnv(t, p)
			rec, ck, form := e.open()
			body := rec.Body.String()
			if rec.Code != c.status || !slices.Equal(offeredDecisions(t, body), c.offered) {
				t.Fatalf("page = %d %v %s", rec.Code, offeredDecisions(t, body), body)
			}
			if got := strings.Contains(body, "secret body"); got != c.documents {
				t.Fatalf("documents shown = %v", got)
			}
			if got := slices.Contains(pageLines(t, body), "The documents of this snapshot are not shown."); got == c.documents {
				t.Fatalf("statement about documents = %v", got)
			}
			expired := slices.Contains(pageLines(t, body), "This stage has expired: it can no longer be published, only discarded.")
			if expired != (c.name == "expired stage") && !c.archived {
				t.Fatalf("expired stage statement = %v", expired)
			}
			if got := slices.Contains(pageLines(t, body), "This stage belongs to an archived project: it can no longer be published, only discarded."); got != (c.archived && c.state == "staged") {
				t.Fatalf("archived stage statement = %v", got)
			}
			if c.archived && strings.Contains(body, "Publishing deletes") {
				t.Fatal("an archived project speaks of publishing")
			}
			state := c.effective
			if c.state != c.effective {
				state += " (stored as " + c.state + ")"
			}
			if !slices.Contains(pageLines(t, body), "State: "+state) {
				t.Fatalf("state line in %q", pageLines(t, body))
			}
			if c.offered == nil {
				last := e.log.List(1)[0]
				if form.Get("challenge") != "" || last.Parameters["snapshot_id"] != cpSnapID {
					t.Fatalf("audit = %+v", last)
				}
				// A withheld document count is not a count of none.
				if _, ok := last.Parameters["document_count"]; ok != c.documents {
					t.Fatalf("audit = %v", last.Parameters)
				}
			} else if !slices.Contains(c.offered, "publish") {
				if got := e.confirm(ck, form, "publish"); got.Code != http.StatusBadRequest || len(e.svc.decided()) != 0 {
					t.Fatalf("publish of %s = %d %v", c.name, got.Code, e.svc.decided())
				}
				_, ck, form = e.open()
				if got := e.confirm(ck, form, "discard"); got.Code != http.StatusOK ||
					!slices.Equal(e.svc.decided(), []string{"discard " + cpSnapID + " " + cpOwner}) {
					t.Fatalf("discard of %s = %d %v", c.name, got.Code, e.svc.decided())
				}
			}
		})
	}
}

// notFoundPage is the one not-found page of the decide pages.
func notFoundPage(t *testing.T) string {
	t.Helper()
	e := newCollabPageEnv(t)
	rec, _, _ := e.signIn("invitation", "cinv_01ARZ3NDEKTSV4RRFFQ69G5FAW", "z-owner")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown invitation = %d", rec.Code)
	}
	return rec.Body.String()
}

func TestCollabPublicationPageNotYours(t *testing.T) {
	want := notFoundPage(t)
	// known is whether the record had been read when the signer was refused,
	// and so whether the audit row may name its project.
	same := func(name string, e *publicationEnv, got *httptest.ResponseRecorder, code string, known bool) {
		t.Helper()
		if got.Code != http.StatusNotFound || got.Body.String() != want {
			t.Fatalf("%s = %d %s", name, got.Code, got.Body.String())
		}
		last := e.log.List(1)[0]
		if last.Status != "denied" || last.RefusalCode != code || last.Parameters["snapshot_id"] == "" ||
			(last.Parameters["project_id"] != "") != known {
			t.Fatalf("%s: audit = %+v", name, last)
		}
		if !known && len(e.svc.decided()) != 0 {
			t.Fatalf("%s decided %v", name, e.svc.decided())
		}
	}
	// An audience member, a stranger and a platform admin.
	for _, subject := range []string{"z-recipient", "z-stranger", "z-admin"} {
		e := newPublicationEnv(t, cpDefaultPreview(t))
		rec, _, _ := e.signIn(collabKindPublication, cpSnapID, subject)
		same(subject, e, rec, "collab_snapshot_not_found", false)
	}
	e := newPublicationEnv(t, cpDefaultPreview(t))
	rec, _, _ := e.signIn(collabKindPublication, "csn_01ARZ3NDEKTSV4RRFFQ69G5FAW", "z-owner")
	same("unknown id", e, rec, "collab_snapshot_not_found", false)

	for _, c := range []struct {
		err  error
		code string
	}{
		{collab.ErrNotFound, "collab_snapshot_not_found"},
		{collab.ErrWrongSigner, "collab_snapshot_not_found"},
		{collab.ErrNotOwner, "collab_snapshot_not_found"},
	} {
		e := newPublicationEnv(t, cpDefaultPreview(t))
		e.svc.readErr = fmt.Errorf("wrapped: %w", c.err)
		rec, _, _ := e.open()
		same("read "+c.err.Error(), e, rec, c.code, false)

		e = newPublicationEnv(t, cpDefaultPreview(t))
		_, ck, form := e.open()
		e.svc.readErr = c.err
		same("read at confirm "+c.err.Error(), e, e.confirm(ck, form, "publish"), c.code, false)

		for _, decision := range []string{"publish", "discard"} {
			e = newPublicationEnv(t, cpDefaultPreview(t))
			_, ck, form = e.open()
			e.svc.applyErr = fmt.Errorf("wrapped: %w", c.err)
			same(decision+" "+c.err.Error(), e, e.confirm(ck, form, decision), c.code, true)
		}
	}
}

// A refused decision is answered by name; it is never a success, and never an
// outage of the store.
func TestCollabPublicationPageDecisionRefusals(t *testing.T) {
	for _, c := range []struct {
		err                   error
		status                int
		code, audit, sentence string
	}{
		{collab.ErrStateConflict, 409, "collab_state_conflict", "failed", "This snapshot was already decided, or another version was published after it was staged; nothing was decided."},
		{collab.ErrExpired, 409, "collab_expired", "failed", "This stage has expired and can no longer be published; nothing was decided."},
		{collab.ErrDigestMismatch, 409, "collab_digest_mismatch", "failed", "The stored snapshot no longer matches its digest; nothing was decided."},
		{collab.ErrNotMember, 409, "collab_not_member", "failed", "A person in the audience is no longer the member this snapshot was staged for; nothing was decided."},
		{collab.ErrArchived, 409, "collab_project_archived", "failed", "This project is archived; nothing was decided."},
		{&collab.DeniedError{Reason: collab.ReasonOwnerRoleLost}, 403, "collab_access_denied", "failed", "You do not hold the owner role in the team of this project now; nothing was decided."},
		{collab.ErrOwnerRoleUnavailable, 503, "collab_role_unavailable", "failed", "Your role in the team of this project cannot be read right now; nothing was decided."},
		{collab.ErrBusy, 503, "collab_busy", "failed", "This project is busy with other requests; nothing was decided."},
		{errors.New("connection reset"), 503, "collab_store_unavailable", "error", collabOutcomeUnknown},
	} {
		for _, decision := range []string{"publish", "discard"} {
			t.Run(c.code+"/"+decision, func(t *testing.T) {
				e := newPublicationEnv(t, cpDefaultPreview(t))
				_, ck, form := e.open()
				e.svc.applyErr = fmt.Errorf("wrapped: %w", c.err)
				got := e.confirm(ck, form, decision)
				body := got.Body.String()
				if got.Code != c.status || !strings.Contains(body, c.sentence) || strings.Contains(body, "Done:") ||
					strings.Contains(body, "connection reset") {
					t.Fatalf("confirm = %d %s", got.Code, body)
				}
				last := e.log.List(1)[0]
				if last.Operation != "collab.page.publication."+decision || last.Status != c.audit || last.RefusalCode != c.code ||
					last.Parameters["snapshot_state"] != "staged" {
					t.Fatalf("audit = %+v", last)
				}
				if len(e.svc.decided()) != 1 {
					t.Fatalf("calls = %v", e.svc.decided())
				}
			})
		}
	}
}

// A commit whose answer was lost may have published: the page says that the
// outcome is unknown, never that nothing was decided.
func TestCollabPublicationPageOutcomeUnknown(t *testing.T) {
	for _, decision := range []string{"publish", "discard"} {
		t.Run(decision, func(t *testing.T) {
			e := newPublicationEnv(t, cpDefaultPreview(t))
			_, ck, form := e.open()
			e.svc.applyErr = fmt.Errorf("collab: commit: %w", context.DeadlineExceeded)
			got := e.confirm(ck, form, decision)
			body := got.Body.String()
			if got.Code != http.StatusServiceUnavailable || !strings.Contains(body, "<h1>Outcome unknown</h1>") {
				t.Fatalf("confirm = %d %s", got.Code, body)
			}
			want := []string{
				"The server could not confirm the outcome of your decision: it may or may not have been applied.",
				"Open the link again to see the current state.",
			}
			if lines := pageLines(t, body); !slices.Equal(lines, want) {
				t.Fatalf("lines = %q", lines)
			}
			if lower := strings.ToLower(body); strings.Contains(lower, "nothing was decided") || strings.Contains(lower, "cannot decide") {
				t.Fatalf("an unobserved outcome reported as none: %s", body)
			}
			if last := e.log.List(1)[0]; last.Operation != "collab.page.publication."+decision || last.Status != "error" ||
				last.RefusalCode != "collab_store_unavailable" {
				t.Fatalf("audit = %+v", last)
			}
		})
	}
}

// A preview that failed or is incomplete offers nothing and is not the
// not-found page.
func TestCollabPublicationPageReadFailures(t *testing.T) {
	for _, c := range []struct {
		name        string
		err         error
		broken      func(*collab.SnapshotPreview)
		status      int
		code, state string
		sentence    string
	}{
		{name: "busy", err: collab.ErrBusy, status: 503, code: "collab_busy", state: "error", sentence: "This project is busy with other requests; nothing was decided."},
		{name: "digest mismatch", err: collab.ErrDigestMismatch, status: 409, code: "collab_digest_mismatch", state: "denied", sentence: "The stored snapshot no longer matches its digest; nothing was decided."},
		{name: "database", err: errors.New("connection reset"), status: 503},
		{name: "another record", broken: func(p *collab.SnapshotPreview) { p.Snapshot.ID = "csn_01ARZ3NDEKTSV4RRFFQ69G5FAW" }, status: 503},
		{name: "no owner facts", broken: func(p *collab.SnapshotPreview) { p.Snapshot.Owner = nil }, status: 503},
		{name: "no manifest digest", broken: func(p *collab.SnapshotPreview) { p.Snapshot.ManifestDigest = "" }, status: 503},
		{name: "no audience", broken: func(p *collab.SnapshotPreview) { p.Snapshot.Owner.Audience = nil }, status: 503},
		{name: "a grant state missing", broken: func(p *collab.SnapshotPreview) { delete(p.AudienceGrant, cpStranger) }, status: 503},
		{name: "no documents", broken: func(p *collab.SnapshotPreview) { p.Snapshot.Sources, p.Contents = nil, nil }, status: 503},
		{name: "a source missing", broken: func(p *collab.SnapshotPreview) { p.Snapshot.Sources = p.Snapshot.Sources[:1] }, status: 503},
		{name: "a content missing", broken: func(p *collab.SnapshotPreview) { delete(p.Contents, p.Snapshot.Sources[1].SourceID) }, status: 503},
		{name: "another content", broken: func(p *collab.SnapshotPreview) {
			delete(p.Contents, p.Snapshot.Sources[1].SourceID)
			p.Contents["src_other"] = "x"
		}, status: 503},
	} {
		if c.code == "" {
			c.code, c.state, c.sentence = "collab_store_unavailable", "error", "This cannot be read right now; nothing was decided."
		}
		check := func(t *testing.T, e *publicationEnv, got *httptest.ResponseRecorder) {
			t.Helper()
			body := got.Body.String()
			if got.Code != c.status || !strings.Contains(body, c.sentence) || offeredDecisions(t, body) != nil ||
				strings.Contains(body, "secret body") || strings.Contains(body, "connection reset") {
				t.Fatalf("page = %d %s", got.Code, body)
			}
			if last := e.log.List(1)[0]; last.RefusalCode != c.code || last.Status != c.state || last.Parameters["snapshot_id"] != cpSnapID {
				t.Fatalf("audit = %+v", last)
			}
			if len(e.svc.decided()) != 0 {
				t.Fatalf("decided %v", e.svc.decided())
			}
		}
		fail := func(e *publicationEnv) {
			e.svc.readErr = c.err
			if c.broken != nil {
				c.broken(&e.svc.preview)
			}
		}
		t.Run(c.name, func(t *testing.T) {
			e := newPublicationEnv(t, cpDefaultPreview(t))
			fail(e)
			rec, _, _ := e.open()
			check(t, e, rec)
			e = newPublicationEnv(t, cpDefaultPreview(t))
			_, ck, form := e.open()
			fail(e)
			check(t, e, e.confirm(ck, form, "publish"))
		})
	}
}

// Without a publication service the page route does not exist: every step is
// the not-found page.
func TestCollabPublicationPageNeedsService(t *testing.T) {
	want := notFoundPage(t)
	e := newCollabPageEnv(t)
	for name, got := range map[string]*httptest.ResponseRecorder{
		"link":  e.send(http.MethodGet, cpSnapPage, nil, nil),
		"start": e.send(http.MethodPost, collabStartPath, nil, url.Values{"kind": {"publication"}, "id": {cpSnapID}}),
	} {
		if got.Code != http.StatusNotFound || got.Body.String() != want || len(got.Result().Cookies()) != 0 {
			t.Errorf("%s = %d %s", name, got.Code, got.Body.String())
		}
	}
	if _, ok := newCollabDecider(e.h, e.opts).kinds[collabKindPublication]; ok {
		t.Fatal("the kind exists without its service")
	}
	with := newPublicationEnv(t, cpDefaultPreview(t))
	if got := with.send(http.MethodGet, cpSnapPage, nil, nil); got.Code != http.StatusOK {
		t.Fatalf("with a service = %d", got.Code)
	}
}

// What the signer is shown differs from the stored bytes in nothing that is
// not marked: content, labels and the project title.
func TestCollabPublicationPageFidelity(t *testing.T) {
	cases := []struct {
		name, content string
		markers       int
	}{
		{"leading newline", "\nfirst", 0},
		{"two leading newlines", "\n\nthird", 0},
		{"only a newline", "\n", 0},
		{"trailing newlines and spaces", "a \t \n\n\n  ", 0},
		{"carriage return", "\r", 1},
		{"crlf", "a\r\nb\r\n", 2},
		{"leading cr", "\r\nx", 1},
		{"newline cr", "a\n\r", 1},
		{"form feed", "a\fb\vc", 2},
		{"nul", "a\x00b", 1},
		{"script", "<script>alert(1)</script><img src=x onerror=alert(1)>", 0},
		{"closing tags", "</pre></section><form action=x><button name=decision value=publish>", 0},
		{"entities", "&amp; &#x202e; &lt;b&gt; &nbsp;", 0},
		{"a literal marker", "<mark>U+000D</mark> U+000D", 0},
		{"bidi", "if (a) \u202e} \u2066//\u2069\u200f", 4},
		{"zero width", "pay\u200bpal\u200c\u200d\u2060\ufeff", 5},
		{"separators", "a\u2028b\u2029c", 2},
		{"filler and blank", "a\u3164b\u2800c\u115fd", 3},
		{"variation selector", "\u2764\ufe0f", 1},
		{"tag characters", "x\U000e0041\U000e0042", 2},
		{"private use and noncharacter", "\ue000\U0010fffd\ufffe\ufdd0", 4},
		{"unassigned", "\u0378", 1},
		{"unnormalized", "e\u0301 \u00e9", 0},
		{"no-break space", "a\u00a0b", 0},
	}
	docs := make([]cpDoc, len(cases))
	for i, c := range cases {
		docs[i] = cpDoc{path: "d/" + strconv.Itoa(i), content: c.content}
	}
	// Labels the store accepts that would draw as nothing, and a title it
	// accepts that holds anything at all.
	docs[0].path, docs[0].section, docs[0].revision = "d/a\u3164b  c", " s\ufe0f ", "r\u2800"
	p := cpPreview(t, docs...)
	p.Project.Title = "A\nOwner: " + cpStranger + "\r\u202e<script>x</script>\u3164"
	e := newPublicationEnv(t, p)
	rec, _, form := e.open()
	body := rec.Body.String()
	if rec.Code != http.StatusOK || form.Get("challenge") == "" {
		t.Fatalf("page = %d", rec.Code)
	}
	blocks := pageBlocks(t, body)
	if len(blocks) != 1+2*len(cases) {
		t.Fatalf("blocks = %d", len(blocks))
	}
	for i, c := range cases {
		got := blocks[2+2*i]
		if got.text != c.content || got.textMarkers != c.markers {
			t.Errorf("%s: shown %+q with %d markers, want %+q with %d", c.name, got.text, got.textMarkers, c.content, c.markers)
		}
	}
	if b := blocks[0]; b.text != p.Project.Title || b.textMarkers != 3 {
		t.Errorf("title = %+q, %d markers", b.text, b.textMarkers)
	}
	if b := blocks[1]; !strings.Contains(b.text, "\npath: d/a\u3164b  c\nsection:  s\ufe0f \nrevision: r\u2800\n") || b.textMarkers != 3 {
		t.Errorf("metadata = %+q, %d markers", b.text, b.textMarkers)
	}
	if b := blocks[2]; b.heading != "Document 1 of "+strconv.Itoa(len(cases))+": content of d/a\u3164b  c" || b.headingMarkers != 1 {
		t.Errorf("heading = %+q, %d markers", b.heading, b.headingMarkers)
	}
	// Nothing anywhere on the page is a character that should be a marker,
	// and no stored text became markup or a line of its own.
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.TextNode {
			for _, r := range n.Data {
				if mustMark(r) {
					t.Fatalf("U+%04X is in the page as it is", r)
				}
			}
		}
		if n.Type == html.ElementNode && (n.Data == "script" || n.Data == "img") {
			t.Fatalf("content became <%s>", n.Data)
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	walk(doc)
	if n := len(elements(t, body, "form")); n != 1 {
		t.Fatalf("forms = %d", n)
	}
	if got := offeredDecisions(t, body); !slices.Equal(got, []string{"publish", "discard"}) {
		t.Fatalf("offered %v", got)
	}
	for _, l := range pageLines(t, body) {
		if strings.Contains(l, cpStranger) && strings.HasPrefix(l, "Owner:") {
			t.Fatal("the title became a line")
		}
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatal("csp")
	}
}

// No audit row of a page event holds content, a path or another label, the
// title or the salt.
func TestCollabPublicationPageAuditRedaction(t *testing.T) {
	var rows []audit.Entry
	run := func(prepare func(*publicationEnv), subject string, after func(*publicationEnv), decision string) {
		e := newPublicationEnv(t, cpDefaultPreview(t))
		if prepare != nil {
			prepare(e)
		}
		_, ck, form := e.signIn(collabKindPublication, cpSnapID, subject)
		if decision != "" {
			if after != nil {
				after(e)
			}
			e.confirm(ck, form, decision)
		}
		got := e.log.List(0)
		if len(got) == 0 {
			t.Fatal("no audit row")
		}
		rows = append(rows, got...)
	}
	// A stage that is opened and then left.
	run(nil, "z-owner", nil, "")
	if len(rows) != 1 || rows[0].Operation != "collab.page.signin" || rows[0].Status != "succeeded" || rows[0].Parameters["snapshot_id"] != cpSnapID {
		t.Fatalf("abandoned view: audit = %+v", rows)
	}
	run(nil, "z-owner", nil, "publish")
	run(nil, "z-owner", nil, "discard")
	run(nil, "z-stranger", nil, "")
	run(nil, "z-owner", func(e *publicationEnv) { e.svc.applyErr = collab.ErrNotMember }, "publish")
	run(nil, "z-owner", func(e *publicationEnv) { e.svc.applyErr = errors.New("boom") }, "publish")
	run(nil, "z-owner", func(e *publicationEnv) { e.svc.preview.Project.AuthorityRevision++ }, "publish")
	run(func(e *publicationEnv) { e.svc.preview.Project.Archived = true }, "z-owner", nil, "")
	run(func(e *publicationEnv) { e.svc.preview.Snapshot.State = collab.SnapshotStateDiscarded }, "z-owner", nil, "")
	b, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	p := cpDefaultPreview(t)
	for _, secret := range []string{"secret body", "zeta-label", "summary.md", "section-label", "revision-label", "Synthetic title", cpSalt,
		p.Snapshot.ManifestDigest, p.Snapshot.Sources[0].ContentSHA256, p.Snapshot.Sources[0].SourceID} {
		if strings.Contains(string(b), secret) {
			t.Errorf("the audit holds %q: %s", secret, b)
		}
	}
}
