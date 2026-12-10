package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/collab"
)

// The publication page over the real Postgres snapshot store.

type pgPublication struct {
	*pgCollab
	s     *collab.Store // with snapshots
	db    *pgx.Conn
	admin string
	log   *audit.Logger
	keys  int
}

func newPGPublication(t *testing.T) *pgPublication {
	t.Helper()
	p := &pgPublication{pgCollab: newPGCollab(t), admin: randPrn(t), log: audit.NewLogger()}
	ctx := context.Background()
	conn := os.Getenv("TEST_DATABASE_URL")
	s, err := collab.NewStore(ctx, conn, collab.WithOwnerRoleReader(p.roles), collab.WithSnapshots())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(s.Close)
	db, err := pgx.Connect(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close(context.Background()) })
	p.s, p.db = s, db
	return p
}

func (p *pgPublication) must(err error) {
	p.t.Helper()
	if err != nil {
		p.t.Fatal(err)
	}
}

func (p *pgPublication) key() string {
	p.keys++
	return "k-" + strconv.Itoa(p.keys)
}

// expireStageSQL moves the record of a stage back in time, past its expiry.
const expireStageSQL = `UPDATE collab_snapshots SET created_at = created_at - interval '24 hours 1 minute',
	stage_expires_at = stage_expires_at - interval '24 hours 1 minute' WHERE id = $1`

func (p *pgPublication) exec(sql string, args ...any) {
	p.t.Helper()
	tag, err := p.db.Exec(context.Background(), sql, args...)
	p.must(err)
	if tag.RowsAffected() == 0 {
		p.t.Fatalf("no row: %s", sql)
	}
}

func (p *pgPublication) join(projectID, member string) {
	p.t.Helper()
	ctx := context.Background()
	inv, err := p.s.RequestInvitation(ctx, projectID, p.a, member, collabFuture(), p.key())
	p.must(err)
	_, err = p.s.ConfirmInvitation(ctx, inv.ID, p.a)
	p.must(err)
	_, err = p.s.AcceptInvitation(ctx, inv.ID, member)
	p.must(err)
}

func (p *pgPublication) requestQuery(projectID, member string) collab.Grant {
	p.t.Helper()
	g, err := p.s.RequestGrant(context.Background(), projectID, p.a, member, collab.OperationQuery, collabFuture(), p.key())
	p.must(err)
	return g
}

// setup is a project of p.a with p.b as a member holding a live query grant.
func (p *pgPublication) setup(title string) (string, collab.Grant) {
	p.t.Helper()
	project, err := p.s.CreateProject(context.Background(), p.a, "ta", title)
	p.must(err)
	p.join(project.ID, p.b)
	g := p.requestQuery(project.ID, p.b)
	_, err = p.s.ConfirmGrant(context.Background(), g.ID, p.a)
	p.must(err)
	return project.ID, g
}

func (p *pgPublication) stage(projectID string, audience []string, docs ...collab.SourceInput) collab.Snapshot {
	p.t.Helper()
	if len(docs) == 0 {
		docs = []collab.SourceInput{pgDoc("docs/a.md", "alpha\n")}
	}
	snap, err := p.s.StageSnapshot(context.Background(), collab.StageInput{ProjectID: projectID, Actor: p.a,
		Audience: audience, Documents: docs, RetainDays: 7, IdempotencyKey: p.key()})
	p.must(err)
	return snap
}

func pgDoc(path, content string) collab.SourceInput {
	return collab.SourceInput{Path: path, Revision: "r1", Kind: collab.SourceKindOriginal,
		Classification: collab.ClassificationInternal, Content: content}
}

// page is a decide-page server over the snapshot store.
func (p *pgPublication) page() *collabPageEnv {
	e := newCollabPageEnv(p.t)
	e.h.opts.AuditLog = p.log
	e.opts.Store, e.opts.Publications = p.s, p.s
	e.opts.Principals = &fakeSignInPrincipals{ids: map[string]string{"z-owner": p.a, "z-recipient": p.b, "z-stranger": p.c, "z-admin": p.admin}}
	e.opts.Authz = &auth.PrincipalAuthz{Admins: map[string]bool{p.admin: true}, Members: noTenants{}}
	e.page = e.h.collabPageRoutes()
	return e
}

func (p *pgPublication) preview(id string) collab.SnapshotPreview {
	p.t.Helper()
	out, err := p.s.GetSnapshotPreviewFor(context.Background(), id, p.a)
	p.must(err)
	return out
}

func (p *pgPublication) stored(id string) string {
	p.t.Helper()
	var state string
	p.must(p.db.QueryRow(context.Background(), `SELECT state FROM collab_snapshots WHERE id = $1`, id).Scan(&state))
	return state
}

func TestCollabPGPublicationOwnerPublishes(t *testing.T) {
	p := newPGPublication(t)
	projectID, _ := p.setup("publish title")
	tricky := "\n\nfirst\r\n<script>alert(1)</script>\u202e\u200b\u3164\u2800 end  "
	first := pgDoc("docs/zeta-label.md", tricky)
	first.Section = "section-label"
	summary := pgDoc("docs/summary.md", "pg secret body\n")
	summary.Kind = collab.SourceKindSummary
	snap := p.stage(projectID, []string{p.b}, first, summary)

	e := p.page()
	rec, ck, form := e.signIn(collabKindPublication, snap.ID, "z-owner")
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !slices.Equal(offeredDecisions(t, body), []string{"publish", "discard"}) {
		t.Fatalf("page = %d %s", rec.Code, body)
	}
	if rebuilt, stated := manifestDigestFromPage(t, body); rebuilt != stated || stated != snap.ManifestDigest {
		t.Fatalf("manifest from the page %s, page %s, store %s", rebuilt, stated, snap.ManifestDigest)
	}
	lines := pageLines(t, body)
	for _, want := range []string{"Owner: " + p.a, "Salt (shown to you only): " + snap.Owner.Salt,
		"Audience member: " + p.b + ", agent.context.query grant: active",
		"Replaces: nothing; no version of this project is published now."} {
		if !slices.Contains(lines, want) {
			t.Errorf("no line %q in %q", want, lines)
		}
	}
	// Sources are listed by path: summary.md first.
	blocks := pageBlocks(t, body)
	if len(blocks) != 5 || blocks[0].text != "publish title" || blocks[2].text != "pg secret body\n" ||
		blocks[4].text != tricky || blocks[4].textMarkers != 5 {
		t.Fatalf("blocks = %#v", blocks)
	}
	if opened := p.log.List(0); len(opened) != 1 || opened[0].Operation != "collab.page.signin" || opened[0].Status != "succeeded" ||
		opened[0].Parameters["snapshot_id"] != snap.ID || opened[0].Parameters["document_count"] != "2" {
		t.Fatalf("sign-in audit = %+v", opened)
	}
	if got := e.confirm(&http.Cookie{Name: ck.Name, Value: "other"}, form, "publish"); got.Code != http.StatusBadRequest || p.stored(snap.ID) != "staged" {
		t.Fatalf("other browser = %d", got.Code)
	}
	if got := e.confirm(ck, form, "publish"); got.Code != http.StatusOK {
		t.Fatalf("publish = %d %s", got.Code, got.Body.String())
	}
	if got := e.confirm(ck, form, "publish"); got.Code != http.StatusBadRequest {
		t.Fatalf("replay = %d", got.Code)
	}
	published := p.preview(snap.ID).Snapshot
	if published.State != collab.SnapshotStatePublished || published.Version != 1 {
		t.Fatalf("published = %+v", published)
	}
	last := p.log.List(1)[0]
	if last.Operation != "collab.page.publication.publish" || last.Status != "succeeded" ||
		last.Parameters["snapshot_state"] != "published" || last.Parameters["snapshot_version"] != "1" {
		t.Fatalf("audit = %+v", last)
	}

	rec, _, form = p.page().signIn(collabKindPublication, snap.ID, "z-owner")
	body = rec.Body.String()
	if rec.Code != http.StatusOK || form.Get("challenge") != "" || !strings.Contains(body, "Nothing to decide") ||
		!slices.Contains(pageLines(t, body), "Version: 1") || !strings.Contains(body, "pg secret body") {
		t.Fatalf("published page = %d %s", rec.Code, body)
	}

	// A second stage says what it replaces, and can be discarded.
	next := p.stage(projectID, []string{p.b})
	e = p.page()
	rec, ck, form = e.signIn(collabKindPublication, next.ID, "z-owner")
	if !slices.Contains(pageLines(t, rec.Body.String()), "Replaces: published version 1. Publishing deletes its documents.") {
		t.Fatal(rec.Body.String())
	}
	if got := e.confirm(ck, form, "discard"); got.Code != http.StatusOK || p.stored(next.ID) != "discarded" || p.stored(snap.ID) != "published" {
		t.Fatalf("discard = %d %s", got.Code, got.Body.String())
	}

	b, err := json.Marshal(p.log.List(0))
	p.must(err)
	for _, secret := range []string{"pg secret body", "zeta-label", "summary.md", "section-label", "publish title", snap.Owner.Salt, next.Owner.Salt} {
		if strings.Contains(string(b), secret) {
			t.Errorf("the audit holds %q", secret)
		}
	}
}

func TestCollabPGPublicationOthersSeeNothing(t *testing.T) {
	p := newPGPublication(t)
	projectID, _ := p.setup("others")
	snap := p.stage(projectID, []string{p.b})
	want := notFoundPage(t)
	unknown := "csn_00000000000000000000000000"
	for _, c := range []struct{ subject, id, code string }{
		{"z-recipient", snap.ID, "collab_snapshot_not_found"},
		{"z-stranger", snap.ID, "collab_snapshot_not_found"},
		{"z-admin", snap.ID, "collab_snapshot_not_found"},
		{"z-owner", unknown, "collab_snapshot_not_found"},
		{"z-stranger", unknown, "collab_snapshot_not_found"},
	} {
		rec, _, _ := p.page().signIn(collabKindPublication, c.id, c.subject)
		if rec.Code != http.StatusNotFound || rec.Body.String() != want {
			t.Fatalf("%s of %s = %d %s", c.subject, c.id, rec.Code, rec.Body.String())
		}
		if last := p.log.List(1)[0]; last.RefusalCode != c.code || last.Parameters["snapshot_id"] != c.id || last.Parameters["project_id"] != "" {
			t.Fatalf("%s audit = %+v", c.subject, last)
		}
	}
	if p.stored(snap.ID) != "staged" {
		t.Fatal("something changed")
	}
}

// Whatever changes between what was shown and the decision, on the real store,
// nothing is published.
func TestCollabPGPublicationChangedSinceShown(t *testing.T) {
	p := newPGPublication(t)
	ctx := context.Background()
	type world struct {
		project string
		grant   collab.Grant
		pending collab.Grant
		snap    collab.Snapshot
		other   string
	}
	for name, change := range map[string]func(w world){
		"audience grant revoked": func(w world) {
			_, _, err := p.s.RevokeGrant(ctx, w.grant.ID, p.a, false)
			p.must(err)
		},
		// Confirming a grant moves no authority revision.
		"audience grant confirmed": func(w world) {
			_, err := p.s.ConfirmGrant(ctx, w.pending.ID, p.a)
			p.must(err)
		},
		"audience member removed": func(w world) {
			_, err := p.s.RemoveMember(ctx, w.project, w.other, p.a)
			p.must(err)
		},
		"content rewritten with its digests": func(w world) {
			preview := p.preview(w.snap.ID)
			sources := slices.Clone(preview.Snapshot.Sources)
			sources[0].ContentSHA256 = collab.ContentSHA256([]byte("omega\n"))
			digest, err := collab.ManifestDigest(collab.ManifestInput{ProjectID: w.project, Salt: w.snap.Owner.Salt,
				BaseVersion: w.snap.Owner.BaseVersion, RetainDays: 7, Audience: w.snap.Owner.Audience, Documents: sources})
			p.must(err)
			p.exec(`UPDATE collab_snapshot_documents SET content = convert_to('omega' || chr(10), 'UTF8'), content_sha256 = $2
				WHERE snapshot_id = $1`, w.snap.ID, sources[0].ContentSHA256)
			p.exec(`UPDATE collab_snapshots SET manifest_digest = $2 WHERE id = $1`, w.snap.ID, digest)
		},
		"discarded elsewhere": func(w world) {
			_, err := p.s.DiscardSnapshot(ctx, w.snap.ID, p.a)
			p.must(err)
		},
		"published elsewhere": func(w world) {
			_, err := p.s.PublishSnapshot(ctx, w.snap.ID, p.a, w.snap.ManifestDigest)
			p.must(err)
		},
		"another version published": func(w world) {
			next := p.stage(w.project, []string{p.b})
			_, err := p.s.PublishSnapshot(ctx, next.ID, p.a, next.ManifestDigest)
			p.must(err)
		},
		"stage expired": func(w world) {
			p.exec(expireStageSQL, w.snap.ID)
		},
		"project archived": func(w world) {
			_, err := p.s.ArchiveProject(ctx, w.project, p.a)
			p.must(err)
		},
		"project renamed": func(w world) {
			_, err := p.s.RenameProject(ctx, w.project, p.a, "renamed")
			p.must(err)
		},
	} {
		t.Run(name, func(t *testing.T) {
			p.t = t
			var w world
			w.project, w.grant = p.setup(name)
			w.other = randPrn(t)
			p.join(w.project, w.other)
			w.pending = p.requestQuery(w.project, w.other)
			w.snap = p.stage(w.project, []string{p.b, w.other})
			e := p.page()
			_, ck, form := e.signIn(collabKindPublication, w.snap.ID, "z-owner")
			if form.Get("challenge") == "" {
				t.Fatal("no decision offered")
			}
			change(w)
			state := p.stored(w.snap.ID)
			got := e.confirm(ck, form, "publish")
			if got.Code != http.StatusConflict || !strings.Contains(got.Body.String(), "What you were shown changed; nothing was decided.") {
				t.Fatalf("confirm = %d %s", got.Code, got.Body.String())
			}
			if p.stored(w.snap.ID) != state {
				t.Fatalf("state %s, was %s", p.stored(w.snap.ID), state)
			}
		})
	}
}

// The refusals of the real store are answered by name.
func TestCollabPGPublicationRefusals(t *testing.T) {
	p := newPGPublication(t)
	ctx := context.Background()
	// refused signs in on a stage, which still offers the decision, and
	// publishes.
	refused := func(snap collab.Snapshot, status int, code, sentence string) {
		p.t.Helper()
		e := p.page()
		_, ck, form := e.signIn(collabKindPublication, snap.ID, "z-owner")
		if form.Get("challenge") == "" {
			p.t.Fatal("no decision offered")
		}
		got := e.confirm(ck, form, "publish")
		if got.Code != status || !strings.Contains(got.Body.String(), sentence) {
			p.t.Fatalf("%s = %d %s", code, got.Code, got.Body.String())
		}
		if last := p.log.List(1)[0]; last.RefusalCode != code || last.Status != "failed" {
			p.t.Fatalf("%s: audit = %+v", code, last)
		}
		if p.stored(snap.ID) != "staged" {
			p.t.Fatalf("%s: state %s", code, p.stored(snap.ID))
		}
	}

	// A member who left and joined again is not the member of the stage.
	projectID, _ := p.setup("rejoin")
	snap := p.stage(projectID, []string{p.b})
	_, err := p.s.RemoveMember(ctx, projectID, p.b, p.a)
	p.must(err)
	refused(snap, http.StatusConflict, "collab_not_member", collabPublicationNotMember)
	p.join(projectID, p.b)
	refused(snap, http.StatusConflict, "collab_not_member", collabPublicationNotMember)

	// Another version was published after the stage.
	projectID, _ = p.setup("base")
	older, newer := p.stage(projectID, []string{p.b}), p.stage(projectID, []string{p.b})
	_, err = p.s.PublishSnapshot(ctx, newer.ID, p.a, newer.ManifestDigest)
	p.must(err)
	refused(older, http.StatusConflict, "collab_state_conflict", collabPublicationConflict)

	projectID, _ = p.setup("role")
	snap = p.stage(projectID, []string{p.b})
	p.roles.set("ta", p.a, [][]string{{"developer"}})
	refused(snap, http.StatusForbidden, "collab_access_denied", collabPublicationRoleLost)
	p.roles.set("ta", p.a, [][]string{{"owner"}})
	p.roles.fail(errors.New("gitops down"))
	refused(snap, http.StatusServiceUnavailable, "collab_role_unavailable", collabPublicationRoleUnknown)
	p.roles.fail(nil)

	// The project row is held: the read is refused as busy.
	e := p.page()
	_, ck, form := e.signIn(collabKindPublication, snap.ID, "z-owner")
	tx, err := p.db.Begin(ctx)
	p.must(err)
	_, err = tx.Exec(ctx, `SELECT 1 FROM collab_projects WHERE id = $1 FOR UPDATE`, projectID)
	p.must(err)
	got := e.confirm(ck, form, "publish")
	p.must(tx.Rollback(ctx))
	if got.Code != http.StatusServiceUnavailable || !strings.Contains(got.Body.String(), collabPublicationBusy) {
		t.Fatalf("busy = %d %s", got.Code, got.Body.String())
	}
	if last := p.log.List(1)[0]; last.RefusalCode != "collab_busy" {
		t.Fatalf("busy audit = %+v", last)
	}

	// Stored bytes that no longer digest are shown to nobody.
	e = p.page()
	_, ck, form = e.signIn(collabKindPublication, snap.ID, "z-owner")
	p.exec(`UPDATE collab_snapshot_documents SET content = convert_to('omega' || chr(10), 'UTF8') WHERE snapshot_id = $1`, snap.ID)
	for name, got := range map[string]func() (int, string){
		"confirm": func() (int, string) { r := e.confirm(ck, form, "publish"); return r.Code, r.Body.String() },
		"sign in": func() (int, string) {
			r, _, _ := p.page().signIn(collabKindPublication, snap.ID, "z-owner")
			return r.Code, r.Body.String()
		},
	} {
		code, body := got()
		if code != http.StatusConflict || !strings.Contains(body, collabPublicationMismatch) || strings.Contains(body, "omega") {
			t.Fatalf("mismatch at %s = %d %s", name, code, body)
		}
		if last := p.log.List(1)[0]; last.RefusalCode != "collab_digest_mismatch" {
			t.Fatalf("mismatch audit = %+v", last)
		}
	}
	if p.stored(snap.ID) != "staged" {
		t.Fatal("published tampered bytes")
	}

	// An expired stage shows no document and can only be discarded.
	projectID, _ = p.setup("expired")
	snap = p.stage(projectID, []string{p.b})
	p.exec(expireStageSQL, snap.ID)
	e = p.page()
	rec, ck, form := e.signIn(collabKindPublication, snap.ID, "z-owner")
	if rec.Code != http.StatusOK || !slices.Equal(offeredDecisions(t, rec.Body.String()), []string{"discard"}) ||
		strings.Contains(rec.Body.String(), "alpha") {
		t.Fatalf("expired page = %d %s", rec.Code, rec.Body.String())
	}
	if got := e.confirm(ck, form, "discard"); got.Code != http.StatusOK || p.stored(snap.ID) != "discarded" {
		t.Fatalf("discard of an expired stage = %d %s", got.Code, got.Body.String())
	}
}

// The largest snapshot the store accepts renders whole and can be published,
// whether its bytes are text or all shown as markers.
func TestCollabPGPublicationLargest(t *testing.T) {
	p := newPGPublication(t)
	projectID, _ := p.setup("largest")
	line := "<script>&amp;</pre> plain text of a long document\n"
	contents := []string{
		"\n" + strings.Repeat(line, collab.MaxDocumentBytes/len(line)+1)[:collab.MaxDocumentBytes-1],
		strings.Repeat("\r", collab.MaxDocumentBytes),
		strings.Repeat("\x01", collab.MaxDocumentBytes),
		strings.Repeat("\u00e9", collab.MaxDocumentBytes/2),
	}
	docs := make([]collab.SourceInput, len(contents))
	total := 0
	for i, c := range contents {
		docs[i] = pgDoc("docs/"+strconv.Itoa(i), c)
		total += len(c)
	}
	if total != collab.MaxSnapshotBytes {
		t.Fatalf("total = %d", total)
	}
	snap := p.stage(projectID, []string{p.b}, docs...)
	e := p.page()
	started := time.Now()
	rec, ck, form := e.signIn(collabKindPublication, snap.ID, "z-owner")
	t.Logf("rendered %d bytes in %s", rec.Body.Len(), time.Since(started))
	if rec.Code != http.StatusOK || form.Get("challenge") == "" {
		t.Fatalf("page = %d", rec.Code)
	}
	blocks := pageBlocks(t, rec.Body.String())
	if len(blocks) != 1+2*len(contents) {
		t.Fatalf("blocks = %d", len(blocks))
	}
	for i, c := range contents {
		if blocks[2+2*i].text != c {
			t.Fatalf("document %d is not shown whole: %d of %d bytes", i, len(blocks[2+2*i].text), len(c))
		}
	}
	if got := e.confirm(ck, form, "publish"); got.Code != http.StatusOK || p.stored(snap.ID) != "published" {
		t.Fatalf("publish = %d %s", got.Code, got.Body.String())
	}
}
