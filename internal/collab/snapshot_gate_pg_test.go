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
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// gateEnv is a store with the snapshot tables, the inbox on top of them and the
// gate that joins the two, in a schema of its own.
type gateEnv struct {
	*snapEnv
	in *inboxEnv // the request helpers; it has no fake gate
}

func newGateEnv(t *testing.T) *gateEnv {
	t.Helper()
	base := newEnv(t)
	name, params := base.freshSchema()
	e := &testEnv{t: t, roles: &fakeRoles{roles: [][]string{{"owner"}}}, owner: base.prn()}
	e.now.Store(base.now.Load())
	ge := &gateEnv{snapEnv: &snapEnv{testEnv: e, schema: name, params: params}, in: &inboxEnv{testEnv: e, params: params}}
	e.s = ge.replica()
	return ge
}

// replica opens another store over the same schema, clock and roles.
func (e *gateEnv) replica() *Store {
	e.t.Helper()
	s := e.store(e.params, WithSnapshots(), WithInbox(), WithSnapshotGate(PublishedSnapshotGate()))
	s.EnableAskOperation()
	return s
}

// shared is a project with a sender who may read and ask, and a publication
// that names them.
func (e *gateEnv) shared() (Project, string, Snapshot) {
	e.t.Helper()
	p := e.project(e.prn())
	b := e.member(p)
	e.in.allow(p, b)
	return p, b, e.publish(e.stage(p, b))
}

// citation is a citation of lines of the document docs/a.md of stageInput.
func gateCitation(p Project, start, end int) Citation {
	return Citation{SourceID: SourceID(p.ID, "docs/a.md", ""), ContentSHA256: ContentSHA256([]byte("alpha\n")), StartLine: start, EndLine: end}
}

func gateReply(p Project, r Request) ReplyInput {
	return ReplyInput{RequestID: r.ID, Recipient: r.RecipientPrincipal, ClaimFence: r.ClaimFence, Outcome: OutcomeAnswered,
		Text: "SENTINEL REPLY", Citations: []Citation{gateCitation(p, 1, 1)}}
}

type gateCalls struct {
	resolve, check, cite error
}

// call runs the three methods of the gate for one pinned reference in a
// transaction of its own.
func (e *gateEnv) call(p Project, reader, snapshotID string, ref SnapshotRef, now time.Time, cites ...Citation) (SnapshotRef, []Source, gateCalls) {
	e.t.Helper()
	ctx := context.Background()
	tx, err := e.s.pool.Begin(ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	g := PublishedSnapshotGate()
	var out gateCalls
	got, err := g.ResolveForReader(ctx, tx, p, reader, snapshotID, now)
	out.resolve = err
	out.check = g.CheckForReader(ctx, tx, p, reader, ref, now)
	sources, err := g.VerifyCitations(ctx, tx, p, ref, cites, now)
	out.cite = err
	return got, sources, out
}

func wantGate(t *testing.T, name string, got gateCalls, resolve, check, cite error) {
	t.Helper()
	for _, c := range []struct {
		method    string
		got, want error
	}{{"resolve", got.resolve, resolve}, {"check", got.check, check}, {"citations", got.cite, cite}} {
		if (c.want == nil && c.got != nil) || (c.want != nil && !errors.Is(c.got, c.want)) {
			t.Errorf("%s: %s = %v, want %v", name, c.method, c.got, c.want)
		}
	}
}

func TestPGSnapshotGateReaders(t *testing.T) {
	e := newGateEnv(t)
	p := e.project(e.owner)
	reader, other := e.member(p), e.member(p)
	staged := e.stage(p, reader)
	none := SnapshotRef{SnapshotID: staged.ID, Version: 1, ManifestDigest: staged.ManifestDigest}
	_, _, got := e.call(p, reader, "", none, e.clock())
	// No request can pin a stage: a reference to one contradicts the row.
	wantGate(t, "a stage only", got, ErrSnapshotNotFound, ErrDigestMismatch, ErrDigestMismatch)

	first := e.publish(staged)
	ref := first.Ref()
	for _, id := range []string{"", first.ID} {
		resolved, _, got := e.call(p, reader, id, ref, e.clock())
		wantGate(t, "published", got, nil, nil, nil)
		if resolved != ref {
			t.Errorf("resolved %q = %+v, want %+v", id, resolved, ref)
		}
	}
	for name, who := range map[string]string{"the owner": e.owner, "a member outside the audience": other, "a stranger": e.prn()} {
		for _, id := range []string{"", first.ID, "csn_00000000000000000000000000"} {
			resolved, _, got := e.call(p, who, id, ref, e.clock())
			// Not even that a named snapshot is not the current one.
			wantGate(t, name, got, ErrSnapshotNotFound, ErrSnapshotNotFound, nil)
			if resolved != (SnapshotRef{}) {
				t.Errorf("%s resolved %+v", name, resolved)
			}
		}
	}
	_, _, got = e.call(p, reader, "csn_00000000000000000000000000", ref, e.clock())
	wantGate(t, "another id", got, ErrSnapshotSuperseded, nil, nil)

	// A reference whose version or digest is not the pinned row's is not an
	// observation of anything.
	for name, bad := range map[string]SnapshotRef{
		"version": {SnapshotID: ref.SnapshotID, Version: ref.Version + 1, ManifestDigest: ref.ManifestDigest},
		"digest":  {SnapshotID: ref.SnapshotID, Version: ref.Version, ManifestDigest: ContentSHA256([]byte("other"))},
	} {
		_, _, got := e.call(p, reader, "", bad, e.clock())
		wantGate(t, name, got, nil, ErrDigestMismatch, ErrDigestMismatch)
	}

	second := e.publish(e.stage(p, reader))
	resolved, _, got := e.call(p, reader, first.ID, ref, e.clock())
	wantGate(t, "superseded", got, ErrSnapshotSuperseded, ErrSnapshotSuperseded, ErrSnapshotSuperseded)
	if resolved != (SnapshotRef{}) {
		t.Errorf("superseded resolved %+v", resolved)
	}

	// A member who left and rejoined is not the member the publication named.
	if _, err := e.s.RemoveMember(context.Background(), p.ID, reader, e.owner); err != nil {
		t.Fatal(err)
	}
	e.join(p, reader)
	_, _, got = e.call(p, reader, "", second.Ref(), e.clock())
	wantGate(t, "rejoined", got, ErrSnapshotNotFound, ErrSnapshotNotFound, nil)

	if _, err := e.s.UnshareProject(context.Background(), p.ID, e.owner); err != nil {
		t.Fatal(err)
	}
	_, _, got = e.call(p, reader, "", second.Ref(), e.clock())
	wantGate(t, "unshared", got, ErrSnapshotNotFound, ErrSnapshotNotFound, ErrSnapshotNotFound)
}

// The gate judges the retention against the time it is given: not against the
// clock of its store, nor against the database's.
func TestPGSnapshotGateJudgesTheGivenTime(t *testing.T) {
	e := newGateEnv(t)
	p, reader, snap := e.shared()
	end := *snap.RetainUntil
	_, _, got := e.call(p, reader, snap.ID, snap.Ref(), end.Add(-time.Microsecond), gateCitation(p, 0, 0))
	wantGate(t, "the last instant", got, nil, nil, nil)
	_, _, got = e.call(p, reader, snap.ID, snap.Ref(), end, gateCitation(p, 0, 0))
	wantGate(t, "the end", got, ErrSnapshotNotFound, ErrSnapshotNotFound, ErrSnapshotNotFound)

	// The retention is over by the clock of the database; a time inside it is
	// still inside it.
	e.retainUntil(snap.ID, time.Now().Add(-time.Hour).UTC().Truncate(time.Microsecond))
	_, _, got = e.call(p, reader, snap.ID, snap.Ref(), time.Now().Add(-2*time.Hour), gateCitation(p, 0, 0))
	wantGate(t, "inside by the given time", got, nil, nil, nil)
	_, _, got = e.call(p, reader, snap.ID, snap.Ref(), time.Now().Add(-time.Minute))
	wantGate(t, "over by the given time", got, ErrSnapshotNotFound, ErrSnapshotNotFound, ErrSnapshotNotFound)
}

// Every call recomputes the manifest from the stored documents. Rows that no
// longer match it are a failed read: never a snapshot that is gone, an invalid
// citation or a current snapshot.
func TestPGSnapshotGateRecomputesTheManifest(t *testing.T) {
	for name, c := range map[string]struct {
		sql string
		// content says that only a read of the documents' bytes can tell.
		content bool
	}{
		"path":    {sql: `UPDATE collab_snapshot_documents SET path = 'docs/z.md' WHERE snapshot_id = $1 AND path = 'docs/b.md'`},
		"lines":   {sql: `UPDATE collab_snapshot_documents SET lines = 9 WHERE snapshot_id = $1 AND path = 'docs/a.md'`},
		"digest":  {sql: `UPDATE collab_snapshot_documents SET content_sha256 = 'sha256:' || repeat('0', 64) WHERE snapshot_id = $1 AND path = 'docs/b.md'`},
		"missing": {sql: `DELETE FROM collab_snapshot_documents WHERE snapshot_id = $1 AND path = 'docs/b.md'`},
		"emptied": {sql: `DELETE FROM collab_snapshot_documents WHERE snapshot_id = $1`},
		"salt":    {sql: `UPDATE collab_snapshots SET salt = repeat('0', length(salt)) WHERE id = $1`},
		"version": {sql: `UPDATE collab_snapshots SET version = version + 1 WHERE id = $1`},
		// The reader is no longer in the stored audience: still a mismatch, not
		// a publication that is not theirs.
		"audience": {sql: `UPDATE collab_snapshots SET audience = jsonb_set(audience, '{0,principal_id}',
			to_jsonb('prn_00000000000000000000000000'::text)) WHERE id = $1`},
		"content": {sql: `UPDATE collab_snapshot_documents SET content = 'omega'::bytea WHERE snapshot_id = $1 AND path = 'docs/a.md'`, content: true},
		"uncited": {sql: `UPDATE collab_snapshot_documents SET content = 'omega'::bytea WHERE snapshot_id = $1 AND path = 'docs/b.md'`, content: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newGateEnv(t)
			p, reader, snap := e.shared()
			cite := gateCitation(p, 1, 1)
			_, _, got := e.call(p, reader, "", snap.Ref(), e.clock(), cite)
			wantGate(t, "before", got, nil, nil, nil)
			e.exec(c.sql, snap.ID)
			ref := snap.Ref()
			if name == "version" {
				ref.Version++
			}
			resolved, sources, got := e.call(p, reader, "", ref, e.clock(), cite)
			metadata := ErrDigestMismatch
			if c.content {
				metadata = nil // the records alone still match: no content is released by these two
			}
			wantGate(t, "after", got, metadata, metadata, ErrDigestMismatch)
			if sources != nil || (!c.content && resolved != (SnapshotRef{})) {
				t.Errorf("a mismatch answered %+v and %+v", resolved, sources)
			}
		})
	}
}

func TestPGSnapshotGateVerifiesCitations(t *testing.T) {
	e := newGateEnv(t)
	p, reader, snap := e.shared()
	otherProject, _, otherSnap := e.shared()
	a := gateCitation(p, 1, 1)
	b := Citation{SourceID: SourceID(p.ID, "docs/b.md", ""), ContentSHA256: ContentSHA256([]byte("beta"))}

	cites := []Citation{b, a, gateCitation(p, 0, 0), a}
	_, sources, got := e.call(p, reader, "", snap.Ref(), e.clock(), cites...)
	wantGate(t, "valid", got, nil, nil, nil)
	var paths []string
	for i, s := range sources {
		paths = append(paths, s.Path)
		if i < len(cites) && (s.SourceID != cites[i].SourceID || s.ContentSHA256 != cites[i].ContentSHA256 || s.Lines != 1 ||
			s.Kind != SourceKindOriginal || s.Classification != ClassificationInternal || s.Size == 0) {
			t.Errorf("source %d = %+v of %+v", i, s, cites[i])
		}
	}
	if !slices.Equal(paths, []string{"docs/b.md", "docs/a.md", "docs/a.md", "docs/a.md"}) {
		t.Errorf("paths = %v, want one source per citation in the order cited", paths)
	}

	with := func(edit func(*Citation)) Citation {
		c := a
		edit(&c)
		return c
	}
	for name, bad := range map[string]Citation{
		"unknown source":    with(func(c *Citation) { c.SourceID = SourceID(p.ID, "docs/none.md", "") }),
		"wrong digest":      with(func(c *Citation) { c.ContentSHA256 = ContentSHA256([]byte("alpha")) }),
		"another's digest":  with(func(c *Citation) { c.ContentSHA256 = b.ContentSHA256 }),
		"past the end":      with(func(c *Citation) { c.EndLine = 2 }),
		"beyond the source": with(func(c *Citation) { c.StartLine, c.EndLine = 2, 2 }),
		"no start":          with(func(c *Citation) { c.StartLine = 0 }),
		"backwards":         with(func(c *Citation) { c.StartLine, c.EndLine = 1, 0 }),
		"negative":          with(func(c *Citation) { c.StartLine = -1 }),
		"another project":   gateCitation(otherProject, 1, 1),
	} {
		// Beside a valid one, in either place: one bad citation refuses all.
		for _, list := range [][]Citation{{bad, a}, {a, bad}} {
			_, sources, got := e.call(p, reader, "", snap.Ref(), e.clock(), list...)
			wantGate(t, name, got, nil, nil, ErrCitationInvalid)
			if sources != nil {
				t.Errorf("%s answered %+v", name, sources)
			}
		}
	}
	// A pin is a publication of the project, and its row stays: one that is not
	// there is not a publication that ended.
	_, _, got = e.call(p, reader, "", otherSnap.Ref(), e.clock(), a)
	wantGate(t, "a foreign reference", got, nil, ErrDigestMismatch, ErrDigestMismatch)
}

// On a store that has no snapshot tables nothing can be observed.
func TestPGSnapshotGateWithoutTablesFailsTheRead(t *testing.T) {
	e := newEnv(t)
	_, params := e.freshSchema()
	s := e.store(params, WithInbox())
	ctx := context.Background()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	_, err = PublishedSnapshotGate().ResolveForReader(ctx, tx, Project{ID: "cprj_00000000000000000000000000"}, e.owner, "", e.clock())
	if err == nil || errors.Is(err, ErrSnapshotNotFound) || errors.Is(err, ErrSnapshotSuperseded) {
		t.Fatalf("resolve without tables = %v, want a failed read", err)
	}
}

// A question and its cited reply over real publications.
func TestPGInboxOverPublishedSnapshots(t *testing.T) {
	e := newGateEnv(t)
	ctx := context.Background()
	p, sender, snap := e.shared()
	r := e.in.ask(p, sender)
	if r.Snapshot != snap.Ref() {
		t.Fatalf("pinned %+v, want %+v", r.Snapshot, snap.Ref())
	}
	r = e.in.start(e.in.claim(r))
	bad := gateReply(p, r)
	bad.Citations[0].EndLine = 2
	_, err := e.s.StageReply(ctx, bad)
	wantErr(t, err, ErrCitationInvalid)
	staged, err := e.s.StageReply(ctx, gateReply(p, r))
	if err != nil {
		t.Fatal(err)
	}
	preview, err := e.s.GetReplyPreviewFor(ctx, r.ID, p.OwnerPrincipal)
	if err != nil || len(preview.Cited) != 1 || preview.Cited[0].Path != "docs/a.md" {
		t.Fatalf("preview: %+v %v", preview, err)
	}
	if _, err := e.s.ApproveReply(ctx, r.ID, p.OwnerPrincipal, staged.ReplyDigest); err != nil {
		t.Fatal(err)
	}
	got, err := e.s.RequestStatus(ctx, r.ID, sender)
	if err != nil || got.Reply == nil || got.Reply.Text != "SENTINEL REPLY" || len(got.Reply.Citations) != 1 {
		t.Fatalf("status: %+v %v", got, err)
	}

	// Stored documents that no longer match release nothing and decide nothing.
	e.exec(`UPDATE collab_snapshot_documents SET path = 'docs/z.md' WHERE snapshot_id = $1 AND path = 'docs/b.md'`, snap.ID)
	before := e.in.dump()
	released, err := e.s.RequestStatus(ctx, r.ID, sender)
	wantErr(t, err, ErrDigestMismatch)
	if released.Reply != nil || released.Question != "" || e.in.dump() != before {
		t.Fatalf("a failed read released %+v or changed the record", released)
	}
}

// A stored audience that no longer names the sender is damage, not a loss of
// authority: no call and no purge may delete the content of a request on it.
func TestPGDamagedAudienceDecidesNothing(t *testing.T) {
	e := newGateEnv(t)
	ctx := context.Background()
	p, sender, snap := e.shared()
	r := e.in.ask(p, sender)
	e.exec(`UPDATE collab_snapshots SET audience = jsonb_set(audience, '{0,principal_id}',
		to_jsonb('prn_00000000000000000000000000'::text)) WHERE id = $1`, snap.ID)
	before := e.in.dump()
	n, err := e.s.PurgeRequestContent(ctx)
	wantErr(t, err, ErrDigestMismatch)
	if n != 0 {
		t.Errorf("the purge deleted the content of %d requests", n)
	}
	released, err := e.s.RequestStatus(ctx, r.ID, sender)
	wantErr(t, err, ErrDigestMismatch)
	_, err = e.s.Claim(ctx, ClaimInput{RequestID: r.ID, Recipient: p.OwnerPrincipal, IdempotencyKey: key()})
	wantErr(t, err, ErrDigestMismatch)
	if released.Question != "" || e.in.dump() != before {
		t.Fatalf("a failed read released %+v or changed the record:\n%s\n%s", released, before, e.in.dump())
	}
}

// The rule of contract v2.6 with a gate that is slower than the window: what it
// said ahead of the clock no longer covers the time the lock was taken, so
// nothing is decided.
type slowGate struct {
	SnapshotGate
	ahead func(now time.Time)
}

func (g slowGate) CheckForReader(ctx context.Context, tx pgx.Tx, p Project, reader string, ref SnapshotRef, now time.Time) error {
	err := g.SnapshotGate.CheckForReader(ctx, tx, p, reader, ref, now)
	g.ahead(now)
	return err
}

func TestPGSlowSnapshotGateUnderTheAdmissionWindow(t *testing.T) {
	e := newGateEnv(t)
	ctx := context.Background()
	p, sender, _ := e.shared()
	var slow bool
	e.s.SetSnapshotGate(slowGate{SnapshotGate: PublishedSnapshotGate(), ahead: func(now time.Time) {
		if slow && now.After(e.clock()) {
			e.advance(admissionWindow + time.Millisecond)
		}
	}})
	// stores says that the call stores its step before it finds that it may not
	// release the answer; every other refusal changes nothing.
	refused := func(name string, stores bool, call func() (Request, error)) Request {
		t.Helper()
		before := e.in.dump()
		slow = true
		got, err := call()
		slow = false
		wantErr(t, err, ErrBusy)
		if got.Question != "" || got.Reply != nil || got.ReplyDigest != "" || got.ID != "" {
			t.Fatalf("%s with a slow gate released %+v", name, got)
		}
		if changed := e.in.dump() != before; changed != stores {
			t.Fatalf("%s with a slow gate changed the record: %v, want %v", name, changed, stores)
		}
		got, err = call()
		if err != nil {
			t.Fatalf("%s with the gate fast again: %v", name, err)
		}
		return got
	}
	in := askInput(p, sender)
	r := refused("ask", false, func() (Request, error) { return e.s.Ask(ctx, in) })
	r = e.in.claim(r)
	r = refused("start", true, func() (Request, error) { return e.s.StartRequest(ctx, r.ID, r.RecipientPrincipal, r.ClaimFence) })
	staged := refused("stage", false, func() (Request, error) { return e.s.StageReply(ctx, gateReply(p, r)) })
	refused("preview", false, func() (Request, error) {
		got, err := e.s.GetReplyPreviewFor(ctx, r.ID, p.OwnerPrincipal)
		return got.Request, err
	})
	if _, err := e.s.ApproveReply(ctx, r.ID, p.OwnerPrincipal, staged.ReplyDigest); err != nil {
		t.Fatalf("approve: %v", err)
	}
	refused("release", false, func() (Request, error) { return e.s.RequestStatus(ctx, r.ID, sender) })
}

// A retention that ends inside the window is current now and gone ahead of the
// clock: nothing is released and nothing decided until it has ended.
func TestPGRetentionEndingInsideTheAdmissionWindow(t *testing.T) {
	e := newGateEnv(t)
	ctx := context.Background()
	p, sender, snap := e.shared()
	claimed := e.in.claim(e.in.ask(p, sender))
	e.retainUntil(snap.ID, e.clock().Add(admissionWindow/2))
	before := e.in.dump()
	_, err := e.s.Ask(ctx, askInput(p, sender))
	wantErr(t, err, ErrBusy)
	_, err = e.s.StartRequest(ctx, claimed.ID, claimed.RecipientPrincipal, claimed.ClaimFence)
	wantErr(t, err, ErrBusy)
	_, err = e.s.RequestStatus(ctx, claimed.ID, sender)
	wantErr(t, err, ErrBusy)
	if got := e.in.dump(); got != before {
		t.Fatalf("a snapshot about to end changed the record:\n%s\n%s", before, got)
	}
	e.advance(admissionWindow)
	_, err = e.s.StartRequest(ctx, claimed.ID, claimed.RecipientPrincipal, claimed.ClaimFence)
	wantErr(t, err, ErrAuthorityLost)
	e.in.wantLost(claimed.ID)
}
