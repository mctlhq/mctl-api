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
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// snapEnv is a testEnv whose store has the snapshot tables in a schema of its
// own, so that purges and counts see nothing of other tests.
type snapEnv struct {
	*testEnv
	schema string
	params map[string]string
}

func newSnapEnv(t *testing.T) *snapEnv {
	t.Helper()
	e := newEnv(t)
	name, params := e.freshSchema()
	base := e.s
	s := e.store(params, WithSnapshots())
	// Registered last, so run first: the schema is dropped on the base store.
	t.Cleanup(func() { e.s = base })
	e.s = s
	return &snapEnv{testEnv: e, schema: name, params: params}
}

// peer is another replica over the same schema, with its own pool and slots.
func (e *snapEnv) peer() *Store { return e.store(e.params, WithSnapshots()) }

func (e *snapEnv) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.s.pool.Exec(context.Background(), sql, args...); err != nil {
		e.t.Fatalf("exec: %v", err)
	}
}

func (e *snapEnv) scalar(sql string, args ...any) string {
	e.t.Helper()
	var out string
	if err := e.s.pool.QueryRow(context.Background(), `SELECT COALESCE((`+sql+`)::text, '')`, args...).Scan(&out); err != nil {
		e.t.Fatalf("query: %v", err)
	}
	return out
}

func (e *snapEnv) documents(snapshotID string) string {
	return e.scalar(`SELECT count(*) FROM collab_snapshot_documents WHERE snapshot_id = $1`, snapshotID)
}

func (e *snapEnv) state(snapshotID string) string {
	return e.scalar(`SELECT state FROM collab_snapshots WHERE id = $1`, snapshotID)
}

func (e *snapEnv) ended(snapshotID string) bool {
	return e.scalar(`SELECT ended_at IS NOT NULL FROM collab_snapshots WHERE id = $1`, snapshotID) == "true"
}

func (e *snapEnv) published(projectID string) string {
	return e.scalar(`SELECT string_agg(id, ',') FROM collab_snapshots WHERE project_id = $1 AND state = 'published'`, projectID)
}

func (e *snapEnv) allDocuments(projectID string) string {
	return e.scalar(`SELECT count(*) FROM collab_snapshot_documents d JOIN collab_snapshots s ON s.id = d.snapshot_id
		WHERE s.project_id = $1`, projectID)
}

func (e *snapEnv) snapshotRows(projectID string) string {
	return e.scalar(`SELECT count(*) FROM collab_snapshots WHERE project_id = $1`, projectID)
}

func (e *snapEnv) events(projectID string) string {
	return e.scalar(`SELECT string_agg(kind, ',' ORDER BY seq) FROM collab_events
		WHERE project_id = $1 AND kind LIKE 'snapshot%'`, projectID)
}

func testDoc(path, content string) SourceInput {
	return SourceInput{Path: path, Kind: SourceKindOriginal, Classification: ClassificationInternal, Content: content}
}

func stageInput(p Project, audience ...string) StageInput {
	return StageInput{ProjectID: p.ID, Actor: p.OwnerPrincipal, Audience: audience, RetainDays: 7,
		Documents: []SourceInput{testDoc("docs/a.md", "alpha\n"), testDoc("docs/b.md", "beta")}, IdempotencyKey: key()}
}

func (e *snapEnv) stage(p Project, audience ...string) Snapshot {
	e.t.Helper()
	out, err := e.s.StageSnapshot(context.Background(), stageInput(p, audience...))
	if err != nil {
		e.t.Fatalf("StageSnapshot: %v", err)
	}
	return out
}

func (e *snapEnv) publish(snap Snapshot) Snapshot {
	e.t.Helper()
	out, err := e.s.PublishSnapshot(context.Background(), snap.ID, snap.OwnerPrincipal, snap.ManifestDigest)
	if err != nil {
		e.t.Fatalf("PublishSnapshot: %v", err)
	}
	return out
}

func tryPublish(s *Store, snap Snapshot) (Snapshot, error) {
	return s.PublishSnapshot(context.Background(), snap.ID, snap.OwnerPrincipal, snap.ManifestDigest)
}

// setup is a project with one member.
func (e *snapEnv) setup() (Project, string) {
	e.t.Helper()
	p := e.project(e.owner)
	return p, e.member(p)
}

type endedCall struct {
	SnapshotID, StateInTx, DocumentsInTx string
}

// watchEnded records the calls of snapshotEnded, as seen from inside their
// transaction, and answers each with fail.
func watchEnded(t *testing.T, fail error) func() []endedCall {
	t.Helper()
	var mu sync.Mutex
	var calls []endedCall
	prev := onSnapshotEnded
	t.Cleanup(func() { onSnapshotEnded = prev })
	onSnapshotEnded = func(_ *Store, ctx context.Context, tx pgx.Tx, p *Project, id string, _ time.Time) error {
		c := endedCall{SnapshotID: id}
		if err := tx.QueryRow(ctx, `SELECT state || CASE WHEN ended_at IS NULL THEN '' ELSE ' ended' END,
			(SELECT count(*) FROM collab_snapshot_documents WHERE snapshot_id = $1)::text
			FROM collab_snapshots WHERE id = $1 AND project_id = $2`, id, p.ID).Scan(&c.StateInTx, &c.DocumentsInTx); err != nil {
			return err
		}
		mu.Lock()
		calls = append(calls, c)
		mu.Unlock()
		return fail
	}
	return func() []endedCall {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(calls)
	}
}

func wantDenied(t *testing.T, err error, reason Reason) {
	t.Helper()
	var de *DeniedError
	if !errors.As(err, &de) || de.Reason != reason {
		t.Fatalf("got %v, want denied %s", err, reason)
	}
}

func isZeroSnapshot(s Snapshot) bool {
	return s.ID == "" && s.ManifestDigest == "" && s.Sources == nil && s.Owner == nil
}

func TestPGSnapshotStagePreviewPublish(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	a, b := e.member(p), e.member(p)
	e.grant(p, a)
	revision := e.revision(p.ID)
	contents := map[string]string{"docs/a.md": "# Заголовок\r\nline two\r\n", "src/main.go": "\npackage main // no trailing newline"}
	in := StageInput{ProjectID: p.ID, Actor: e.owner, Audience: []string{b, a}, IdempotencyKey: key(), Documents: []SourceInput{
		{Path: "src/main.go", Section: "main", Revision: "abc123", Kind: SourceKindExcerpt, Classification: ClassificationPublic, Content: contents["src/main.go"]},
		{Path: "docs/a.md", Kind: SourceKindSummary, Classification: ClassificationInternal, Content: contents["docs/a.md"]},
	}}
	at := e.clock()
	staged, err := e.s.StageSnapshot(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	audience := slices.Sorted(slices.Values([]string{a, b}))
	if !csnRe.MatchString(staged.ID) || staged.ProjectID != p.ID || staged.ProjectTitle != p.Title || staged.OwnerPrincipal != e.owner ||
		staged.State != SnapshotStateStaged || staged.EffectiveState != SnapshotStateStaged || staged.Version != 0 ||
		staged.RetainDays != MaxSnapshotRetainDays || staged.AudienceCount != 2 || staged.Replayed ||
		!staged.CreatedAt.Equal(at) || staged.PublishedAt != nil || staged.RetainUntil != nil || staged.EndedAt != nil {
		t.Fatalf("staged: %+v", staged)
	}
	o := staged.Owner
	if o == nil || !slices.Equal(o.Audience, audience) || o.BaseVersion != 0 || !saltRe.MatchString(o.Salt) ||
		!o.StageExpiresAt.Equal(at.Add(SnapshotStageTTL)) {
		t.Fatalf("owner facts: %+v", o)
	}
	if len(staged.Sources) != 2 || staged.Sources[0].Path != "docs/a.md" || staged.Sources[1].Path != "src/main.go" {
		t.Fatalf("sources: %+v", staged.Sources)
	}
	main := staged.Sources[1]
	if main.SourceID != SourceID(p.ID, "src/main.go", "main") || main.Section != "main" || main.Revision != "abc123" ||
		main.Kind != SourceKindExcerpt || main.Classification != ClassificationPublic ||
		main.Size != len(contents["src/main.go"]) || main.Lines != 2 || main.ContentSHA256 != ContentSHA256([]byte(contents["src/main.go"])) {
		t.Fatalf("source: %+v", main)
	}
	digest, err := ManifestDigest(ManifestInput{ProjectID: p.ID, Salt: o.Salt, RetainDays: 30, Audience: audience, Documents: staged.Sources})
	if err != nil || digest != staged.ManifestDigest {
		t.Fatalf("manifest digest %q, want %q (%v)", staged.ManifestDigest, digest, err)
	}

	preview, err := e.s.GetSnapshotPreviewFor(ctx, staged.ID, e.owner)
	if err != nil {
		t.Fatal(err)
	}
	if preview.ReplacesVersion != 0 || preview.Project.ID != p.ID || preview.Project.Title != p.Title ||
		preview.Project.OwnerPrincipal != e.owner || preview.Project.OwnerTenant != p.OwnerTenant || preview.Project.Archived ||
		preview.Project.AuthorityRevision != revision || preview.Snapshot.ManifestDigest != digest || preview.Snapshot.Owner == nil {
		t.Fatalf("preview: %+v", preview)
	}
	if want := map[string]string{a: StateActive, b: AudienceGrantNone}; !maps.Equal(preview.AudienceGrant, want) {
		t.Fatalf("audience grants: %v", preview.AudienceGrant)
	}
	if len(preview.Contents) != 2 || !slices.Equal(preview.Snapshot.Sources, staged.Sources) {
		t.Fatalf("preview sources: %+v", preview.Snapshot.Sources)
	}
	for _, src := range preview.Snapshot.Sources {
		if preview.Contents[src.SourceID] != contents[src.Path] {
			t.Fatalf("content of %s: %q", src.Path, preview.Contents[src.SourceID])
		}
	}
	if e.published(p.ID) != "" {
		t.Fatal("a stage or a preview published")
	}

	e.advance(time.Minute)
	at = e.clock()
	got := e.publish(staged)
	if got.State != SnapshotStatePublished || got.EffectiveState != SnapshotStatePublished || got.Version != 1 || got.Replayed ||
		got.PublishedAt == nil || !got.PublishedAt.Equal(at) || got.RetainUntil == nil || !got.RetainUntil.Equal(at.Add(30*24*time.Hour)) ||
		got.EndedAt != nil || got.ManifestDigest != digest || got.Owner == nil || !slices.Equal(got.Sources, staged.Sources) {
		t.Fatalf("published: %+v", got)
	}
	if ref := got.Ref(); ref != (SnapshotRef{SnapshotID: staged.ID, Version: 1, ManifestDigest: digest}) {
		t.Fatalf("ref: %+v", ref)
	}
	if e.published(p.ID) != staged.ID || e.documents(staged.ID) != "2" || e.revision(p.ID) != revision {
		t.Fatalf("stored: %s %s", e.published(p.ID), e.documents(staged.ID))
	}
	if got := e.events(p.ID); got != "snapshot_staged,snapshot_published" {
		t.Fatalf("events: %s", got)
	}

	// A replay answers the same publication and writes nothing.
	events := e.eventCount(p.ID)
	again := e.publish(staged)
	if !again.Replayed || again.Version != 1 || !again.PublishedAt.Equal(at) || e.eventCount(p.ID) != events {
		t.Fatalf("replay: %+v", again)
	}
	_, err = e.s.PublishSnapshot(ctx, staged.ID, e.owner, "sha256:"+strings.Repeat("0", 64))
	wantErr(t, err, ErrDigestMismatch)

	// The page of a publication still shows it; a newer stage names what it
	// replaces.
	next := e.stage(p, a)
	preview, err = e.s.GetSnapshotPreviewFor(ctx, next.ID, e.owner)
	if err != nil || preview.ReplacesVersion != 1 || next.Owner.BaseVersion != 1 {
		t.Fatalf("replaces: %+v %v", preview, err)
	}
	preview, err = e.s.GetSnapshotPreviewFor(ctx, staged.ID, e.owner)
	if err != nil || preview.ReplacesVersion != 0 || len(preview.Contents) != 2 {
		t.Fatalf("published preview: %+v %v", preview, err)
	}
}

func TestPGSnapshotPreviewGrantStates(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	active, pending, expired, revoked, asked := e.member(p), e.member(p), e.member(p), e.member(p), e.member(p)
	if _, err := e.s.RequestGrant(ctx, p.ID, e.owner, pending, OperationQuery, e.clock().Add(time.Hour), key()); err != nil {
		t.Fatal(err)
	}
	short, err := e.s.RequestGrant(ctx, p.ID, e.owner, expired, OperationQuery, e.clock().Add(time.Minute), key())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.ConfirmGrant(ctx, short.ID, e.owner); err != nil {
		t.Fatal(err)
	}
	g := e.grant(p, revoked)
	if _, _, err := e.s.RevokeGrant(ctx, g.ID, e.owner, false); err != nil {
		t.Fatal(err)
	}
	e.s.EnableAskOperation()
	ask, err := e.s.RequestGrant(ctx, p.ID, e.owner, asked, OperationAsk, e.clock().Add(time.Hour), key())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.ConfirmGrant(ctx, ask.ID, e.owner); err != nil {
		t.Fatal(err)
	}
	e.grant(p, active)
	snap := e.stage(p, active, pending, expired, revoked, asked)
	e.advance(2 * time.Minute)
	preview, err := e.s.GetSnapshotPreviewFor(ctx, snap.ID, e.owner)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{active: StateActive, pending: StatePendingOwner, expired: StateExpired,
		revoked: AudienceGrantNone, asked: AudienceGrantNone}
	if !maps.Equal(preview.AudienceGrant, want) {
		t.Fatalf("got %v, want %v", preview.AudienceGrant, want)
	}
}

func TestPGSnapshotVersionsAreNeverReused(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	calls := watchEnded(t, nil)
	first := e.publish(e.stage(p, m))
	second := e.stage(p, m)
	if len(calls()) != 0 {
		t.Fatalf("nothing ended yet: %+v", calls())
	}
	published := e.publish(second)
	if published.Version != 2 {
		t.Fatalf("version %d", published.Version)
	}
	if e.state(first.ID) != SnapshotStateSuperseded || !e.ended(first.ID) || e.documents(first.ID) != "0" ||
		e.published(p.ID) != second.ID || e.documents(second.ID) != "2" {
		t.Fatalf("supersede: %s %s", e.state(first.ID), e.documents(first.ID))
	}
	want := []endedCall{{SnapshotID: first.ID, StateInTx: "superseded ended", DocumentsInTx: "0"}}
	if !slices.Equal(calls(), want) {
		t.Fatalf("snapshotEnded: %+v", calls())
	}
	if got := e.events(p.ID); got != "snapshot_staged,snapshot_published,snapshot_staged,snapshot_superseded,snapshot_published" {
		t.Fatalf("events: %s", got)
	}
	// Replay of a superseded publication fails.
	_, err := tryPublish(e.s, first)
	wantErr(t, err, ErrStateConflict)
	// The tombstone keeps its facts and shows no document.
	preview, err := e.s.GetSnapshotPreviewFor(ctx, first.ID, e.owner)
	if err != nil || preview.Snapshot.State != SnapshotStateSuperseded || preview.Snapshot.Version != 1 ||
		preview.Snapshot.ManifestDigest != first.ManifestDigest || preview.Snapshot.AudienceCount != 1 ||
		preview.Snapshot.Sources != nil || preview.Contents != nil || preview.ReplacesVersion != 0 {
		t.Fatalf("tombstone: %+v %v", preview, err)
	}

	if _, err := e.s.UnshareProject(ctx, p.ID, e.owner); err != nil {
		t.Fatal(err)
	}
	_, err = tryPublish(e.s, second)
	wantErr(t, err, ErrStateConflict)
	third := e.stage(p, m)
	if third.Owner.BaseVersion != 2 {
		t.Fatalf("base version %d", third.Owner.BaseVersion)
	}
	if got := e.publish(third); got.Version != 3 {
		t.Fatalf("version after unshare: %d", got.Version)
	}
}

func TestPGSnapshotBaseVersionConflict(t *testing.T) {
	e := newSnapEnv(t)
	p, m := e.setup()
	one, two := e.stage(p, m), e.stage(p, m)
	e.publish(one)
	_, err := tryPublish(e.s, two)
	wantErr(t, err, ErrStateConflict)
	if e.published(p.ID) != one.ID || e.state(two.ID) != SnapshotStateStaged || e.documents(one.ID) != "2" {
		t.Fatalf("after conflict: %s %s", e.published(p.ID), e.state(two.ID))
	}
	// Still stale after the newer publication is withdrawn.
	late := e.stage(p, m)
	e.publish(late)
	_, err = tryPublish(e.s, two)
	wantErr(t, err, ErrStateConflict)
}

func TestPGSnapshotStoredBytesMustMatch(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	forged := "sha256:" + strings.Repeat("a", 64)
	for _, c := range []struct {
		name   string
		tamper func(id string)
		// expected is the digest the signer sends; empty means the shown one.
		expected string
	}{
		{name: "content byte", tamper: func(id string) {
			e.exec(`UPDATE collab_snapshot_documents SET content = convert_to('alphA' || chr(10), 'UTF8') WHERE snapshot_id = $1 AND path = 'docs/a.md'`, id)
		}},
		{name: "size", tamper: func(id string) {
			e.exec(`UPDATE collab_snapshot_documents SET size = size + 1 WHERE snapshot_id = $1 AND path = 'docs/a.md'`, id)
		}},
		{name: "lines", tamper: func(id string) {
			e.exec(`UPDATE collab_snapshot_documents SET lines = lines + 1 WHERE snapshot_id = $1 AND path = 'docs/a.md'`, id)
		}},
		{name: "content with its digest", tamper: func(id string) {
			e.exec(`UPDATE collab_snapshot_documents SET content = convert_to('omega' || chr(10), 'UTF8'), content_sha256 = $2
				WHERE snapshot_id = $1 AND path = 'docs/a.md'`, id, ContentSHA256([]byte("omega\n")))
		}},
		{name: "path", tamper: func(id string) {
			e.exec(`UPDATE collab_snapshot_documents SET path = 'docs/c.md' WHERE snapshot_id = $1 AND path = 'docs/a.md'`, id)
		}},
		{name: "missing document", tamper: func(id string) {
			e.exec(`DELETE FROM collab_snapshot_documents WHERE snapshot_id = $1 AND path = 'docs/a.md'`, id)
		}},
		{name: "no documents", tamper: func(id string) { e.exec(`DELETE FROM collab_snapshot_documents WHERE snapshot_id = $1`, id) }},
		{name: "audience", tamper: func(id string) {
			e.exec(`UPDATE collab_snapshots SET audience = audience || jsonb_build_array(jsonb_build_object('principal_id', $2::text, 'invitation_id', 'x'))
				WHERE id = $1`, id, e.prn())
		}},
		{name: "salt", tamper: func(id string) {
			e.exec(`UPDATE collab_snapshots SET salt = 'not a salt' WHERE id = $1`, id)
		}},
		{name: "retention", tamper: func(id string) { e.exec(`UPDATE collab_snapshots SET retain_days = 30 WHERE id = $1`, id) }},
		{name: "stored digest", tamper: func(id string) {
			e.exec(`UPDATE collab_snapshots SET manifest_digest = $2 WHERE id = $1`, id, forged)
		}, expected: forged},
		{name: "wrong expected digest", tamper: func(string) {}, expected: forged},
		{name: "empty expected digest", tamper: func(string) {}, expected: "none"},
	} {
		for _, publishedFirst := range []bool{false, true} {
			snap := e.stage(p, m)
			if publishedFirst {
				e.publish(snap)
			}
			c.tamper(snap.ID)
			expected := c.expected
			switch expected {
			case "":
				expected = snap.ManifestDigest
			case "none":
				expected = ""
			}
			before := e.published(p.ID)
			state := e.state(snap.ID)
			got, err := e.s.PublishSnapshot(ctx, snap.ID, e.owner, expected)
			if !errors.Is(err, ErrDigestMismatch) || !isZeroSnapshot(got) {
				t.Fatalf("%s (published %v): %+v %v", c.name, publishedFirst, got, err)
			}
			if e.published(p.ID) != before || e.state(snap.ID) != state {
				t.Fatalf("%s: something changed", c.name)
			}
			if c.expected == "" || c.expected == forged && c.name == "stored digest" {
				preview, err := e.s.GetSnapshotPreviewFor(ctx, snap.ID, e.owner)
				if !errors.Is(err, ErrDigestMismatch) || preview.Contents != nil || preview.Snapshot.ID != "" {
					t.Fatalf("%s: preview %+v %v", c.name, preview, err)
				}
			}
			if _, err := e.s.UnshareProject(ctx, p.ID, e.owner); err != nil {
				t.Fatal(err)
			}
		}
		e.advance(25 * time.Hour) // the daily stage limit
	}

	// A consistent rewrite of the whole record still differs from what the
	// owner was shown.
	snap := e.stage(p, m)
	preview, err := e.s.GetSnapshotPreviewFor(ctx, snap.ID, e.owner)
	if err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE collab_snapshot_documents SET content = convert_to('omega' || chr(10), 'UTF8'), content_sha256 = $2
		WHERE snapshot_id = $1 AND path = 'docs/a.md'`, snap.ID, ContentSHA256([]byte("omega\n")))
	sources := slices.Clone(preview.Snapshot.Sources)
	sources[0].ContentSHA256 = ContentSHA256([]byte("omega\n"))
	rewritten, err := ManifestDigest(ManifestInput{ProjectID: p.ID, Salt: snap.Owner.Salt, RetainDays: 7,
		BaseVersion: snap.Owner.BaseVersion, Audience: snap.Owner.Audience, Documents: sources})
	if err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE collab_snapshots SET manifest_digest = $2 WHERE id = $1`, snap.ID, rewritten)
	_, err = tryPublish(e.s, snap)
	wantErr(t, err, ErrDigestMismatch)
	if e.published(p.ID) != "" {
		t.Fatal("published a rewritten stage")
	}
}

func TestPGSnapshotRecordBinding(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	snap := e.stage(p, m)
	calls := map[string]func(id, signer string) error{
		"preview": func(id, signer string) error { _, err := e.s.GetSnapshotPreviewFor(ctx, id, signer); return err },
		"publish": func(id, signer string) error {
			_, err := e.s.PublishSnapshot(ctx, id, signer, snap.ManifestDigest)
			return err
		},
		"discard": func(id, signer string) error { _, err := e.s.DiscardSnapshot(ctx, id, signer); return err },
	}
	// The project row is held: a caller not bound to the record is refused
	// without touching it.
	tx := e.lockRow(p.ID)
	for name, call := range calls {
		for _, signer := range []string{m, e.prn()} {
			if err := call(snap.ID, signer); !errors.Is(err, ErrWrongSigner) {
				t.Fatalf("%s as %s: %v", name, signer, err)
			}
		}
		for _, id := range []string{"csn_00000000000000000000000000", "csn_bad", ""} {
			if err := call(id, e.owner); !errors.Is(err, ErrNotFound) || errors.Is(err, ErrWrongSigner) {
				t.Fatalf("%s of %q: %v", name, id, err)
			}
		}
		if err := call(snap.ID, "bad"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s by a malformed signer: %v", name, err)
		}
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if e.state(snap.ID) != SnapshotStateStaged || e.documents(snap.ID) != "2" {
		t.Fatal("an unbound caller changed the stage")
	}
}

func TestPGSnapshotPublishNeedsLiveAuthority(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	published := e.stage(p, m)
	e.publish(published)
	snap := e.stage(p, m)
	unchanged := func() {
		t.Helper()
		if e.published(p.ID) != published.ID || e.state(snap.ID) != SnapshotStateStaged || e.documents(published.ID) != "2" {
			t.Fatalf("changed: %s %s", e.published(p.ID), e.state(snap.ID))
		}
	}

	e.roles.set([][]string{{"developer"}}, nil)
	for _, s := range []Snapshot{snap, published} {
		got, err := tryPublish(e.s, s)
		wantDenied(t, err, ReasonOwnerRoleLost)
		if !isZeroSnapshot(got) {
			t.Fatalf("released: %+v", got)
		}
	}
	// Looking needs no role.
	if preview, err := e.s.GetSnapshotPreviewFor(ctx, snap.ID, e.owner); err != nil || len(preview.Contents) != 2 {
		t.Fatalf("preview without role: %v", err)
	}
	e.roles.set(nil, errors.New("gitops down"))
	_, err := tryPublish(e.s, snap)
	wantErr(t, err, ErrOwnerRoleUnavailable)
	unchanged()
	e.roles.set([][]string{{"owner"}}, nil)

	// Expiry of the stage, to the microsecond.
	e.advance(SnapshotStageTTL)
	_, err = tryPublish(e.s, snap)
	wantErr(t, err, ErrExpired)
	unchanged()
	preview, err := e.s.GetSnapshotPreviewFor(ctx, snap.ID, e.owner)
	if err != nil || preview.Snapshot.EffectiveState != StateExpired || preview.Snapshot.State != SnapshotStateStaged ||
		preview.Contents != nil || preview.Snapshot.Sources != nil {
		t.Fatalf("expired preview: %+v %v", preview, err)
	}
	e.advance(-time.Microsecond)
	fresh := e.publish(snap)
	if fresh.Version != 2 {
		t.Fatalf("just before expiry: %+v", fresh)
	}

	// A publication past its retention does not replay.
	e.advance(7*24*time.Hour - time.Microsecond)
	if got := e.publish(snap); !got.Replayed {
		t.Fatalf("replay before retention ends: %+v", got)
	}
	e.advance(time.Microsecond)
	_, err = tryPublish(e.s, snap)
	wantErr(t, err, ErrStateConflict)
	preview, err = e.s.GetSnapshotPreviewFor(ctx, snap.ID, e.owner)
	if err != nil || preview.Snapshot.EffectiveState != StateExpired || preview.Contents != nil {
		t.Fatalf("retired preview: %+v %v", preview, err)
	}

	last := e.stage(p, m)
	if _, err := e.s.ArchiveProject(ctx, p.ID, e.owner); err != nil {
		t.Fatal(err)
	}
	_, err = tryPublish(e.s, last)
	wantErr(t, err, ErrArchived)
	preview, err = e.s.GetSnapshotPreviewFor(ctx, last.ID, e.owner)
	if err != nil || !preview.Project.Archived || preview.Contents != nil || preview.Snapshot.Sources != nil {
		t.Fatalf("archived preview: %+v %v", preview, err)
	}
}

func TestPGSnapshotAudienceInstance(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	kept, leaver := e.member(p), e.member(p)
	first := e.publish(e.stage(p, kept))
	snap := e.stage(p, kept, leaver)
	if _, err := e.s.RemoveMember(ctx, p.ID, leaver, e.owner); err != nil {
		t.Fatal(err)
	}
	_, err := tryPublish(e.s, snap)
	wantErr(t, err, ErrNotMember)
	// A rejoin is a new membership: the stage does not name it.
	e.join(p, leaver)
	_, err = tryPublish(e.s, snap)
	wantErr(t, err, ErrNotMember)
	if e.published(p.ID) != first.ID || e.documents(first.ID) != "2" || e.state(snap.ID) != SnapshotStateStaged {
		t.Fatalf("changed: %s", e.published(p.ID))
	}
	// A new stage records the new membership.
	if got := e.publish(e.stage(p, kept, leaver)); got.Version != 2 {
		t.Fatalf("version %d", got.Version)
	}
}

func TestPGSnapshotStageAuthorityAndAudience(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	removed := e.member(p)
	if _, err := e.s.RemoveMember(ctx, p.ID, removed, e.owner); err != nil {
		t.Fatal(err)
	}
	other := e.project(e.owner)
	elsewhere := e.member(other)
	stranger := e.prn()
	secret := "password = \"hunter2hunter2\""
	try := func(edit func(*StageInput)) error {
		t.Helper()
		in := stageInput(p, m)
		// Prohibited content never outranks a refusal of authority.
		in.Documents[0].Content = secret
		edit(&in)
		got, err := e.s.StageSnapshot(ctx, in)
		if err == nil || !isZeroSnapshot(got) {
			t.Fatalf("staged: %+v %v", got, err)
		}
		return err
	}
	wantErr(t, try(func(in *StageInput) { in.Actor = m }), ErrNotOwner)
	for _, actor := range []string{stranger, removed, elsewhere} {
		wantErr(t, try(func(in *StageInput) { in.Actor = actor }), ErrNotFound)
	}
	wantErr(t, try(func(in *StageInput) { in.ProjectID = "cprj_00000000000000000000000000" }), ErrNotFound)
	for _, audience := range [][]string{{removed}, {stranger}, {elsewhere}, {e.owner}, {m, stranger}} {
		wantErr(t, try(func(in *StageInput) { in.Audience = audience }), ErrNotMember)
	}
	wantErr(t, try(func(in *StageInput) { in.Audience = nil }), ErrInvalid)
	wantErr(t, try(func(in *StageInput) { in.RetainDays = 31 }), ErrInvalid)
	wantErr(t, try(func(in *StageInput) { in.RetainDays = -1 }), ErrInvalid)
	e.roles.set([][]string{{"developer"}}, nil)
	wantDenied(t, try(func(*StageInput) {}), ReasonOwnerRoleLost)
	e.roles.set(nil, errors.New("gitops down"))
	wantErr(t, try(func(*StageInput) {}), ErrOwnerRoleUnavailable)
	e.roles.set([][]string{{"owner"}}, nil)

	err := try(func(*StageInput) {})
	var ce *ContentError
	if !errors.As(err, &ce) || !errors.Is(err, ErrProhibitedContent) || ce.Index != 0 || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("content: %v", err)
	}
	wantErr(t, try(func(in *StageInput) { in.Documents[0] = testDoc("../etc/passwd", "x") }), ErrUnsafePath)
	// The index is that of the input, not of the stored order.
	err = try(func(in *StageInput) {
		in.Documents = []SourceInput{testDoc("z.md", "fine"), testDoc("a.md", secret)}
	})
	if !errors.As(err, &ce) || ce.Index != 1 {
		t.Fatalf("index: %v", err)
	}
	if e.snapshotRows(p.ID) != "0" || e.allDocuments(p.ID) != "0" || e.events(p.ID) != "" {
		t.Fatal("a refused stage stored something")
	}
	if _, err := e.s.ArchiveProject(ctx, p.ID, e.owner); err != nil {
		t.Fatal(err)
	}
	wantErr(t, try(func(*StageInput) {}), ErrArchived)
}

func TestPGSnapshotStageIdempotency(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	a, b := e.member(p), e.member(p)
	in := stageInput(p, a, b)
	first, err := e.s.StageSnapshot(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	events := e.eventCount(p.ID)
	replay := func(in StageInput) Snapshot {
		t.Helper()
		got, err := e.s.StageSnapshot(ctx, in)
		if err != nil || !got.Replayed || got.ID != first.ID || got.ManifestDigest != first.ManifestDigest || got.Owner == nil {
			t.Fatalf("replay: %+v %v", got, err)
		}
		return got
	}
	if got := replay(in); !slices.Equal(got.Sources, first.Sources) || got.Owner.Salt != first.Owner.Salt {
		t.Fatalf("replayed record differs: %+v", got)
	}
	reordered := in
	reordered.Audience = []string{b, a}
	replay(reordered)
	if e.snapshotRows(p.ID) != "1" || e.eventCount(p.ID) != events {
		t.Fatal("a replay wrote")
	}
	// The same audience in another project of the owner.
	other := e.project(e.owner)
	e.join(other, a)
	e.join(other, b)
	for name, edit := range map[string]func(*StageInput){
		"audience":       func(x *StageInput) { x.Audience = []string{a} },
		"retention":      func(x *StageInput) { x.RetainDays = 8 },
		"document order": func(x *StageInput) { x.Documents = []SourceInput{x.Documents[1], x.Documents[0]} },
		"content":        func(x *StageInput) { x.Documents[0].Content = "gamma" },
		"path":           func(x *StageInput) { x.Documents[0].Path = "docs/z.md" },
		"section":        func(x *StageInput) { x.Documents[0].Section = "s" },
		"revision":       func(x *StageInput) { x.Documents[0].Revision = "r" },
		"kind":           func(x *StageInput) { x.Documents[0].Kind = SourceKindSummary },
		"classification": func(x *StageInput) { x.Documents[0].Classification = ClassificationPublic },
		"project":        func(x *StageInput) { x.ProjectID = other.ID },
	} {
		x := in
		x.Documents, x.Audience = slices.Clone(in.Documents), slices.Clone(in.Audience)
		edit(&x)
		if got, err := e.s.StageSnapshot(ctx, x); !errors.Is(err, ErrIdempotencyConflict) || !isZeroSnapshot(got) {
			t.Fatalf("%s: %+v %v", name, got, err)
		}
	}
	// A replay releases the record, so it needs everything a stage needs.
	e.roles.set([][]string{{"developer"}}, nil)
	got, err := e.s.StageSnapshot(ctx, in)
	wantDenied(t, err, ReasonOwnerRoleLost)
	if !isZeroSnapshot(got) {
		t.Fatalf("released: %+v", got)
	}
	e.roles.set([][]string{{"owner"}}, nil)
	// The current state, whatever it became.
	e.publish(first)
	if got := replay(in); got.State != SnapshotStatePublished || got.Version != 1 || len(got.Sources) != 2 {
		t.Fatalf("after publish: %+v", got)
	}
	e.publish(e.stage(p, a))
	if got := replay(in); got.State != SnapshotStateSuperseded || len(got.Sources) != 0 {
		t.Fatalf("after supersede: %+v", got)
	}
}

func TestPGSnapshotCrossProjectKeyRaceIsConflict(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	q := e.project(e.owner)
	qm := e.member(q)
	first := e.peer()
	entered, release := holdAt(t, first, fencePointBeforeCommit)
	inP, inQ := stageInput(p, m), stageInput(q, qm)
	inQ.IdempotencyKey = inP.IdempotencyKey
	done, second := make(chan error, 1), make(chan error, 1)
	go func() { _, err := first.StageSnapshot(ctx, inP); done <- err }()
	await(t, entered, done)
	go func() { _, err := e.s.StageSnapshot(ctx, inQ); second <- err }()
	e.waitForLockWaiter()
	release()
	if err := recv(t, done); err != nil {
		t.Fatal(err)
	}
	wantErr(t, recv(t, second), ErrIdempotencyConflict)
	if e.snapshotRows(q.ID) != "0" {
		t.Fatal("the loser stored a stage")
	}
}

// holdAt keeps the first fence of s that reaches point there until release.
func holdAt(t *testing.T, s *Store, point string) (<-chan struct{}, func()) {
	t.Helper()
	entered, gate := make(chan struct{}), make(chan struct{})
	var first, open sync.Once
	release := func() { open.Do(func() { close(gate) }) }
	s.fenceHook = func(p string) {
		if p != point {
			return
		}
		held := false
		first.Do(func() { held = true })
		if held {
			close(entered)
			<-gate
		}
	}
	t.Cleanup(release)
	return entered, release
}

func await(t *testing.T, entered <-chan struct{}, done <-chan error) {
	t.Helper()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("did not reach the hold: %v", err)
	case <-time.After(15 * time.Second):
		t.Fatal("did not reach the hold")
	}
}

func TestPGSnapshotLimits(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	var members []string
	for range MaxSnapshotAudience {
		members = append(members, e.member(p))
	}
	m := members[0]
	docs := func(n, size int) []SourceInput {
		out := make([]SourceInput, n)
		for i := range out {
			out[i] = testDoc(fmt.Sprintf("d/%02d", i), strings.Repeat("x", size))
		}
		return out
	}
	stage := func(edit func(*StageInput)) (Snapshot, error) {
		in := stageInput(p, m)
		edit(&in)
		return e.s.StageSnapshot(ctx, in)
	}
	refused := func(want error, edit func(*StageInput)) {
		t.Helper()
		_, err := stage(edit)
		wantErr(t, err, want)
	}
	refused(ErrInvalid, func(in *StageInput) { in.Documents = docs(MaxDocumentsPerSnapshot+1, 1) })
	refused(ErrContentTooLarge, func(in *StageInput) { in.Documents = docs(1, MaxDocumentBytes+1) })
	refused(ErrContentTooLarge, func(in *StageInput) {
		in.Documents = append(docs(4, MaxDocumentBytes), testDoc("one-more", "x"))
	})
	refused(ErrInvalid, func(in *StageInput) { in.Audience = append(slices.Clone(members), e.prn()) })
	if e.snapshotRows(p.ID) != "0" {
		t.Fatal("a refused stage was stored")
	}
	// At the limits: 20 documents, 262144 bytes, 10 principals.
	full, err := stage(func(in *StageInput) {
		in.Audience, in.Documents = members, docs(MaxDocumentsPerSnapshot, MaxSnapshotBytes/MaxDocumentsPerSnapshot)
		in.Documents[0].Content += strings.Repeat("x", MaxSnapshotBytes%MaxDocumentsPerSnapshot)
	})
	if err != nil || len(full.Sources) != 20 || full.AudienceCount != 10 {
		t.Fatalf("at the limits: %v", err)
	}
	if got := e.scalar(`SELECT total_bytes || ' ' || document_count FROM collab_snapshots WHERE id = $1`, full.ID); got != "262144 20" {
		t.Fatalf("counts: %s", got)
	}
	if got, err := e.s.GetSnapshotPreviewFor(ctx, full.ID, e.owner); err != nil || len(got.Contents) != 20 {
		t.Fatalf("preview at the limits: %v", err)
	}
	big, err := stage(func(in *StageInput) { in.Documents = docs(4, MaxDocumentBytes) })
	if err != nil {
		t.Fatal(err)
	}
	if got := e.publish(big); got.Version != 1 {
		t.Fatal("publish at the byte limit")
	}

	// Three live stages: the publication does not count.
	e.stage(p, m)
	third := e.stage(p, m)
	refused(ErrLimitSnapshots, func(*StageInput) {})
	// The limit ranks before content.
	refused(ErrLimitSnapshots, func(in *StageInput) { in.Documents[0].Content = "\x00" })
	if _, err := e.s.DiscardSnapshot(ctx, third.ID, e.owner); err != nil {
		t.Fatal(err)
	}
	e.stage(p, m)
	refused(ErrLimitSnapshots, func(*StageInput) {})
	// Expired stages are not live.
	e.advance(SnapshotStageTTL)
	// Everything staged so far is exactly 24h old, so none counts for the day.
	for i := range MaxStagesPerDay {
		s := e.stage(p, m)
		if _, err := e.s.DiscardSnapshot(ctx, s.ID, e.owner); err != nil {
			t.Fatalf("discard %d: %v", i, err)
		}
	}
	refused(ErrLimitSnapshots, func(*StageInput) {})
	// Another project of the owner has its own counts.
	q := e.project(e.owner)
	e.stage(q, e.member(q))
	e.advance(24*time.Hour - time.Microsecond)
	refused(ErrLimitSnapshots, func(*StageInput) {})
	e.advance(time.Microsecond)
	e.stage(p, m)
}

func TestPGSnapshotDiscard(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	published := e.publish(e.stage(p, m))
	snap, old := e.stage(p, m), e.stage(p, m)
	calls := watchEnded(t, nil)
	// A de-escalation: no role, an archived project, an expired stage.
	e.roles.set(nil, errors.New("gitops down"))
	got, err := e.s.DiscardSnapshot(ctx, snap.ID, e.owner)
	if err != nil || got.State != SnapshotStateDiscarded || got.EffectiveState != SnapshotStateDiscarded || got.Replayed ||
		got.EndedAt == nil || got.Sources != nil || e.documents(snap.ID) != "0" || e.published(p.ID) != published.ID {
		t.Fatalf("discard: %+v %v", got, err)
	}
	events := e.eventCount(p.ID)
	again, err := e.s.DiscardSnapshot(ctx, snap.ID, e.owner)
	if err != nil || !again.Replayed || !again.EndedAt.Equal(*got.EndedAt) || e.eventCount(p.ID) != events {
		t.Fatalf("replay: %+v %v", again, err)
	}
	_, err = e.s.DiscardSnapshot(ctx, published.ID, e.owner)
	wantErr(t, err, ErrStateConflict)
	if e.published(p.ID) != published.ID || e.documents(published.ID) != "2" {
		t.Fatal("discard touched the publication")
	}
	e.advance(2 * SnapshotStageTTL)
	if _, err := e.s.ArchiveProject(ctx, p.ID, e.owner); err != nil {
		t.Fatal(err)
	}
	if got, err := e.s.DiscardSnapshot(ctx, old.ID, e.owner); err != nil || got.State != SnapshotStateDiscarded || e.documents(old.ID) != "0" {
		t.Fatalf("discard of an expired stage of an archived project: %+v %v", got, err)
	}
	if len(calls()) != 0 {
		t.Fatalf("discarding a stage ends no publication: %+v", calls())
	}
	e.roles.set([][]string{{"owner"}}, nil)
	_, err = tryPublish(e.s, snap)
	wantErr(t, err, ErrArchived)
}

func TestPGSnapshotUnshare(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	q := e.project(e.owner)
	elsewhere := e.publish(e.stage(q, e.member(q)))
	published := e.publish(e.stage(p, m))
	stages := []Snapshot{e.stage(p, m), e.stage(p, m), e.stage(p, m)}
	calls := watchEnded(t, nil)
	revision := e.revision(p.ID)

	_, err := e.s.UnshareProject(ctx, p.ID, m)
	wantErr(t, err, ErrNotOwner)
	_, err = e.s.UnshareProject(ctx, p.ID, e.prn())
	wantErr(t, err, ErrNotFound)
	_, err = e.s.UnshareProject(ctx, "cprj_00000000000000000000000000", e.owner)
	wantErr(t, err, ErrNotFound)
	_, err = e.s.UnshareProject(ctx, "bad", e.owner)
	wantErr(t, err, ErrInvalid)
	if e.allDocuments(p.ID) != "8" {
		t.Fatalf("a refused unshare deleted: %s", e.allDocuments(p.ID))
	}

	e.roles.set(nil, errors.New("gitops down"))
	got, err := e.s.UnshareProject(ctx, p.ID, e.owner)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{stages[0].ID, stages[1].ID, stages[2].ID}
	slices.Sort(want)
	if got.ProjectID != p.ID || !slices.Equal(got.Unshared, []string{published.ID}) || !slices.Equal(got.Discarded, want) {
		t.Fatalf("result: %+v", got)
	}
	if e.allDocuments(p.ID) != "0" || e.published(p.ID) != "" || e.state(published.ID) != SnapshotStateUnshared || !e.ended(published.ID) {
		t.Fatalf("after unshare: %s %s", e.allDocuments(p.ID), e.state(published.ID))
	}
	for _, s := range stages {
		if e.state(s.ID) != SnapshotStateDiscarded || !e.ended(s.ID) {
			t.Fatalf("stage: %s", e.state(s.ID))
		}
	}
	if wantCalls := []endedCall{{SnapshotID: published.ID, StateInTx: "unshared ended", DocumentsInTx: "0"}}; !slices.Equal(calls(), wantCalls) {
		t.Fatalf("snapshotEnded: %+v", calls())
	}
	if e.published(q.ID) != elsewhere.ID || e.documents(elsewhere.ID) != "2" {
		t.Fatal("unshare reached another project")
	}
	if e.revision(p.ID) != revision {
		t.Fatal("unshare bumped the revision")
	}
	events := e.eventCount(p.ID)
	again, err := e.s.UnshareProject(ctx, p.ID, e.owner)
	if err != nil || again.ProjectID != p.ID || again.Unshared != nil || again.Discarded != nil || e.eventCount(p.ID) != events {
		t.Fatalf("repeat: %+v %v", again, err)
	}
	e.roles.set([][]string{{"owner"}}, nil)
	for _, s := range append(stages, published) {
		_, err := tryPublish(e.s, s)
		wantErr(t, err, ErrStateConflict)
	}
	last := e.publish(e.stage(p, m))
	if _, err := e.s.ArchiveProject(ctx, p.ID, e.owner); err != nil {
		t.Fatal(err)
	}
	got, err = e.s.UnshareProject(ctx, p.ID, e.owner)
	if err != nil || !slices.Equal(got.Unshared, []string{last.ID}) || e.documents(last.ID) != "0" {
		t.Fatalf("unshare of an archived project: %+v %v", got, err)
	}
}

func TestPGSnapshotEndedRunsInTheEndingTransaction(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	published := e.publish(e.stage(p, m))
	next := e.stage(p, m)
	boom := errors.New("pinned rows could not be ended")
	calls := watchEnded(t, boom)
	unchanged := func(what string, state string) {
		t.Helper()
		if e.state(published.ID) != state || e.ended(published.ID) || e.documents(published.ID) != "2" ||
			e.state(next.ID) != SnapshotStateStaged || e.documents(next.ID) != "2" {
			t.Fatalf("%s: a failed hook left changes: %s %s", what, e.state(published.ID), e.state(next.ID))
		}
	}
	events := e.eventCount(p.ID)
	got, err := tryPublish(e.s, next)
	wantErr(t, err, boom)
	if !isZeroSnapshot(got) {
		t.Fatalf("released: %+v", got)
	}
	unchanged("supersede", SnapshotStatePublished)
	res, err := e.s.UnshareProject(ctx, p.ID, e.owner)
	wantErr(t, err, boom)
	if res.Unshared != nil || res.Discarded != nil || res.ProjectID != "" {
		t.Fatalf("result of a failed unshare: %+v", res)
	}
	unchanged("unshare", SnapshotStatePublished)
	e.advance(8 * 24 * time.Hour)
	e.exec(`UPDATE collab_snapshots SET stage_expires_at = $2 WHERE id = $1`, next.ID, e.clock().Add(time.Hour))
	n, err := e.s.PurgeSnapshotContent(ctx)
	wantErr(t, err, boom)
	if n != 0 {
		t.Fatalf("counted a failed purge: %d", n)
	}
	unchanged("purge", SnapshotStatePublished)
	if len(calls()) != 3 || e.eventCount(p.ID) != events {
		t.Fatalf("calls %+v", calls())
	}
}

func TestPGSnapshotPublishUnshareRace(t *testing.T) {
	for _, publishFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("publish first %v", publishFirst), func(t *testing.T) {
			e := newSnapEnv(t)
			ctx := context.Background()
			p, m := e.setup()
			old := e.publish(e.stage(p, m))
			snap := e.stage(p, m)
			first := e.peer()
			entered, release := holdAt(t, first, fencePointBeforeCommit)
			publishDone, unshareDone := make(chan error, 1), make(chan error, 1)
			var result UnshareResult
			publish := func(s *Store) { _, err := tryPublish(s, snap); publishDone <- err }
			unshare := func(s *Store) {
				var err error
				result, err = s.UnshareProject(ctx, p.ID, e.owner)
				unshareDone <- err
			}
			if publishFirst {
				go publish(first)
				await(t, entered, publishDone)
				go unshare(e.s)
			} else {
				go unshare(first)
				await(t, entered, unshareDone)
				go publish(e.s)
			}
			e.waitForLockWaiter()
			release()
			publishErr, unshareErr := recv(t, publishDone), recv(t, unshareDone)
			if unshareErr != nil {
				t.Fatal(unshareErr)
			}
			if publishFirst {
				if publishErr != nil || !slices.Equal(result.Unshared, []string{snap.ID}) {
					t.Fatalf("publish %v, result %+v", publishErr, result)
				}
			} else {
				wantErr(t, publishErr, ErrStateConflict)
				if !slices.Equal(result.Unshared, []string{old.ID}) || !slices.Equal(result.Discarded, []string{snap.ID}) {
					t.Fatalf("result %+v", result)
				}
			}
			if e.published(p.ID) != "" || e.allDocuments(p.ID) != "0" ||
				e.scalar(`SELECT count(*) FROM collab_snapshots WHERE project_id = $1 AND state IN ('staged','published')`, p.ID) != "0" {
				t.Fatal("something is still published or publishable")
			}
		})
	}
}

func TestPGSnapshotConcurrentPublish(t *testing.T) {
	for _, same := range []bool{false, true} {
		t.Run(fmt.Sprintf("same stage %v", same), func(t *testing.T) {
			e := newSnapEnv(t)
			p, m := e.setup()
			one := e.stage(p, m)
			two := one
			if !same {
				two = e.stage(p, m)
			}
			first := e.peer()
			entered, release := holdAt(t, first, fencePointBeforeCommit)
			done, other := make(chan error, 1), make(chan error, 1)
			var replayed bool
			go func() { _, err := tryPublish(first, one); done <- err }()
			await(t, entered, done)
			go func() {
				got, err := tryPublish(e.s, two)
				replayed = got.Replayed
				other <- err
			}()
			e.waitForLockWaiter()
			release()
			if err := recv(t, done); err != nil {
				t.Fatal(err)
			}
			err := recv(t, other)
			if same {
				if err != nil || !replayed {
					t.Fatalf("second signature: %v %v", replayed, err)
				}
			} else {
				wantErr(t, err, ErrStateConflict)
			}
			if e.published(p.ID) != one.ID || e.scalar(`SELECT MAX(version) FROM collab_snapshots WHERE project_id = $1`, p.ID) != "1" {
				t.Fatalf("published: %s", e.published(p.ID))
			}
		})
	}
}

// Publication decides everything after the lock: what changed while it waited
// counts.
func TestPGSnapshotPublishDecidesAfterTheLock(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(e *snapEnv, tx pgx.Tx, p Project, member string)
		want   error
	}{
		{"member removed", func(e *snapEnv, tx pgx.Tx, p Project, member string) {
			if _, err := tx.Exec(context.Background(), `UPDATE collab_memberships SET state = 'removed'
				WHERE project_id = $1 AND principal_id = $2`, p.ID, member); err != nil {
				e.t.Fatal(err)
			}
		}, ErrNotMember},
		{"project archived", func(e *snapEnv, tx pgx.Tx, p Project, _ string) {
			if _, err := tx.Exec(context.Background(), `UPDATE collab_projects SET archived_at = now() WHERE id = $1`, p.ID); err != nil {
				e.t.Fatal(err)
			}
		}, ErrArchived},
		{"stage expired", func(e *snapEnv, _ pgx.Tx, _ Project, _ string) { e.advance(SnapshotStageTTL) }, ErrExpired},
		{"owner role lost", func(e *snapEnv, _ pgx.Tx, _ Project, _ string) { e.roles.set([][]string{{"developer"}}, nil) }, ErrAccessDenied},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newSnapEnv(t)
			p, m := e.setup()
			snap := e.stage(p, m)
			tx := e.lockRow(p.ID)
			done := make(chan error, 1)
			go func() { _, err := tryPublish(e.s, snap); done <- err }()
			e.waitForLockWaiter()
			c.change(e, tx, p, m)
			if err := tx.Commit(context.Background()); err != nil {
				t.Fatal(err)
			}
			wantErr(t, recv(t, done), c.want)
			if e.published(p.ID) != "" {
				t.Fatal("published")
			}
		})
	}
}

// Releases and new state wait briefly and give up; what only takes content
// away waits as long as the call may.
func TestPGSnapshotFenceClasses(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	snap := e.stage(p, m)
	tx := e.lockRow(p.ID)
	_, err := e.s.StageSnapshot(ctx, stageInput(p, m))
	wantErr(t, err, ErrBusy)
	_, err = tryPublish(e.s, snap)
	wantErr(t, err, ErrBusy)
	_, err = e.s.GetSnapshotPreviewFor(ctx, snap.ID, e.owner)
	wantErr(t, err, ErrBusy)
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	for name, call := range map[string]func() error{
		"discard": func() error { _, err := e.s.DiscardSnapshot(ctx, snap.ID, e.owner); return err },
		"unshare": func() error { _, err := e.s.UnshareProject(ctx, p.ID, e.owner); return err },
	} {
		tx := e.lockRow(p.ID)
		done := make(chan error, 1)
		go func() { done <- call() }()
		e.waitForLockWaiter()
		select {
		case err := <-done:
			t.Fatalf("%s did not wait: %v", name, err)
		case <-time.After(2 * time.Second):
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if err := recv(t, done); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// refuseCommits makes every transaction that appends an event fail at commit.
func (e *snapEnv) refuseCommits() {
	e.t.Helper()
	e.exec(`CREATE FUNCTION ` + e.schema + `.refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused at commit'; END $$`)
	e.exec(`CREATE CONSTRAINT TRIGGER refuse_commit AFTER INSERT ON collab_events
		DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION ` + e.schema + `.refuse()`)
}

// A commit that fails releases nothing and leaves nothing published.
func TestPGSnapshotCommitFailureReleasesNothing(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	snap := e.stage(p, m)
	e.refuseCommits()
	got, err := tryPublish(e.s, snap)
	if err == nil || !strings.Contains(err.Error(), "commit") || !isZeroSnapshot(got) {
		t.Fatalf("publish: %+v %v", got, err)
	}
	got, err = e.s.StageSnapshot(ctx, stageInput(p, m))
	if err == nil || !isZeroSnapshot(got) {
		t.Fatalf("stage: %+v %v", got, err)
	}
	discarded, err := e.s.DiscardSnapshot(ctx, snap.ID, e.owner)
	if err == nil || !isZeroSnapshot(discarded) {
		t.Fatalf("discard: %+v %v", discarded, err)
	}
	res, err := e.s.UnshareProject(ctx, p.ID, e.owner)
	if err == nil || res.Discarded != nil {
		t.Fatalf("unshare: %+v %v", res, err)
	}
	if e.published(p.ID) != "" || e.state(snap.ID) != SnapshotStateStaged || e.documents(snap.ID) != "2" || e.snapshotRows(p.ID) != "1" {
		t.Fatal("a failed commit left changes")
	}
}

// A read that fails is an error, never an empty preview or an empty stage.
func TestPGSnapshotFailedReadsAreErrors(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	in := stageInput(p, m)
	snap, err := e.s.StageSnapshot(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	refused := func(what string, err error) {
		t.Helper()
		if err == nil || errors.Is(err, ErrNotFound) || errors.Is(err, ErrDigestMismatch) || errors.Is(err, ErrNotMember) {
			t.Fatalf("%s: %v", what, err)
		}
	}
	e.exec(`ALTER TABLE collab_snapshot_documents RENAME TO hidden`)
	preview, err := e.s.GetSnapshotPreviewFor(ctx, snap.ID, e.owner)
	refused("preview", err)
	if preview.Snapshot.ID != "" {
		t.Fatalf("released: %+v", preview)
	}
	_, err = tryPublish(e.s, snap)
	refused("publish", err)
	got, err := e.s.StageSnapshot(ctx, in)
	refused("replay", err)
	if !isZeroSnapshot(got) {
		t.Fatalf("released: %+v", got)
	}
	e.exec(`ALTER TABLE hidden RENAME TO collab_snapshot_documents`)

	e.exec(`ALTER TABLE collab_grants RENAME TO hidden_grants`)
	_, err = e.s.GetSnapshotPreviewFor(ctx, snap.ID, e.owner)
	refused("grant states", err)
	e.exec(`ALTER TABLE hidden_grants RENAME TO collab_grants`)

	// A row that cannot be decoded after others were is a failed read too,
	// never a shorter list.
	e.exec(`ALTER TABLE collab_snapshot_documents ALTER COLUMN revision DROP NOT NULL`)
	e.exec(`UPDATE collab_snapshot_documents SET revision = NULL WHERE snapshot_id = $1 AND path = 'docs/b.md'`, snap.ID)
	preview, err = e.s.GetSnapshotPreviewFor(ctx, snap.ID, e.owner)
	refused("partial preview", err)
	if preview.Snapshot.ID != "" {
		t.Fatalf("released: %+v", preview)
	}
	_, err = tryPublish(e.s, snap)
	refused("partial publish", err)
	got, err = e.s.StageSnapshot(ctx, in)
	refused("partial replay", err)
	if !isZeroSnapshot(got) {
		t.Fatalf("released: %+v", got)
	}
	e.exec(`UPDATE collab_snapshot_documents SET revision = '' WHERE revision IS NULL`)
	e.grant(p, m)
	e.exec(`ALTER TABLE collab_grants ALTER COLUMN granted_by DROP NOT NULL`)
	e.exec(`UPDATE collab_grants SET granted_by = NULL WHERE project_id = $1`, p.ID)
	preview, err = e.s.GetSnapshotPreviewFor(ctx, snap.ID, e.owner)
	refused("undecodable grant", err)
	if preview.Snapshot.ID != "" {
		t.Fatalf("released: %+v", preview)
	}

	// Without memberships nobody is "not a member" and nobody "not found".
	e.exec(`ALTER TABLE collab_memberships RENAME TO hidden_members`)
	_, err = tryPublish(e.s, snap)
	refused("publish audience", err)
	fresh := stageInput(p, m)
	_, err = e.s.StageSnapshot(ctx, fresh)
	refused("stage audience", err)
	fresh.Actor = m
	_, err = e.s.StageSnapshot(ctx, fresh)
	refused("stage relation", err)
	_, err = e.s.UnshareProject(ctx, p.ID, m)
	refused("unshare relation", err)
	e.exec(`ALTER TABLE hidden_members RENAME TO collab_memberships`)

	// Without snapshots no record is unknown and no unshare has nothing to do.
	e.exec(`ALTER TABLE collab_snapshots RENAME TO hidden_snapshots`)
	_, err = e.s.GetSnapshotPreviewFor(ctx, snap.ID, e.owner)
	refused("preview lookup", err)
	_, err = e.s.DiscardSnapshot(ctx, snap.ID, e.owner)
	refused("discard lookup", err)
	_, err = e.s.UnshareProject(ctx, p.ID, e.owner)
	refused("unshare list", err)
	e.exec(`ALTER TABLE hidden_snapshots RENAME TO collab_snapshots`)

	e.exec(`UPDATE collab_snapshots SET audience = '{"broken":1}' WHERE id = $1`, snap.ID)
	_, err = tryPublish(e.s, snap)
	refused("audience record", err)
	if e.published(p.ID) != "" || e.state(snap.ID) != SnapshotStateStaged {
		t.Fatal("changed")
	}
}

// A bounded fence that finds no loaded role runs again: results are those of
// one run.
func TestPGSnapshotOwnerRoleLoadedByTheFence(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	roles := &fileRoles{}
	s := e.peer()
	s.roles = roles
	snap, err := s.StageSnapshot(ctx, stageInput(p, m))
	if err != nil || len(snap.Sources) != 2 || e.snapshotRows(p.ID) != "1" || roles.loads.Load() != 1 || roles.live.Load() != 0 {
		t.Fatalf("stage: %v", err)
	}
	roles.loaded.Store(false)
	got, err := tryPublish(s, snap)
	if err != nil || got.Version != 1 || got.Replayed || len(got.Sources) != 2 || roles.loads.Load() != 2 || roles.live.Load() != 0 {
		t.Fatalf("publish: %+v %v", got, err)
	}
}

func TestPGSnapshotNothingSensitiveSurvives(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	sentinels := []string{"SENTINELPATH", "SENTINELSECTION", "SENTINELREVISION", "SENTINELCONTENT"}
	in := stageInput(p, m)
	in.Documents = []SourceInput{{Path: "SENTINELPATH.md", Section: "SENTINELSECTION", Revision: "SENTINELREVISION",
		Kind: SourceKindOriginal, Classification: ClassificationInternal, Content: "SENTINELCONTENT"}}
	var salts []string
	stage := func() Snapshot {
		t.Helper()
		x := in
		x.IdempotencyKey = key()
		s, err := e.s.StageSnapshot(ctx, x)
		if err != nil {
			t.Fatal(err)
		}
		salts = append(salts, s.Owner.Salt)
		return s
	}
	e.publish(stage())
	e.publish(stage()) // supersede
	discard := stage()
	if _, err := e.s.DiscardSnapshot(ctx, discard.ID, e.owner); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.UnshareProject(ctx, p.ID, e.owner); err != nil {
		t.Fatal(err)
	}
	e.publish(stage())
	stage()
	e.advance(31 * 24 * time.Hour)
	if _, err := e.s.PurgeSnapshotContent(ctx); err != nil {
		t.Fatal(err)
	}
	events := e.scalar(`SELECT string_agg(row_to_json(x)::text, ' ') FROM collab_events x WHERE project_id = $1`, p.ID)
	tombstones := e.scalar(`SELECT string_agg(row_to_json(x)::text, ' ') FROM collab_snapshots x WHERE project_id = $1`, p.ID)
	for _, s := range sentinels {
		if strings.Contains(events, s) {
			t.Errorf("events hold %s", s)
		}
		if strings.Contains(tombstones, s) {
			t.Errorf("tombstones hold %s", s)
		}
	}
	for _, salt := range salts {
		if strings.Contains(events, salt) {
			t.Error("events hold a salt")
		}
	}
	if e.allDocuments(p.ID) != "0" || !strings.Contains(events, "snapshot_purged") || !strings.Contains(events, "snapshot_unshared") {
		t.Fatalf("not everything ran: %s", e.allDocuments(p.ID))
	}
}

func TestPGSnapshotPurge(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	purge := func(s *Store, want int64) {
		t.Helper()
		if n, err := s.PurgeSnapshotContent(ctx); err != nil || n != want {
			t.Fatalf("purge: %d %v, want %d", n, err, want)
		}
	}
	p, m := e.setup()
	q := e.project(e.owner)
	qm := e.member(q)
	arch := e.project(e.owner)
	am := e.member(arch)
	published := e.publish(e.stage(p, m)) // retained 7 days
	longIn := stageInput(q, qm)
	longIn.RetainDays = 30
	longStage, err := e.s.StageSnapshot(ctx, longIn)
	if err != nil {
		t.Fatal(err)
	}
	long := e.publish(longStage)
	oldStage := e.stage(p, m)
	archPublished := e.publish(e.stage(arch, am))
	archExpired := e.stage(arch, am)
	e.advance(SnapshotStageTTL - time.Microsecond)
	purge(e.s, 0)
	e.advance(time.Microsecond)
	laterStage := e.stage(q, qm)
	archLive := e.stage(arch, am)
	if _, err := e.s.ArchiveProject(ctx, arch.ID, e.owner); err != nil {
		t.Fatal(err)
	}
	calls := watchEnded(t, nil)
	e.roles.set(nil, errors.New("gitops down")) // the purge needs no role

	// A store built without the feature purges all the same.
	plain := e.store(e.params)
	purge(plain, 4)
	check := func(s Snapshot, state string, gone bool) {
		t.Helper()
		docs := "2"
		if gone {
			docs = "0"
		}
		if e.state(s.ID) != state || e.documents(s.ID) != docs || e.ended(s.ID) != gone {
			t.Fatalf("%s: state %s, documents %s, ended %v", s.ID, e.state(s.ID), e.documents(s.ID), e.ended(s.ID))
		}
	}
	check(oldStage, SnapshotStateStaged, true) // expired: the state stays
	check(archPublished, SnapshotStateUnshared, true)
	check(archExpired, SnapshotStateDiscarded, true)
	check(archLive, SnapshotStateDiscarded, true)
	check(published, SnapshotStatePublished, false)
	check(long, SnapshotStatePublished, false)
	check(laterStage, SnapshotStateStaged, false)
	want := []endedCall{{SnapshotID: archPublished.ID, StateInTx: "unshared ended", DocumentsInTx: "0"}}
	if !slices.Equal(calls(), want) {
		t.Fatalf("snapshotEnded: %+v", calls())
	}
	events := e.eventCount(p.ID) + e.eventCount(arch.ID)
	purge(plain, 0)
	if e.eventCount(p.ID)+e.eventCount(arch.ID) != events {
		t.Fatal("an idle purge wrote events")
	}
	if got := e.scalar(`SELECT string_agg(DISTINCT actor_principal, ',') FROM collab_events WHERE kind = 'snapshot_purged'`); got != purgeActor {
		t.Fatalf("actor: %s", got)
	}

	e.advance(SnapshotStageTTL) // 48h: the later stage expires
	purge(e.s, 1)
	check(laterStage, SnapshotStateStaged, true)
	e.advance(5*24*time.Hour - time.Microsecond)
	purge(e.s, 0)
	e.advance(time.Microsecond) // 7 days: the publication ends
	purge(e.s, 1)
	check(published, SnapshotStatePublished, true)
	check(long, SnapshotStatePublished, false)
	want = append(want, endedCall{SnapshotID: published.ID, StateInTx: "published ended", DocumentsInTx: "0"})
	if !slices.Equal(calls(), want) {
		t.Fatalf("snapshotEnded: %+v", calls())
	}
	purge(e.s, 0)
	// Archiving alone makes content due: nothing of this project has expired.
	if _, err := e.s.ArchiveProject(ctx, q.ID, e.owner); err != nil {
		t.Fatal(err)
	}
	purge(e.s, 1)
	check(long, SnapshotStateUnshared, true)

	// A replica whose clock lags never takes a purged row for live.
	e.roles.set([][]string{{"owner"}}, nil)
	e.advance(-7 * 24 * time.Hour)
	_, err = tryPublish(e.s, oldStage)
	wantErr(t, err, ErrExpired)
	_, err = tryPublish(e.s, published)
	wantErr(t, err, ErrStateConflict)
	preview, err := e.s.GetSnapshotPreviewFor(ctx, published.ID, e.owner)
	if err != nil || preview.Snapshot.EffectiveState != StateExpired || preview.Contents != nil {
		t.Fatalf("lagging preview: %+v %v", preview, err)
	}
	// Nor does a purged stage count as live: three more fit.
	for range MaxLiveStagesPerProject {
		e.stage(p, m)
	}
	e.advance(7 * 24 * time.Hour)

	// A newer publication takes the place of the retired one.
	if got := e.publish(e.stage(p, m)); got.Version != 2 || e.state(published.ID) != SnapshotStateSuperseded {
		t.Fatalf("after a purged publication: %+v", got)
	}
}

// Unshare discards every stage, those the purge has emptied too, and however
// many of them there are it still fits the budget of the call.
func TestPGSnapshotUnshareDiscardsPurgedStages(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	q := e.project(e.owner)
	retired := e.publish(e.stage(q, e.member(q)))
	purged := []Snapshot{e.stage(p, m), e.stage(p, m)}
	e.advance(8 * 24 * time.Hour) // the stages and the publication of q are due
	if n, err := e.s.PurgeSnapshotContent(ctx); err != nil || n != 3 {
		t.Fatalf("purge: %d %v", n, err)
	}
	// Years of expired and purged stages.
	const history = 4000
	e.backlog(purged[0].ID, history)
	endedAt := func(id string) string { return e.scalar(`SELECT ended_at FROM collab_snapshots WHERE id = $1`, id) }
	stamps := []string{endedAt(purged[0].ID), endedAt(purged[1].ID)}
	expired := e.stage(p, m)
	e.advance(SnapshotStageTTL) // expired, but still holding content
	published := e.publish(e.stage(p, m))
	live := e.stage(p, m)
	events := e.eventCount(p.ID)

	s := e.store(e.params, WithSnapshots(), WithTimeout(defaultTimeout))
	got, err := s.UnshareProject(ctx, p.ID, e.owner)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Unshared, []string{published.ID}) || len(got.Discarded) != history+4 {
		t.Fatalf("result: %v, %d discarded", got.Unshared, len(got.Discarded))
	}
	for _, id := range []string{purged[0].ID, purged[1].ID, expired.ID, live.ID} {
		if !slices.Contains(got.Discarded, id) {
			t.Fatalf("not discarded: %s", id)
		}
	}
	if e.allDocuments(p.ID) != "0" || e.eventCount(p.ID) != events+history+5 ||
		e.scalar(`SELECT count(*) FROM collab_snapshots WHERE project_id = $1 AND (state IN ('staged','published') OR ended_at IS NULL)`, p.ID) != "0" {
		t.Fatalf("documents %s, events %d", e.allDocuments(p.ID), e.eventCount(p.ID)-events)
	}
	for i, snap := range purged {
		// The content went when the purge removed it.
		if e.state(snap.ID) != SnapshotStateDiscarded || endedAt(snap.ID) != stamps[i] {
			t.Fatalf("purged stage: %s %s", e.state(snap.ID), endedAt(snap.ID))
		}
		_, err := tryPublish(e.s, snap)
		wantErr(t, err, ErrStateConflict)
	}
	again, err := s.UnshareProject(ctx, p.ID, e.owner)
	if err != nil || again.Unshared != nil || again.Discarded != nil || e.eventCount(p.ID) != events+history+5 {
		t.Fatalf("repeat: %+v %v", again, err)
	}
	// A purged publication is still the published row, so unshare withdraws it.
	got, err = e.s.UnshareProject(ctx, q.ID, e.owner)
	if err != nil || !slices.Equal(got.Unshared, []string{retired.ID}) || got.Discarded != nil || e.state(retired.ID) != SnapshotStateUnshared {
		t.Fatalf("unshare of a purged publication: %+v %v", got, err)
	}
}

// The purge ends a backlog in batches, each in a fence of its own, so that one
// too large for a single call budget still shrinks.
func TestPGSnapshotPurgeCommitsInBatches(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	first := e.stage(p, m)
	// Copies of the stage, without documents, that sort after it.
	extra := 2*purgeBatch + purgeBatch/2
	e.exec(`INSERT INTO collab_snapshots (id, project_id, created_by, state, base_version, salt, manifest_digest, request_digest,
		idempotency_key, audience, retain_days, document_count, total_bytes, created_at, stage_expires_at)
		SELECT id || '-' || to_char(g, 'FM00000'), project_id, created_by, state, base_version, salt, manifest_digest, request_digest,
		idempotency_key || '-' || g, audience, retain_days, document_count, total_bytes, created_at, stage_expires_at
		FROM collab_snapshots, generate_series(1, $2::int) g WHERE id = $1`, first.ID, extra)
	e.advance(SnapshotStageTTL)
	ended := func() string {
		return e.scalar(`SELECT count(*) FROM collab_snapshots WHERE project_id = $1 AND ended_at IS NOT NULL`, p.ID)
	}
	// The last row cannot be ended: the batches before its own stay committed.
	e.exec(`CREATE FUNCTION ` + e.schema + `.refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$`)
	e.exec(fmt.Sprintf(`CREATE TRIGGER refuse_last BEFORE UPDATE ON collab_snapshots FOR EACH ROW
		WHEN (OLD.id = '%s-%05d') EXECUTE FUNCTION %s.refuse()`, first.ID, extra, e.schema))
	n, err := e.s.PurgeSnapshotContent(ctx)
	if err == nil || n != int64(2*purgeBatch) || ended() != fmt.Sprint(2*purgeBatch) {
		t.Fatalf("purge with a failing last batch: %d %v, ended %s", n, err, ended())
	}
	e.exec(`DROP TRIGGER refuse_last ON collab_snapshots`)
	n, err = e.s.PurgeSnapshotContent(ctx)
	if err != nil || n != int64(extra+1-2*purgeBatch) || ended() != fmt.Sprint(extra+1) || e.documents(first.ID) != "0" {
		t.Fatalf("second purge: %d %v, ended %s", n, err, ended())
	}
}

func TestPGSnapshotPurgeWithoutTables(t *testing.T) {
	e := newEnv(t)
	name, params := e.freshSchema()
	s := e.store(params)
	if n, err := s.PurgeSnapshotContent(context.Background()); err != nil || n != 0 {
		t.Fatalf("purge without tables: %d %v", n, err)
	}
	if got := e.tables(name); got != baseTables {
		t.Fatalf("the purge created tables: %s", got)
	}
}

func TestPGSnapshotPurgeFailedReads(t *testing.T) {
	ctx := context.Background()
	failed := func(t *testing.T, n int64, err error) {
		t.Helper()
		if err == nil || n != 0 {
			t.Fatalf("purge: %d %v", n, err)
		}
	}
	t.Run("table lookup", func(t *testing.T) {
		e := newEnv(t)
		_, params := e.freshSchema()
		s := e.store(params)
		gone, cancel := context.WithCancel(ctx)
		cancel()
		n, err := s.PurgeSnapshotContent(gone)
		failed(t, n, err)
	})
	t.Run("candidates", func(t *testing.T) {
		e := newEnv(t)
		name, params := e.freshSchema()
		s := e.store(params)
		if _, err := e.s.pool.Exec(ctx, `CREATE TABLE `+name+`.collab_snapshots (unexpected int)`); err != nil {
			t.Fatal(err)
		}
		n, err := s.PurgeSnapshotContent(ctx)
		failed(t, n, err)
	})
	t.Run("delete", func(t *testing.T) {
		e := newSnapEnv(t)
		p, m := e.setup()
		snap := e.stage(p, m)
		e.advance(SnapshotStageTTL)
		e.exec(`ALTER TABLE collab_snapshot_documents RENAME TO hidden`)
		n, err := e.s.PurgeSnapshotContent(ctx)
		failed(t, n, err)
		if e.ended(snap.ID) {
			t.Fatal("marked as purged without deleting")
		}
	})
	t.Run("commit", func(t *testing.T) {
		e := newSnapEnv(t)
		p, m := e.setup()
		snap := e.stage(p, m)
		e.advance(SnapshotStageTTL)
		e.refuseCommits()
		n, err := e.s.PurgeSnapshotContent(ctx)
		failed(t, n, err)
		if e.ended(snap.ID) || e.documents(snap.ID) != "2" {
			t.Fatal("a failed commit left changes")
		}
	})
	t.Run("one project of two", func(t *testing.T) {
		e := newSnapEnv(t)
		p, m := e.setup()
		q := e.project(e.owner)
		qm := e.member(q)
		// Projects are purged in id order: the first one is held.
		if q.ID < p.ID {
			p, q, m, qm = q, p, qm, m
		}
		one, two := e.stage(p, m), e.stage(q, qm)
		e.advance(SnapshotStageTTL)
		tx := e.lockRow(p.ID)
		n, err := e.s.PurgeSnapshotContent(ctx)
		if !errors.Is(err, ErrBusy) || n != 1 {
			t.Fatalf("purge past a held project: %d %v", n, err)
		}
		if e.documents(one.ID) != "2" || e.documents(two.ID) != "0" {
			t.Fatalf("documents: %s %s", e.documents(one.ID), e.documents(two.ID))
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if n, err := e.s.PurgeSnapshotContent(ctx); err != nil || n != 1 || e.documents(one.ID) != "0" {
			t.Fatalf("second purge: %d %v", n, err)
		}
	})
}

// The purge decides again under the lock: a stage published while it waited is
// not purged.
func TestPGSnapshotPurgeDecidesAfterTheLock(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	snap := e.stage(p, m)
	e.advance(SnapshotStageTTL)
	tx := e.lockRow(p.ID)
	var n int64
	done := make(chan error, 1)
	go func() {
		var err error
		n, err = e.s.PurgeSnapshotContent(ctx)
		done <- err
	}()
	e.waitForLockWaiter()
	// What a publication a moment before the expiry leaves behind.
	if _, err := tx.Exec(ctx, `UPDATE collab_snapshots SET state = 'published', version = 1, published_at = $2, retain_until = $3
		WHERE id = $1`, snap.ID, e.clock(), e.clock().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := recv(t, done); err != nil || n != 0 || e.documents(snap.ID) != "2" {
		t.Fatalf("purge: %d %v, documents %s", n, err, e.documents(snap.ID))
	}
}

// columnsAndRules describes the snapshot tables of a schema.
func (e *testEnv) columnsAndRules(schemaName string) string {
	e.t.Helper()
	var got string
	if err := e.s.pool.QueryRow(context.Background(), `SELECT string_agg(line, E'\n' ORDER BY line) FROM (
		SELECT table_name || '.' || column_name || ' ' || data_type || ' ' || is_nullable AS line
			FROM information_schema.columns WHERE table_schema = $1 AND table_name LIKE 'collab_snapshot%'
		UNION ALL SELECT conname || ' ' || replace(pg_get_constraintdef(c.oid), $1 || '.', '') FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace
			WHERE n.nspname = $1 AND conname LIKE 'collab_snapshot%'
		UNION ALL SELECT replace(indexdef, $1 || '.', '') FROM pg_indexes WHERE schemaname = $1 AND tablename LIKE 'collab_snapshot%') x`,
		schemaName).Scan(&got); err != nil {
		e.t.Fatal(err)
	}
	return got
}

// The upgrade of contract C1: the DDL merged before this feature, with data in
// it, then the schema of a store with snapshots, beside a replica of the
// previous image.
func TestPGSnapshotSchemaUpgrade(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	name, params := e.freshSchema()
	previous := e.store(params)
	if got := e.tables(name); got != baseTables {
		t.Fatalf("previous schema: %s", got)
	}
	p, err := previous.CreateProject(ctx, e.owner, "ta", "Before")
	if err != nil {
		t.Fatal(err)
	}
	upgraded := e.store(params, WithSnapshots())
	e.store(params, WithSnapshots()) // idempotent
	if got := e.tables(name); got != baseAndSnapshotTables {
		t.Fatalf("upgraded: %s", got)
	}
	if got, err := upgraded.GetProjectFor(ctx, p.ID, e.owner); err != nil || got.Title != "Before" {
		t.Fatalf("data: %+v %v", got, err)
	}
	if _, err := previous.RenameProject(ctx, p.ID, e.owner, "After"); err != nil {
		t.Fatalf("previous replica: %v", err)
	}
	fresh, freshParams := e.freshSchema()
	e.store(freshParams, WithSnapshots())
	if got, want := e.columnsAndRules(name), e.columnsAndRules(fresh); got != want || want == "" {
		t.Fatalf("upgraded schema differs from a fresh one:\n%s\n---\n%s", got, want)
	}
}

// The database itself holds the invariants of C3.
func TestPGSnapshotSchemaInvariants(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	first := e.publish(e.stage(p, m))
	second := e.stage(p, m)
	for name, c := range map[string]struct{ constraint, sql string }{
		"one published":   {"collab_snapshots_one_published", `UPDATE collab_snapshots SET state = 'published', version = 2, published_at = now(), retain_until = now() WHERE id = $1`},
		"version unique":  {"collab_snapshots_project_version", `UPDATE collab_snapshots SET state = 'superseded', version = 1, published_at = now(), retain_until = now() WHERE id = $1`},
		"staged version":  {"collab_snapshots_version_when_published", `UPDATE collab_snapshots SET version = 9 WHERE id = $1`},
		"published bare":  {"collab_snapshots_version_when_published", `UPDATE collab_snapshots SET state = 'superseded' WHERE id = $1`},
		"unknown state":   {"collab_snapshots_", `UPDATE collab_snapshots SET state = 'expired' WHERE id = $1`},
		"idempotency key": {"collab_snapshots_idempotency_key", `UPDATE collab_snapshots SET idempotency_key = (SELECT idempotency_key FROM collab_snapshots WHERE id <> $1) WHERE id = $1`},
	} {
		_, err := e.s.pool.Exec(ctx, c.sql, second.ID)
		var pe *pgconn.PgError
		if !errors.As(err, &pe) || !strings.HasPrefix(pe.ConstraintName, c.constraint) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if e.published(p.ID) != first.ID {
		t.Fatal("changed")
	}
}

// A key the database cannot hold is a refused shape, not a failed statement.
func TestPGSnapshotStageKeyShape(t *testing.T) {
	e := newSnapEnv(t)
	p := e.project(e.owner)
	in := stageInput(p, e.member(p))
	for name, bad := range map[string]string{"NUL": "k\x00", "newline": "k\n", "not UTF-8": "k\xff"} {
		in.IdempotencyKey = bad
		if _, err := e.s.StageSnapshot(context.Background(), in); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := e.snapshotRows(p.ID); got != "0" {
		t.Fatalf("a refused key stored a row: %q", got)
	}
}

// A stage replay releases what the preview releases: sources only of a live
// record, and only if the stored rows still match its manifest.
func TestPGSnapshotStageReplaySources(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	in := stageInput(p, m)
	first, err := e.s.StageSnapshot(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	replay := func(in StageInput) (Snapshot, error) { return e.s.StageSnapshot(ctx, in) }
	tombstone := func(what string, in StageInput, id, state string) {
		t.Helper()
		got, err := replay(in)
		if err != nil || !got.Replayed || got.ID != id || got.State != state || got.EffectiveState != StateExpired ||
			got.Sources != nil || got.ManifestDigest == "" || got.AudienceCount != 1 || got.Owner == nil {
			t.Fatalf("%s: sources %+v, %+v %v", what, got.Sources, got, err)
		}
	}
	// A live record whose stored rows no longer match releases nothing.
	broken := func(what string, in StageInput) {
		t.Helper()
		got, err := replay(in)
		if !errors.Is(err, ErrDigestMismatch) || !isZeroSnapshot(got) {
			t.Fatalf("%s: sources %+v, %v", what, got.Sources, err)
		}
	}
	tamper := []struct{ name, sql, undo string }{
		{"content", `UPDATE collab_snapshot_documents SET content = convert_to('omega', 'UTF8') WHERE snapshot_id = $1 AND path = 'docs/b.md'`,
			`UPDATE collab_snapshot_documents SET content = convert_to('beta', 'UTF8') WHERE snapshot_id = $1 AND path = 'docs/b.md'`},
		{"path", `UPDATE collab_snapshot_documents SET path = 'docs/c.md' WHERE snapshot_id = $1 AND path = 'docs/b.md'`,
			`UPDATE collab_snapshot_documents SET path = 'docs/b.md' WHERE snapshot_id = $1 AND path = 'docs/c.md'`},
		{"missing document", `CREATE TABLE kept AS SELECT * FROM collab_snapshot_documents WHERE path = 'docs/b.md';
			DELETE FROM collab_snapshot_documents WHERE path = 'docs/b.md'`,
			`INSERT INTO collab_snapshot_documents SELECT * FROM kept; DROP TABLE kept`},
	}
	for _, published := range []bool{false, true} {
		if published {
			e.publish(first)
		}
		for _, c := range tamper {
			if c.name == "missing document" {
				e.exec(c.sql)
			} else {
				e.exec(c.sql, first.ID)
			}
			broken(fmt.Sprintf("%s, published %v", c.name, published), in)
			if c.name == "missing document" {
				e.exec(c.undo)
			} else {
				e.exec(c.undo, first.ID)
			}
			if got, err := replay(in); err != nil || !slices.Equal(got.Sources, first.Sources) {
				t.Fatalf("restored %s: %+v %v", c.name, got.Sources, err)
			}
		}
	}

	// Past its time the record still replays, as a tombstone: before the
	// purge as after it.
	other := stageInput(p, m)
	staged, err := replay(other)
	if err != nil {
		t.Fatal(err)
	}
	e.advance(SnapshotStageTTL)
	tombstone("expired stage", other, staged.ID, SnapshotStateStaged)
	e.advance(7 * 24 * time.Hour)
	tombstone("retired publication", in, first.ID, SnapshotStatePublished)
	if e.documents(staged.ID) != "2" || e.documents(first.ID) != "2" {
		t.Fatal("a replay deleted")
	}
	if n, err := e.s.PurgeSnapshotContent(ctx); err != nil || n != 2 {
		t.Fatalf("purge: %d %v", n, err)
	}
	tombstone("purged stage", other, staged.ID, SnapshotStateStaged)
	tombstone("purged publication", in, first.ID, SnapshotStatePublished)
}

// backlog adds n copies of the stage id, documents included, that sort after it.
func (e *snapEnv) backlog(id string, n int) {
	e.t.Helper()
	e.exec(`INSERT INTO collab_snapshots (id, project_id, created_by, state, base_version, salt, manifest_digest, request_digest,
		idempotency_key, audience, retain_days, document_count, total_bytes, created_at, stage_expires_at, ended_at)
		SELECT id || '-' || to_char(g, 'FM000000'), project_id, created_by, state, base_version, salt, manifest_digest, request_digest,
		idempotency_key || '-' || g, audience, retain_days, document_count, total_bytes, created_at, stage_expires_at, ended_at
		FROM collab_snapshots, generate_series(1, $2::int) g WHERE id = $1`, id, n)
	e.exec(`INSERT INTO collab_snapshot_documents (snapshot_id, source_id, path, section, revision, kind, classification, size, lines, content_sha256, content)
		SELECT snapshot_id || '-' || to_char(g, 'FM000000'), source_id, path, section, revision, kind, classification, size, lines, content_sha256, content
		FROM collab_snapshot_documents, generate_series(1, $2::int) g WHERE snapshot_id = $1`, id, n)
}

// retainUntil moves the whole record of a publication in time, so that its
// retention ends at end and its times still agree with each other.
func (e *snapEnv) retainUntil(snapshotID string, end time.Time) {
	e.t.Helper()
	e.exec(`UPDATE collab_snapshots SET created_at = created_at + ($2::timestamptz - retain_until),
		stage_expires_at = stage_expires_at + ($2::timestamptz - retain_until),
		published_at = published_at + ($2::timestamptz - retain_until), retain_until = $2 WHERE id = $1`, snapshotID, end)
}

// slow makes every statement, or every row, of the writes that end a snapshot
// take d.
func (e *snapEnv) slow(level string, d time.Duration, events ...string) {
	e.t.Helper()
	e.exec(fmt.Sprintf(`CREATE OR REPLACE FUNCTION %s.slow() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN PERFORM pg_sleep(%f); RETURN COALESCE(NEW, OLD); END $$`, e.schema, d.Seconds()))
	for i, event := range events {
		e.exec(fmt.Sprintf(`CREATE TRIGGER slow_%d BEFORE %s FOR EACH %s EXECUTE FUNCTION %s.slow()`, i, event, level, e.schema))
	}
}

// Ending many snapshots takes a number of statements that does not grow with
// them. Each write statement costs 60ms here, as a distant database would: one
// kind of write issued per row would alone take a full batch past the call
// budget.
func TestPGSnapshotBacklogFitsTheCallBudget(t *testing.T) {
	for _, call := range []string{"unshare", "purge"} {
		t.Run(call, func(t *testing.T) {
			e := newSnapEnv(t)
			ctx := context.Background()
			p, m := e.setup()
			published := e.publish(e.stage(p, m))
			first := e.stage(p, m)
			e.backlog(first.ID, purgeBatch-1)
			e.advance(8 * 24 * time.Hour) // all of it is due, none purged
			s := e.store(e.params, WithSnapshots(), WithTimeout(defaultTimeout))
			e.slow("STATEMENT", 60*time.Millisecond, "UPDATE ON collab_snapshots", "DELETE ON collab_snapshot_documents", "INSERT ON collab_events")
			events := e.eventCount(p.ID)
			calls := watchEnded(t, nil)
			var fences atomic.Int32
			s.fenceHook = func(point string) {
				if point == fencePointLocked {
					fences.Add(1)
				}
			}
			// The purge needs its two batches and no retry at a smaller size.
			want := int32(1)
			if call == "purge" {
				want = 2
			}
			if call == "unshare" {
				got, err := s.UnshareProject(ctx, p.ID, e.owner)
				if err != nil || !slices.Equal(got.Unshared, []string{published.ID}) || len(got.Discarded) != purgeBatch ||
					!slices.IsSorted(got.Discarded) {
					t.Fatalf("unshare: %d %v", len(got.Discarded), err)
				}
			} else if n, err := s.PurgeSnapshotContent(ctx); err != nil || n != purgeBatch+1 {
				t.Fatalf("purge: %d %v", n, err)
			}
			if e.allDocuments(p.ID) != "0" || e.eventCount(p.ID) != events+purgeBatch+1 || len(calls()) != 1 || fences.Load() != want {
				t.Fatalf("documents %s, events %d, calls %d, fences %d", e.allDocuments(p.ID), e.eventCount(p.ID)-events, len(calls()), fences.Load())
			}
			// One event each, numbered without gaps.
			if got := e.scalar(`SELECT (count(DISTINCT detail->>'snapshot_id') FILTER (WHERE kind IN ('snapshot_discarded','snapshot_unshared','snapshot_purged'))) || ' ' || (MAX(seq) - count(*))
				FROM collab_events WHERE project_id = $1`, p.ID); got != fmt.Sprintf("%d 0", purgeBatch+1) {
				t.Fatalf("events: %s", got)
			}
		})
	}
}

// A database too slow for a full batch is purged in smaller ones. Unshare stays
// one transaction: it fails as a whole and changes nothing.
func TestPGSnapshotPurgeShrinksTimedOutBatches(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	published := e.publish(e.stage(p, m))
	first := e.stage(p, m)
	e.backlog(first.ID, purgeBatch-1)
	e.advance(8 * 24 * time.Hour)
	s := e.store(e.params, WithSnapshots(), WithTimeout(time.Second))
	e.slow("ROW", 20*time.Millisecond, "UPDATE ON collab_snapshots")
	events := e.eventCount(p.ID)

	got, err := s.UnshareProject(ctx, p.ID, e.owner)
	if !errors.Is(err, context.DeadlineExceeded) || got.Unshared != nil || got.Discarded != nil {
		t.Fatalf("unshare: %+v %v", got, err)
	}
	if e.published(p.ID) != published.ID || e.allDocuments(p.ID) != fmt.Sprint(2*(purgeBatch+1)) || e.eventCount(p.ID) != events {
		t.Fatalf("a failed unshare changed something: %s", e.allDocuments(p.ID))
	}

	n, err := s.PurgeSnapshotContent(ctx)
	if err != nil || n != purgeBatch+1 || e.allDocuments(p.ID) != "0" || e.eventCount(p.ID) != events+purgeBatch+1 {
		t.Fatalf("purge: %d %v, documents %s", n, err, e.allDocuments(p.ID))
	}
}

// A batch that times out at its commit is tried again, but the purge does not
// then claim to know how much it removed.
func TestPGSnapshotPurgeReportsAnUnconfirmedCommit(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	first := e.stage(p, m)
	e.backlog(first.ID, 11)
	e.advance(SnapshotStageTTL)
	s := e.store(e.params, WithSnapshots(), WithTimeout(time.Second))
	var commits atomic.Int32
	s.fenceHook = func(point string) {
		if point == fencePointBeforeCommit && commits.Add(1) == 1 {
			time.Sleep(1500 * time.Millisecond)
		}
	}
	n, err := s.PurgeSnapshotContent(ctx)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "may have committed uncounted") {
		t.Fatalf("purge: %d %v", n, err)
	}
	if n != 12 || e.allDocuments(p.ID) != "0" {
		t.Fatalf("the retries did not finish: %d, documents %s", n, e.allDocuments(p.ID))
	}
}

// A database too slow even for one snapshot is a failure of the purge, which
// gives up on the project.
func TestPGSnapshotPurgeGivesUpOnATimeout(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	snap := e.stage(p, m)
	e.advance(SnapshotStageTTL)
	s := e.store(e.params, WithSnapshots(), WithTimeout(300*time.Millisecond))
	e.slow("ROW", time.Second, "UPDATE ON collab_snapshots")
	done := make(chan error, 1)
	var n int64
	go func() {
		var err error
		n, err = s.PurgeSnapshotContent(ctx)
		done <- err
	}()
	err := recv(t, done)
	if !errors.Is(err, context.DeadlineExceeded) || n != 0 || e.ended(snap.ID) || e.documents(snap.ID) != "2" {
		t.Fatalf("purge: %d %v", n, err)
	}
}

// A record-addressed call has one budget: what looking the record up took is
// gone for the fence.
func TestPGSnapshotRecordCallsHaveOneBudget(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m := e.setup()
	// The lookup uses most of the budget; the project row is freed only after
	// all of it, but before a fence with a budget of its own would give up.
	const budget, lookup, held = 3 * time.Second, 2400 * time.Millisecond, 3500 * time.Millisecond
	s := e.store(e.params, WithSnapshots(), WithTimeout(budget))
	for _, c := range []struct {
		name string
		call func(Snapshot) error
	}{
		{"preview", func(snap Snapshot) error { _, err := s.GetSnapshotPreviewFor(ctx, snap.ID, e.owner); return err }},
		{"publish", func(snap Snapshot) error { _, err := tryPublish(s, snap); return err }},
		{"discard", func(snap Snapshot) error { _, err := s.DiscardSnapshot(ctx, snap.ID, e.owner); return err }},
	} {
		snap := e.stage(p, m)
		row := e.lockRow(p.ID)
		table, err := e.s.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = table.Rollback(context.Background()) })
		if _, err := table.Exec(ctx, `LOCK TABLE collab_snapshots IN ACCESS EXCLUSIVE MODE`); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		start := time.Now()
		go func() { done <- c.call(snap) }()
		e.waitForLockWaiter()
		time.Sleep(time.Until(start.Add(lookup)))
		if err := table.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Until(start.Add(held)))
		if err := row.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if err := recv(t, done); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: %v", c.name, err)
		}
		if e.state(snap.ID) != SnapshotStateStaged || e.documents(snap.ID) != "2" {
			t.Errorf("%s out of budget changed the stage: %s", c.name, e.state(snap.ID))
		}
		if _, err := e.s.UnshareProject(ctx, p.ID, e.owner); err != nil {
			t.Fatal(err)
		}
	}
}

// A replay is the owner's own record: who of the audience has since left or
// rejoined changes what can be published and read, not what a replay answers
// (contract C13). Nobody but the owner gets one.
func TestPGSnapshotReplayAfterAudienceChange(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	kept, leaver := e.member(p), e.member(p)
	publishedIn := stageInput(p, kept, leaver)
	published, err := e.s.StageSnapshot(ctx, publishedIn)
	if err != nil {
		t.Fatal(err)
	}
	e.publish(published)
	stagedIn := stageInput(p, kept, leaver)
	staged, err := e.s.StageSnapshot(ctx, stagedIn)
	if err != nil {
		t.Fatal(err)
	}
	check := func(when string) {
		t.Helper()
		events := e.eventCount(p.ID)
		for in, want := range map[*StageInput]Snapshot{&publishedIn: published, &stagedIn: staged} {
			got, err := e.s.StageSnapshot(ctx, *in)
			if err != nil || !got.Replayed || got.ID != want.ID || !slices.Equal(got.Sources, want.Sources) {
				t.Fatalf("%s: stage replay: %+v %v", when, got, err)
			}
			preview, err := e.s.GetSnapshotPreviewFor(ctx, want.ID, e.owner)
			if err != nil || !slices.Equal(preview.Snapshot.Sources, want.Sources) {
				t.Fatalf("%s: preview: %+v %v", when, preview, err)
			}
		}
		// The publication happened; its replay says so.
		if got := e.publish(published); !got.Replayed || got.Version != 1 || !slices.Equal(got.Sources, published.Sources) {
			t.Fatalf("%s: publish replay: %+v", when, got)
		}
		// The stage names a membership that no longer exists.
		_, err := tryPublish(e.s, staged)
		wantErr(t, err, ErrNotMember)
		// No member, current or rejoined, gets a replay.
		in := stagedIn
		in.Actor = leaver
		got, err := e.s.StageSnapshot(ctx, in)
		if err == nil || !isZeroSnapshot(got) {
			t.Fatalf("%s: replayed to a non-owner: %+v", when, got)
		}
		got, err = e.s.PublishSnapshot(ctx, published.ID, leaver, published.ManifestDigest)
		if !errors.Is(err, ErrWrongSigner) || !isZeroSnapshot(got) {
			t.Fatalf("%s: publish replay to a non-owner: %+v %v", when, got, err)
		}
		if e.eventCount(p.ID) != events || e.published(p.ID) != published.ID {
			t.Fatalf("%s: a replay wrote", when)
		}
	}
	if _, err := e.s.RemoveMember(ctx, p.ID, leaver, e.owner); err != nil {
		t.Fatal(err)
	}
	check("removed")
	e.join(p, leaver)
	check("rejoined")
}
