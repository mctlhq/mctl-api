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
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// snapGate stands for the snapshot side: the current snapshot of each project
// and read failures.
type snapGate struct {
	mu      sync.Mutex
	current map[string]SnapshotRef
	err     error            // every call fails with it
	errFor  map[string]error // calls about one project fail with it
	// check, if set, runs on every CheckForReader and its error fails it.
	check func(ctx context.Context, reader string) error
	// call, if set, runs on every ResolveForReader and CheckForReader.
	call func(projectID string)
	// ends is when the current snapshot of a project stops being current.
	ends map[string]time.Time
	// docs is the one source of each snapshot, by snapshot id.
	docs map[string]Source
	// verify, if set, rewrites the answer of VerifyCitations.
	verify func(sources []Source, err error) ([]Source, error)
}

func (g *snapGate) publish(projectID string) SnapshotRef {
	g.mu.Lock()
	defer g.mu.Unlock()
	id, err := newID(snapshotPrefix, time.Now())
	if err != nil {
		panic(err)
	}
	ref := SnapshotRef{SnapshotID: id, Version: g.current[projectID].Version + 1, ManifestDigest: ContentSHA256([]byte(id))}
	g.current[projectID] = ref
	content := []byte(id + "\ntwo\nthree\n")
	g.docs[id] = Source{SourceID: SourceID(projectID, "docs/adr.md", ""), Path: "docs/adr.md", Kind: SourceKindOriginal,
		Classification: ClassificationInternal, Size: len(content), Lines: 3, ContentSHA256: ContentSHA256(content)}
	return ref
}

// cite is a citation of lines of the source of a snapshot.
func (g *snapGate) cite(snapshotID string, start, end int) Citation {
	g.mu.Lock()
	defer g.mu.Unlock()
	d := g.docs[snapshotID]
	return Citation{SourceID: d.SourceID, ContentSHA256: d.ContentSHA256, StartLine: start, EndLine: end}
}

func (g *snapGate) onVerify(f func([]Source, error) ([]Source, error)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.verify = f
}

func (g *snapGate) unpublish(projectID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.current, projectID)
}

func (g *snapGate) fail(err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.err = err
}

func (g *snapGate) failProject(projectID string, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.errFor[projectID] = err
}

func (g *snapGate) onCall(f func(projectID string)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.call = f
}

func (g *snapGate) endAt(projectID string, at time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.ends[projectID] = at
}

func (g *snapGate) read(projectID string, now time.Time) (SnapshotRef, error) {
	g.mu.Lock()
	call := g.call
	g.mu.Unlock()
	if call != nil {
		call(projectID)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.err != nil {
		return SnapshotRef{}, g.err
	}
	if err := g.errFor[projectID]; err != nil {
		return SnapshotRef{}, err
	}
	ref, ok := g.current[projectID]
	if end, ends := g.ends[projectID]; !ok || (ends && !now.Before(end)) {
		return SnapshotRef{}, ErrSnapshotNotFound
	}
	return ref, nil
}

func (g *snapGate) ResolveForReader(_ context.Context, _ pgx.Tx, p Project, _, snapshotID string, now time.Time) (SnapshotRef, error) {
	ref, err := g.read(p.ID, now)
	if err == nil && snapshotID != "" && snapshotID != ref.SnapshotID {
		return SnapshotRef{}, ErrSnapshotSuperseded
	}
	return ref, err
}

func (g *snapGate) CheckForReader(ctx context.Context, _ pgx.Tx, p Project, reader string, pinned SnapshotRef, now time.Time) error {
	g.mu.Lock()
	check := g.check
	g.mu.Unlock()
	if check != nil {
		if err := check(ctx, reader); err != nil {
			return err
		}
	}
	ref, err := g.read(p.ID, now)
	if err == nil && ref != pinned {
		return ErrSnapshotSuperseded
	}
	return err
}

func (g *snapGate) VerifyCitations(_ context.Context, _ pgx.Tx, p Project, pinned SnapshotRef, cites []Citation, now time.Time) ([]Source, error) {
	ref, err := g.read(p.ID, now)
	if err == nil && ref != pinned {
		err = ErrSnapshotSuperseded
	}
	g.mu.Lock()
	doc, verify := g.docs[pinned.SnapshotID], g.verify
	g.mu.Unlock()
	var out []Source
	for _, c := range cites {
		if err != nil {
			break
		}
		if c.SourceID != doc.SourceID || c.ContentSHA256 != doc.ContentSHA256 || c.EndLine > doc.Lines {
			out, err = nil, ErrCitationInvalid
			break
		}
		out = []Source{doc}
	}
	if verify != nil {
		return verify(out, err)
	}
	return out, err
}

// inboxEnv is a testEnv whose store has the inbox, allows asking and owns a
// fresh schema, so that purges and counts see this test only.
type inboxEnv struct {
	*testEnv
	gate   *snapGate
	params map[string]string
}

func newInbox(t *testing.T) *inboxEnv {
	t.Helper()
	base := newEnv(t)
	_, params := base.freshSchema()
	e := &testEnv{t: t, roles: &fakeRoles{roles: [][]string{{"owner"}}}, owner: base.prn()}
	e.now.Store(base.now.Load())
	ie := &inboxEnv{testEnv: e, gate: &snapGate{current: map[string]SnapshotRef{}, errFor: map[string]error{}, ends: map[string]time.Time{}, docs: map[string]Source{}}, params: params}
	e.s = ie.replica(true)
	return ie
}

// replica opens another store over the same schema, clock, roles and gate.
func (e *inboxEnv) replica(ask bool) *Store {
	e.t.Helper()
	s := e.store(e.params, WithInbox(), WithSnapshotGate(e.gate))
	if ask {
		s.EnableAskOperation()
	}
	return s
}

// shared is a new project of owner with a published snapshot.
func (e *inboxEnv) shared(owner string) Project {
	e.t.Helper()
	p := e.project(owner)
	e.gate.publish(p.ID)
	return p
}

func (e *inboxEnv) grantOp(p Project, grantee, op string, ttl time.Duration) Grant {
	e.t.Helper()
	ctx := context.Background()
	g, err := e.s.RequestGrant(ctx, p.ID, p.OwnerPrincipal, grantee, op, e.clock().Add(ttl), key())
	if err != nil {
		e.t.Fatalf("RequestGrant %s: %v", op, err)
	}
	g, err = e.s.ConfirmGrant(ctx, g.ID, p.OwnerPrincipal)
	if err != nil {
		e.t.Fatalf("ConfirmGrant %s: %v", op, err)
	}
	return g
}

// allow makes member a sender of p: a query grant and an ask grant.
func (e *inboxEnv) allow(p Project, member string) (query, ask Grant) {
	e.t.Helper()
	return e.grantOp(p, member, OperationQuery, 29*24*time.Hour), e.grantOp(p, member, OperationAsk, 29*24*time.Hour)
}

func (e *inboxEnv) sender(p Project) string {
	e.t.Helper()
	b := e.member(p)
	e.allow(p, b)
	return b
}

// pair is a fresh shared project and a sender of it.
func (e *inboxEnv) pair() (Project, string) {
	e.t.Helper()
	p := e.shared(e.prn())
	return p, e.sender(p)
}

func askInput(p Project, sender string) AskInput {
	return AskInput{ProjectID: p.ID, Sender: sender, Question: "which database do we use?", IdempotencyKey: key()}
}

func (e *inboxEnv) ask(p Project, sender string) Request {
	e.t.Helper()
	r, err := e.s.Ask(context.Background(), askInput(p, sender))
	if err != nil {
		e.t.Fatalf("Ask: %v", err)
	}
	return r
}

func (e *inboxEnv) claim(r Request) Request {
	e.t.Helper()
	got, err := e.s.Claim(context.Background(), ClaimInput{RequestID: r.ID, Recipient: r.RecipientPrincipal, IdempotencyKey: key()})
	if err != nil {
		e.t.Fatalf("Claim: %v", err)
	}
	return got
}

func (e *inboxEnv) start(r Request) Request {
	e.t.Helper()
	got, err := e.s.StartRequest(context.Background(), r.ID, r.RecipientPrincipal, r.ClaimFence)
	if err != nil {
		e.t.Fatalf("StartRequest: %v", err)
	}
	return got
}

func (e *inboxEnv) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.s.pool.Exec(context.Background(), sql, args...); err != nil {
		e.t.Fatal(err)
	}
}

// sentinelReply is the reply the tests stage for the request r.
func (e *inboxEnv) sentinelReply(r Request) ReplyInput {
	return ReplyInput{RequestID: r.ID, Recipient: r.RecipientPrincipal, ClaimFence: r.ClaimFence, Outcome: OutcomeAnswered,
		Text: "SENTINEL REPLY", Citations: []Citation{e.gate.cite(r.Snapshot.SnapshotID, 1, 2)}}
}

// seedReply writes a reply state straight into the record, with the reply
// sentinelReply stages, whatever state the request is in.
func (e *inboxEnv) seedReply(id, state string) {
	e.t.Helper()
	row := e.row(id)
	view := row.view(e.clock())
	view.ClaimFence = max(row.claimFence, 1)
	in := e.sentinelReply(view)
	digest, err := replyDigest(view, Reply{Outcome: in.Outcome, Text: in.Text, Citations: in.Citations})
	if err != nil {
		e.t.Fatal(err)
	}
	cites, err := json.Marshal([]replyCitation{replyCitation(in.Citations[0])})
	if err != nil {
		e.t.Fatal(err)
	}
	var ended *time.Time
	if state == RequestStateCompleted {
		now := e.clock()
		ended = &now
	}
	e.exec(`UPDATE collab_requests SET state = $2, claim_fence = $3, lease_expires_at = NULL,
		reply_outcome = $4, reply_text = $5, reply_citations = $6, reply_digest = $7, reply_approved_at = $8,
		ended_at = $8 WHERE id = $1`, id, state, view.ClaimFence, in.Outcome, in.Text, string(cites), digest, ended)
}

// age moves the whole record of a request in time, so that it ended at end, or
// has its deadline there, and its times still agree with each other.
func (e *inboxEnv) age(id string, end time.Time) {
	e.t.Helper()
	const d = `($2::timestamptz - COALESCE(ended_at, deadline))`
	e.exec(`UPDATE collab_requests SET created_at = created_at + `+d+`, deadline = deadline + `+d+`,
		ended_at = ended_at + `+d+`, reply_approved_at = reply_approved_at + `+d+` WHERE id = $1`, id, end)
}

func (e *inboxEnv) row(id string) requestRow {
	e.t.Helper()
	r, err := scanRequest(e.s.pool.QueryRow(context.Background(), `SELECT `+requestCols+` FROM collab_requests WHERE id = $1`, id))
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

// dump is every column of every request and every event.
func (e *inboxEnv) dump() string {
	e.t.Helper()
	var got string
	if err := e.s.pool.QueryRow(context.Background(), `SELECT
		COALESCE((SELECT string_agg(row_to_json(r)::text, E'\n' ORDER BY id) FROM collab_requests r), '') || E'\n--\n' ||
		COALESCE((SELECT string_agg(row_to_json(v)::text, E'\n' ORDER BY project_id, seq) FROM collab_events v), '')`).Scan(&got); err != nil {
		e.t.Fatal(err)
	}
	return got
}

func (e *inboxEnv) hasContent(id string) bool {
	e.t.Helper()
	var has bool
	if err := e.s.pool.QueryRow(context.Background(), `SELECT `+requestHasContentSQL+` FROM collab_requests WHERE id = $1`, id).Scan(&has); err != nil {
		e.t.Fatal(err)
	}
	return has
}

func (e *inboxEnv) events(requestID, kind string) int {
	e.t.Helper()
	var n int
	if err := e.s.pool.QueryRow(context.Background(), `SELECT count(*) FROM collab_events
		WHERE detail->>'request_id' = $1 AND kind = $2`, requestID, kind).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// wantLost checks that a request was voided: state, content and one event.
func (e *inboxEnv) wantLost(id string) {
	e.t.Helper()
	r := e.row(id)
	if r.state != RequestStateAuthorityLost || r.endedAt == nil || r.leaseExpiresAt != nil || r.claimKey != nil {
		e.t.Fatalf("request %s: state %s ended %v lease %v", id, r.state, r.endedAt, r.leaseExpiresAt)
	}
	if e.hasContent(id) {
		e.t.Fatalf("request %s keeps content", id)
	}
	if n := e.events(id, "request_authority_lost"); n != 1 {
		e.t.Fatalf("request %s: %d authority events", id, n)
	}
}

func TestPGInboxSchema(t *testing.T) {
	e := newEnv(t)
	name, params := e.freshSchema()
	e.store(params) // the previous image: no inbox
	if got := e.tables(name); got != baseTables {
		t.Fatalf("tables = %s", got)
	}
	s := e.store(params, WithInbox())
	e.store(params, WithInbox())
	if got := e.tables(name); got != inboxTables {
		t.Fatalf("tables = %s", got)
	}
	var cols string
	if err := s.pool.QueryRow(context.Background(), `SELECT string_agg(column_name, ',' ORDER BY column_name COLLATE "C")
		FROM information_schema.columns WHERE table_name = 'collab_requests' AND table_schema = $1`, name).Scan(&cols); err != nil {
		t.Fatal(err)
	}
	const want = "ask_grant_id,authority_revision,claim_fence,claim_key,claimed_at,created_at,deadline,ended_at,hop,id," +
		"idempotency_key,lease_expires_at,manifest_digest,project_id,query_grant_id,question,reason,recipient_listed_at," +
		"recipient_principal,reply_approved_at,reply_citations,reply_digest,reply_outcome,reply_text,request_digest," +
		"sender_principal,snapshot_id,snapshot_version,started_at,state"
	if cols != want {
		t.Fatalf("columns = %s", cols)
	}
}

func TestPGAskStoresAndReplays(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p := e.shared(e.owner)
	b := e.member(p)
	query, askGrant := e.allow(p, b)
	ref := e.gate.current[p.ID]

	in := askInput(p, b)
	in.Question = "SENTINEL QUESTION"
	r, err := e.s.Ask(ctx, in)
	if err != nil {
		t.Fatalf("Ask: %v", err)
	}
	if r.State != RequestStatePending || r.EffectiveState != RequestStatePending || r.SenderPrincipal != b ||
		r.RecipientPrincipal != e.owner || r.Snapshot != ref || r.Hop != 1 || r.ClaimFence != 0 || r.Replayed ||
		!r.Deadline.Equal(r.CreatedAt.Add(DefaultRequestDeadline)) || r.Question != in.Question || r.RecipientListedAt != nil ||
		r.Evidence.GrantID != askGrant.ID || r.Evidence.AuthorityRevision != e.revision(p.ID) || !r.Evidence.ExpiresAt.Equal(askGrant.ExpiresAt) {
		t.Fatalf("asked: %+v", r)
	}
	row := e.row(r.ID)
	if row.askGrantID != askGrant.ID || row.queryGrantID != query.ID || row.revision != e.revision(p.ID) || deref(row.question) != in.Question {
		t.Fatalf("stored: %+v", row)
	}
	if e.events(r.ID, "request_asked") != 1 || strings.Contains(strings.SplitN(e.dump(), "\n--\n", 2)[1], "SENTINEL") {
		t.Fatalf("events: %s", e.dump())
	}

	before := e.dump()
	explicit := in
	explicit.Deadline = DefaultRequestDeadline // the default, spelled out
	for _, again := range []AskInput{in, explicit} {
		got, err := e.s.Ask(ctx, again)
		if err != nil || !got.Replayed || got.ID != r.ID || got.Question != in.Question || got.Evidence.GrantID != askGrant.ID {
			t.Fatalf("replay: %+v %v", got, err)
		}
	}
	if got := e.dump(); got != before {
		t.Fatalf("a replay changed something:\n%s\n%s", before, got)
	}
	other, otherSender := e.pair()
	e.join(other, b)
	e.allow(other, b)
	// A project the sender cannot see is not found, whatever the key.
	hidden, _ := e.pair()
	before = e.dump()
	for name, c := range map[string]struct {
		change func(*AskInput)
		want   error
	}{
		"question": {func(in *AskInput) { in.Question = "another" }, ErrIdempotencyConflict},
		"deadline": {func(in *AskInput) { in.Deadline = time.Hour }, ErrIdempotencyConflict},
		"snapshot": {func(in *AskInput) { in.SnapshotID = ref.SnapshotID }, ErrIdempotencyConflict},
		"project":  {func(in *AskInput) { in.ProjectID = other.ID }, ErrIdempotencyConflict},
		"unseen":   {func(in *AskInput) { in.ProjectID = hidden.ID }, ErrNotFound},
	} {
		changed := in
		c.change(&changed)
		if _, err := e.s.Ask(ctx, changed); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if got := e.dump(); got != before {
		t.Fatalf("a conflict changed something:\n%s\n%s", before, got)
	}
	// The key belongs to its sender.
	theirs := in
	theirs.ProjectID, theirs.Sender = other.ID, otherSender
	if got, err := e.s.Ask(ctx, theirs); err != nil || got.Replayed || got.ID == r.ID {
		t.Fatalf("another sender, same key: %+v %v", got, err)
	}

	named := askInput(p, b)
	named.SnapshotID = ref.SnapshotID
	if got, err := e.s.Ask(ctx, named); err != nil || got.Snapshot != ref {
		t.Fatalf("named current snapshot: %+v %v", got, err)
	}
}

func TestPGAskAdmission(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p := e.shared(e.owner)
	b := e.sender(p)
	queryOnly, askOnly, bare := e.member(p), e.member(p), e.member(p)
	e.grantOp(p, queryOnly, OperationQuery, time.Hour)
	e.grantOp(p, askOnly, OperationAsk, time.Hour)
	stale := askInput(p, b)
	stale.SnapshotID = e.gate.current[p.ID].SnapshotID
	e.gate.publish(p.ID)
	before := e.dump()

	try := func(in AskInput) error {
		_, err := e.s.Ask(ctx, in)
		return err
	}
	wantDenied(t, try(askInput(p, queryOnly)), ReasonNoGrant) // reading never implies asking
	wantDenied(t, try(askInput(p, askOnly)), ReasonNoGrant)   // asking needs reading too
	wantDenied(t, try(askInput(p, bare)), ReasonNoGrant)
	wantDenied(t, try(askInput(p, e.owner)), ReasonNotMember)
	wantErr(t, try(askInput(p, e.prn())), ErrNotFound)
	wantErr(t, try(askInput(Project{ID: "cprj_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, b)), ErrNotFound)
	wantErr(t, try(stale), ErrSnapshotSuperseded)
	e.gate.unpublish(p.ID)
	wantErr(t, try(askInput(p, b)), ErrSnapshotNotFound)
	e.gate.publish(p.ID)
	e.s.SetSnapshotGate(nil) // the default gate fails closed
	wantErr(t, try(askInput(p, b)), ErrSnapshotUnavailable)
	e.s.SetSnapshotGate(e.gate)
	e.roles.set(nil, errors.New("unreadable"))
	wantErr(t, try(askInput(p, b)), ErrOwnerRoleUnavailable)
	e.roles.set([][]string{{"viewer"}}, nil)
	wantDenied(t, try(askInput(p, b)), ReasonOwnerRoleLost)
	e.roles.set([][]string{{"owner"}}, nil)
	if got := e.dump(); got != before {
		t.Fatalf("a refused ask changed something:\n%s", got)
	}
	if _, err := e.s.ArchiveProject(ctx, p.ID, e.owner); err != nil {
		t.Fatal(err)
	}
	wantErr(t, try(askInput(p, b)), ErrArchived)
}

// An idempotency key the database cannot hold is a refused shape, not a failed
// statement.
func TestPGRequestKeyShapes(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	r := e.ask(p, b)
	before := e.dump()
	for name, bad := range map[string]string{
		"empty": "", "too long": strings.Repeat("k", 201), "not UTF-8": "k\xff", "NUL": "k\x00",
		"newline": "k\n",
	} {
		in := askInput(p, b)
		in.IdempotencyKey = bad
		if _, err := e.s.Ask(ctx, in); !errors.Is(err, ErrInvalid) {
			t.Errorf("ask, %s key: %v", name, err)
		}
		_, err := e.s.Claim(ctx, ClaimInput{RequestID: r.ID, Recipient: p.OwnerPrincipal, IdempotencyKey: bad})
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("claim, %s key: %v", name, err)
		}
	}
	if got := e.dump(); got != before {
		t.Fatalf("a refused key changed something:\n%s", got)
	}
}

func TestPGAskProhibitedQuestionIsNotStored(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	before := e.dump()
	for _, q := range []string{
		`why does password = "SENTINELhunter2" fail?`,
		"here is -----BEGIN RSA PRIVATE KEY----- SENTINEL",
		"nul \x00 SENTINEL",
	} {
		in := askInput(p, b)
		in.Question = q
		_, err := e.s.Ask(ctx, in)
		var ce *ContentError
		if !errors.Is(err, ErrProhibitedContent) || !errors.As(err, &ce) || ce.Rule == "" || strings.Contains(err.Error(), "SENTINEL") {
			t.Fatalf("%q: %v", q, err)
		}
	}
	if got := e.dump(); got != before {
		t.Fatalf("a prohibited question left a trace:\n%s", got)
	}
}

func TestPGAskReplayRunsR(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p := e.shared(e.owner)
	b := e.member(p)
	_, askGrant := e.allow(p, b)
	in := askInput(p, b)
	r, err := e.s.Ask(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.s.RevokeGrant(ctx, askGrant.ID, e.owner, false); err != nil {
		t.Fatal(err)
	}
	got, err := e.s.Ask(ctx, in)
	wantErr(t, err, ErrAuthorityLost)
	if got.Question != "" {
		t.Fatalf("question released: %+v", got)
	}
	e.wantLost(r.ID)
	got, err = e.s.Ask(ctx, in)
	if err != nil || !got.Replayed || got.State != RequestStateAuthorityLost || got.Question != "" || got.Snapshot != (SnapshotRef{}) {
		t.Fatalf("replay of a lost request: %+v %v", got, err)
	}
	wantLostOnce := e.events(r.ID, "request_authority_lost")
	if wantLostOnce != 1 {
		t.Fatalf("events: %d", wantLostOnce)
	}

	// A claimed or completed request is released by a replay too.
	for _, state := range []string{RequestStateClaimed, RequestStateCompleted} {
		p := e.shared(e.prn())
		b := e.member(p)
		_, askGrant := e.allow(p, b)
		in := askInput(p, b)
		r, err := e.s.Ask(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		if state == RequestStateClaimed {
			e.claim(r)
		} else {
			e.seedReply(r.ID, state)
		}
		if got, err := e.s.Ask(ctx, in); err != nil || got.State != state || got.Question != in.Question {
			t.Fatalf("replay of a %s request: %+v %v", state, got, err)
		}
		if _, _, err := e.s.RevokeGrant(ctx, askGrant.ID, p.OwnerPrincipal, false); err != nil {
			t.Fatal(err)
		}
		got, err := e.s.Ask(ctx, in)
		wantErr(t, err, ErrAuthorityLost)
		if got.Question != "" {
			t.Fatalf("question of a %s request released: %+v", state, got)
		}
		e.wantLost(r.ID)
	}

	// A replay of an ended request needs nothing and has no question.
	p2, b2 := e.pair()
	in2 := askInput(p2, b2)
	r2, err := e.s.Ask(ctx, in2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.CancelRequest(ctx, r2.ID, b2); err != nil {
		t.Fatal(err)
	}
	if got, err := e.s.Ask(ctx, in2); err != nil || !got.Replayed || got.State != RequestStateCancelled || got.Question != "" {
		t.Fatalf("replay of a cancelled request: %+v %v", got, err)
	}
}

// A key that another transaction takes between the lookup and the insert is an
// idempotency conflict, by the name of the constraint.
func TestPGAskUniqueViolationIsIdempotencyConflict(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	r := e.ask(p, b)
	other := e.shared(e.prn())

	tx, err := e.s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	if _, err := tx.Exec(ctx, `INSERT INTO collab_requests
		SELECT (json_populate_record(r, json_build_object('id', 'creq_01ARZ3NDEKTSV4RRFFQ69G5FAV', 'project_id', $2::text,
			'recipient_principal', $3::text, 'idempotency_key', 'raced'))).*
		FROM collab_requests r WHERE id = $1`, r.ID, other.ID, other.OwnerPrincipal); err != nil {
		t.Fatal(err)
	}
	in := askInput(p, b)
	in.IdempotencyKey = "raced"
	done := make(chan error, 1)
	go func() {
		_, err := e.s.Ask(ctx, in)
		done <- err
	}()
	e.waitForLockWaiter()
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	wantErr(t, recv(t, done), ErrIdempotencyConflict)
}

// Looking a request up, like discovering projects, takes a pool connection
// before there is a fence. Stalled lookups of a bounded call leave the reserved
// connections to a revocation all the same.
//
// This is not a race against the machine: the revocation starts once every call
// either has given up or holds a connection, and stalled calls keep theirs far
// longer than it is allowed to take, so one that waits for them fails.
func TestPGStalledLookupsLeaveRoomForRevoke(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	r := e.ask(p, b)
	other, c := e.pair()
	elsewhere := e.shared(e.prn())
	params := maps.Clone(e.params)
	params["pool_max_conns"] = "4"
	for name, call := range map[string]func(s *Store) error{
		"status": func(s *Store) error { _, err := s.RequestStatus(ctx, r.ID, b); return err },
		"claim": func(s *Store) error {
			_, err := s.Claim(ctx, ClaimInput{RequestID: r.ID, Recipient: p.OwnerPrincipal, IdempotencyKey: key()})
			return err
		},
		"start": func(s *Store) error { _, err := s.StartRequest(ctx, r.ID, p.OwnerPrincipal, 1); return err },
		"inbox": func(s *Store) error { _, err := s.Inbox(ctx, p.OwnerPrincipal); return err },
		"ask":   func(s *Store) error { _, err := s.Ask(ctx, askInput(other, c)); return err },
		"purge": func(s *Store) error { _, err := s.PurgeRequestContent(ctx); return err },
	} {
		t.Run(name, func(t *testing.T) {
			s := e.store(params, WithInbox(), WithSnapshotGate(e.gate))
			s.EnableAskOperation()
			s.timeout = time.Minute // how long a stalled lookup keeps its connection
			tx, err := e.s.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(context.Background()) }()
			grant := e.grantOp(elsewhere, e.member(elsewhere), OperationQuery, time.Hour)
			if _, err := tx.Exec(ctx, `LOCK TABLE collab_requests IN ACCESS EXCLUSIVE MODE`); err != nil {
				t.Fatal(err)
			}
			const calls = 8
			done := make(chan error, calls)
			for range calls {
				go func() { done <- call(s) }()
			}
			e.waitForLockWaiter()
			// Settled: each call has returned or holds a connection, or there is
			// no connection left to hold.
			var held int
			for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(10 * time.Millisecond) {
				returned := len(done)
				held = int(s.pool.Stat().AcquiredConns())
				if returned+held >= calls || held == int(s.pool.Config().MaxConns) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("calls did not settle: %d returned, %d connections held", returned, held)
				}
			}
			if held > 2 {
				t.Errorf("connections held by stalled lookups = %d, want at most 2", held)
			}
			// Far beyond what a loaded machine needs, far below what a stalled
			// lookup holds on for.
			rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			if _, _, err := s.RevokeGrant(rctx, grant.ID, elsewhere.OwnerPrincipal, false); err != nil {
				t.Errorf("revoke beside stalled lookups: %v", err)
			}
			if len(done) == calls {
				t.Error("no lookup was still stalled beside the revocation")
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			for range calls {
				<-done
			}
		})
	}
}

// The wait for the slot of a lookup and for the slots of the fence after it is
// one wait of the call.
func TestPGLookupAndFenceShareOneSlotWait(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	in := askInput(p, b)
	r, err := e.s.Ask(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	busy := e.shared(e.prn())
	params := maps.Clone(e.params)
	params["pool_max_conns"] = "4"
	for name, call := range map[string]func(s *Store) error{
		"on a request": func(s *Store) error { _, err := s.RequestStatus(ctx, r.ID, b); return err },
		"ask":          func(s *Store) error { _, err := s.Ask(ctx, in); return err },
	} {
		t.Run(name, func(t *testing.T) {
			s := e.store(params, WithInbox(), WithSnapshotGate(e.gate))
			s.EnableAskOperation()
			own, global := hold(t, s, p.ID, fenceBounded), hold(t, s, busy.ID, fenceBounded)
			defer own.finish(t)
			start := time.Now()
			done := make(chan error, 1)
			go func() { done <- call(s) }()
			time.Sleep(fenceSlotWait * 3 / 5)
			global.finish(t)
			wantErr(t, recv(t, done), ErrBusy)
			if took := time.Since(start); took > fenceSlotWait*7/5 {
				t.Fatalf("the call waited %s for slots, more than once %s", took, fenceSlotWait)
			}
		})
	}
}

// Someone who has no relation to a project learns nothing from a lock or a slot
// that is held on it: the answer is the one of an unknown id.
func TestPGAskTellsAStrangerNothing(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	in := askInput(p, b)
	if _, err := e.s.Ask(ctx, in); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.RemoveMember(ctx, p.ID, b, p.OwnerPrincipal); err != nil {
		t.Fatal(err)
	}
	member := e.sender(p)
	unknown, err := newID(projectPrefix, e.clock())
	if err != nil {
		t.Fatal(err)
	}
	_, wantUnknown := e.s.Ask(ctx, AskInput{ProjectID: unknown, Sender: e.prn(), Question: "?", IdempotencyKey: key()})
	wantErr(t, wantUnknown, ErrNotFound)
	stranger := func(s *Store, sender, k string) {
		t.Helper()
		x := askInput(p, sender)
		x.IdempotencyKey = k
		_, err := s.Ask(ctx, x)
		if !errors.Is(err, ErrNotFound) || err.Error() != wantUnknown.Error() {
			t.Errorf("stranger: %v, want %v", err, wantUnknown)
		}
	}
	closed := e.replica(false)
	// A key binds its own sender to its own project only.
	elsewhere, d := e.pair()
	other := askInput(elsewhere, d)
	if _, err := e.s.Ask(ctx, other); err != nil {
		t.Fatal(err)
	}
	slot := hold(t, e.s, p.ID, fenceBounded)
	stranger(e.s, e.prn(), key())
	slot.finish(t)
	row := e.lockRow(p.ID)
	stranger(e.s, e.prn(), key())
	stranger(e.s, e.prn(), in.IdempotencyKey)
	stranger(e.s, d, other.IdempotencyKey)
	// A removed sender is a stranger under every key but those of its requests.
	stranger(e.s, b, key())
	// A member is told that the project is busy, and a key of a request keeps
	// its sender bound to it.
	_, err = e.s.Ask(ctx, askInput(p, member))
	wantErr(t, err, ErrBusy)
	_, err = e.s.Ask(ctx, in)
	wantErr(t, err, ErrBusy)
	if err := row.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// Nor from a store that does not allow asking.
	stranger(closed, e.prn(), key())
	_, err = e.s.Ask(ctx, in)
	wantErr(t, err, ErrAuthorityLost)
	// The owner is no stranger.
	_, err = e.s.Ask(ctx, askInput(p, p.OwnerPrincipal))
	wantErr(t, err, ErrAccessDenied)
}

// A de-escalation takes no slot, for the lookup of its request either: it runs
// while bounded calls hold all of them.
func TestPGDeescalationLooksUpWithoutASlot(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	refused, cancelled := e.ask(p, b), e.ask(p, b)
	params := maps.Clone(e.params)
	params["pool_max_conns"] = "4"
	s := e.store(params, WithInbox(), WithSnapshotGate(e.gate))
	first, second := hold(t, s, e.shared(e.prn()).ID, fenceBounded), hold(t, s, e.shared(e.prn()).ID, fenceBounded)
	defer first.finish(t)
	defer second.finish(t)
	if _, err := s.RefuseRequest(ctx, refused.ID, p.OwnerPrincipal, RefusalDeclined); err != nil {
		t.Errorf("refuse: %v", err)
	}
	if _, err := s.CancelRequest(ctx, cancelled.ID, b); err != nil {
		t.Errorf("cancel: %v", err)
	}
}
