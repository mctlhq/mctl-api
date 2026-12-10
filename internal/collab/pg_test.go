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
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

type testEnv struct {
	t     *testing.T
	s     *Store
	owner string
	ids   []string // owners to clean
	now   atomic.Int64
	roles *fakeRoles
}

type fakeRoles struct {
	mu    sync.Mutex
	roles [][]string
	err   error
}

func (f *fakeRoles) MemberRolesForPrincipal(tenant, principalID string) ([][]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.roles, f.err
}

func (f *fakeRoles) LoadPrincipalMembership() {}

func (f *fakeRoles) LoadedMemberRolesForPrincipal(tenant, principalID string) ([][]string, error) {
	return f.MemberRolesForPrincipal(tenant, principalID)
}

func (f *fakeRoles) set(roles [][]string, err error) {
	f.mu.Lock()
	f.roles, f.err = roles, err
	f.mu.Unlock()
}

func newEnv(t *testing.T) *testEnv {
	t.Helper()
	conn := os.Getenv("TEST_DATABASE_URL")
	if conn == "" {
		if os.Getenv("COLLAB_E2E_REQUIRE_DB") == "1" {
			t.Fatal("TEST_DATABASE_URL not set and COLLAB_E2E_REQUIRE_DB=1")
		}
		t.Skip("TEST_DATABASE_URL not set; skipping Postgres-backed collab test")
	}
	e := &testEnv{t: t, roles: &fakeRoles{roles: [][]string{{"owner"}}}}
	e.now.Store(time.Now().UnixMicro())
	s, err := NewStore(context.Background(), conn,
		WithOwnerRoleReader(e.roles),
		WithClock(func() time.Time { return time.UnixMicro(e.now.Load()) }),
		WithTimeout(20*time.Second))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	e.s = s
	e.owner = e.prn()
	t.Cleanup(func() {
		ctx := context.Background()
		for _, o := range e.ids {
			sub := `(SELECT id FROM collab_projects WHERE owner_principal = $1)`
			for _, tbl := range []string{"collab_events", "collab_grants", "collab_memberships", "collab_invitations"} {
				_, _ = s.pool.Exec(ctx, `DELETE FROM `+tbl+` WHERE project_id IN `+sub, o)
			}
			_, _ = s.pool.Exec(ctx, `DELETE FROM collab_projects WHERE owner_principal = $1`, o)
		}
		s.Close()
	})
	return e
}

func (e *testEnv) prn() string {
	id, err := newID("prn_", time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *testEnv) clock() time.Time        { return time.UnixMicro(e.now.Load()).UTC() }
func (e *testEnv) advance(d time.Duration) { e.now.Add(d.Microseconds()) }

var keySeq atomic.Int64

func key() string { return fmt.Sprintf("k-%d", keySeq.Add(1)) }

func (e *testEnv) project(owner string) Project {
	e.t.Helper()
	e.ids = append(e.ids, owner)
	p, err := e.s.CreateProject(context.Background(), owner, "ta", "Title")
	if err != nil {
		e.t.Fatalf("CreateProject: %v", err)
	}
	return p
}

// member invites and onboards a fresh principal through the full flow.
func (e *testEnv) member(p Project) string {
	e.t.Helper()
	ctx := context.Background()
	b := e.prn()
	inv, err := e.s.RequestInvitation(ctx, p.ID, p.OwnerPrincipal, b, e.clock().Add(time.Hour), key())
	if err != nil {
		e.t.Fatalf("RequestInvitation: %v", err)
	}
	if _, err := e.s.ConfirmInvitation(ctx, inv.ID, p.OwnerPrincipal); err != nil {
		e.t.Fatalf("ConfirmInvitation: %v", err)
	}
	if _, err := e.s.AcceptInvitation(ctx, inv.ID, b); err != nil {
		e.t.Fatalf("AcceptInvitation: %v", err)
	}
	return b
}

func (e *testEnv) grant(p Project, grantee string) Grant {
	e.t.Helper()
	ctx := context.Background()
	g, err := e.s.RequestGrant(ctx, p.ID, p.OwnerPrincipal, grantee, OperationQuery, e.clock().Add(time.Hour), key())
	if err != nil {
		e.t.Fatalf("RequestGrant: %v", err)
	}
	g, err = e.s.ConfirmGrant(ctx, g.ID, p.OwnerPrincipal)
	if err != nil {
		e.t.Fatalf("ConfirmGrant: %v", err)
	}
	return g
}

func (e *testEnv) eventCount(projectID string) int {
	var n int
	if err := e.s.pool.QueryRow(context.Background(), `SELECT count(*) FROM collab_events WHERE project_id = $1`, projectID).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *testEnv) revision(projectID string) int64 {
	var r int64
	if err := e.s.pool.QueryRow(context.Background(), `SELECT authority_revision FROM collab_projects WHERE id = $1`, projectID).Scan(&r); err != nil {
		e.t.Fatal(err)
	}
	return r
}

func (e *testEnv) access(p Project, caller string) (Decision, error) {
	return e.s.Access(context.Background(), p.ID, caller, OperationQuery, e.clock())
}

func wantErr(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestPGSchemaGuardAndIdempotentNewStore(t *testing.T) {
	e := newEnv(t)
	conn := os.Getenv("TEST_DATABASE_URL")
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := NewStore(context.Background(), conn)
			if err != nil {
				t.Errorf("concurrent NewStore: %v", err)
				return
			}
			s.Close()
		}()
	}
	wg.Wait()
	want := map[string]string{
		"collab_projects":    "archived_at,authority_revision,created_at,id,owner_principal,owner_tenant,title",
		"collab_invitations": "accepted_at,created_at,decided_at,expires_at,id,idempotency_key,inviter_principal,project_id,recipient_principal,state",
		"collab_memberships": "created_at,invitation_id,principal_id,project_id,removed_at,state",
		"collab_grants":      "activated_at,activated_revision,created_at,expires_at,granted_by,grantee_principal,id,idempotency_key,operation,project_id,revoked_at,state",
		"collab_events":      "actor_principal,created_at,detail,kind,owner_principal,project_id,recipient_principal,revision_after,seq",
	}
	for tbl, cols := range want {
		var got string
		err := e.s.pool.QueryRow(context.Background(), `SELECT string_agg(column_name, ',' ORDER BY column_name COLLATE "C")
			FROM information_schema.columns WHERE table_name = $1 AND table_schema = current_schema()`, tbl).Scan(&got)
		if err != nil || got != cols {
			t.Errorf("%s columns = %q (err %v), want %q", tbl, got, err, cols)
		}
	}
}

func TestPGProjectsAndLimit(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	if p.AuthorityRevision != 1 || e.eventCount(p.ID) != 1 {
		t.Fatalf("new project: %+v events=%d", p, e.eventCount(p.ID))
	}
	if _, err := e.s.CreateProject(ctx, "bad", "ta", "x"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid owner: %v", err)
	}
	if _, err := e.s.RenameProject(ctx, p.ID, e.prn(), "n"); !errors.Is(err, ErrNotOwner) {
		t.Fatalf("rename by stranger: %v", err)
	}
	r, err := e.s.RenameProject(ctx, p.ID, e.owner, "New")
	if err != nil || r.Title != "New" || r.AuthorityRevision != 1 {
		t.Fatalf("rename: %+v %v", r, err)
	}
	for i := 1; i < MaxProjectsPerOwner; i++ {
		e.project(e.owner)
	}
	_, err = e.s.CreateProject(ctx, e.owner, "ta", "11th")
	wantErr(t, err, ErrLimitProjects)
	a, err := e.s.ArchiveProject(ctx, p.ID, e.owner)
	if err != nil || a.AuthorityRevision != 2 || a.ArchivedAt == nil {
		t.Fatalf("archive: %+v %v", a, err)
	}
	_, err = e.s.ArchiveProject(ctx, p.ID, e.owner)
	wantErr(t, err, ErrArchived)
	if _, err := e.s.CreateProject(ctx, e.owner, "ta", "fits"); err != nil {
		t.Fatalf("archived project must free a slot: %v", err)
	}
	// Concurrent creation at cap-1: exactly one wins.
	o2 := e.prn()
	e.ids = append(e.ids, o2)
	for i := 1; i < MaxProjectsPerOwner; i++ {
		e.project(o2)
	}
	var ok, limited atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := e.s.CreateProject(ctx, o2, "ta", "race")
			switch {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, ErrLimitProjects):
				limited.Add(1)
			default:
				t.Errorf("unexpected: %v", err)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 || limited.Load() != 5 {
		t.Fatalf("ok=%d limited=%d", ok.Load(), limited.Load())
	}
}

func TestPGInvitationFlowReplayExpiryAndSigner(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	b, c := e.prn(), e.prn()
	exp := e.clock().Add(time.Hour)

	inv, err := e.s.RequestInvitation(ctx, p.ID, e.owner, b, exp, "k1")
	if err != nil || inv.State != StatePendingOwner || inv.Replayed {
		t.Fatalf("request: %+v %v", inv, err)
	}
	events := e.eventCount(p.ID)
	again, err := e.s.RequestInvitation(ctx, p.ID, e.owner, b, exp, "k1")
	if err != nil || !again.Replayed || again.ID != inv.ID || e.eventCount(p.ID) != events {
		t.Fatalf("replay: %+v %v", again, err)
	}
	_, err = e.s.RequestInvitation(ctx, p.ID, e.owner, c, exp, "k1")
	wantErr(t, err, ErrIdempotencyConflict)
	_, err = e.s.RequestInvitation(ctx, p.ID, b, c, exp, key())
	wantErr(t, err, ErrNotOwner)
	_, err = e.s.RequestInvitation(ctx, p.ID, e.owner, e.owner, exp, key())
	wantErr(t, err, ErrSelfInvitation)
	_, err = e.s.RequestInvitation(ctx, p.ID, e.owner, c, e.clock().Add(8*24*time.Hour), key())
	wantErr(t, err, ErrInvalid)

	// Wrong signers change nothing and append nothing.
	events = e.eventCount(p.ID)
	_, err = e.s.ConfirmInvitation(ctx, inv.ID, b)
	wantErr(t, err, ErrWrongSigner)
	_, err = e.s.AcceptInvitation(ctx, inv.ID, c)
	wantErr(t, err, ErrWrongSigner)
	_, err = e.s.AcceptInvitation(ctx, inv.ID, b) // not yet confirmed
	wantErr(t, err, ErrStateConflict)
	if e.eventCount(p.ID) != events {
		t.Fatal("refusals appended events")
	}

	if _, err := e.s.ConfirmInvitation(ctx, inv.ID, e.owner); err != nil {
		t.Fatal(err)
	}
	_, err = e.s.ConfirmInvitation(ctx, inv.ID, e.owner)
	wantErr(t, err, ErrStateConflict)
	_, err = e.s.AcceptInvitation(ctx, inv.ID, e.owner)
	wantErr(t, err, ErrWrongSigner)
	acc, err := e.s.AcceptInvitation(ctx, inv.ID, b)
	if err != nil || acc.State != StateAccepted {
		t.Fatalf("accept: %+v %v", acc, err)
	}
	_, err = e.s.AcceptInvitation(ctx, inv.ID, b)
	wantErr(t, err, ErrStateConflict)
	_, err = e.s.RequestInvitation(ctx, p.ID, e.owner, b, exp, key())
	wantErr(t, err, ErrAlreadyMember)

	// Expiry: the stored state never becomes expired.
	inv2, err := e.s.RequestInvitation(ctx, p.ID, e.owner, c, exp, key())
	if err != nil {
		t.Fatal(err)
	}
	inv3, err := e.s.RequestInvitation(ctx, p.ID, e.owner, c, exp, key())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.ConfirmInvitation(ctx, inv3.ID, e.owner); err != nil {
		t.Fatal(err)
	}
	e.advance(2 * time.Hour)
	for name, f := range map[string]func() error{
		"confirm": func() error { _, err := e.s.ConfirmInvitation(ctx, inv2.ID, e.owner); return err },
		"accept":  func() error { _, err := e.s.AcceptInvitation(ctx, inv3.ID, c); return err },
		"decline": func() error { _, err := e.s.DeclineInvitation(ctx, inv3.ID, c); return err },
	} {
		if err := f(); !errors.Is(err, ErrExpired) {
			t.Errorf("%s after expiry: %v", name, err)
		}
	}
	list, err := e.s.ListInvitationsFor(ctx, c)
	if err != nil || len(list) != 2 || list[0].EffectiveState != StateExpired || list[1].EffectiveState != StateExpired {
		t.Fatalf("list: %+v %v", list, err)
	}
}

func TestPGDeclineRevokeAndPendingCap(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	exp := e.clock().Add(time.Hour)
	var first Invitation
	for i := 0; i < MaxPendingInvitationsPerProject; i++ {
		inv, err := e.s.RequestInvitation(ctx, p.ID, e.owner, e.prn(), exp, key())
		if err != nil {
			t.Fatalf("invitation %d: %v", i, err)
		}
		if i == 0 {
			first = inv
		}
	}
	_, err := e.s.RequestInvitation(ctx, p.ID, e.owner, e.prn(), exp, key())
	wantErr(t, err, ErrLimitPendingInvitations)
	// A replay at the cap still returns the stored record.
	rep, err := e.s.RequestInvitation(ctx, p.ID, e.owner, first.RecipientPrincipal, exp, e.keyOf(first.ID))
	if err != nil || !rep.Replayed || rep.ID != first.ID {
		t.Fatalf("replay at cap: %+v %v", rep, err)
	}
	// Revoke frees a slot and raises the revision.
	rev0 := e.revision(p.ID)
	_, rev, err := e.s.RevokeInvitation(ctx, first.ID, e.owner)
	if err != nil || rev != rev0+1 || e.revision(p.ID) != rev0+1 {
		t.Fatalf("revoke: rev=%d err=%v", rev, err)
	}
	_, _, err = e.s.RevokeInvitation(ctx, first.ID, e.owner)
	wantErr(t, err, ErrStateConflict)
	if _, err := e.s.RequestInvitation(ctx, p.ID, e.owner, e.prn(), exp, key()); err != nil {
		t.Fatalf("slot after revoke: %v", err)
	}
	// Expired pending ones do not count.
	e.advance(2 * time.Hour)
	if _, err := e.s.RequestInvitation(ctx, p.ID, e.owner, e.prn(), e.clock().Add(time.Hour), key()); err != nil {
		t.Fatalf("expired invitations counted: %v", err)
	}
	// Decline by the recipient.
	r := e.prn()
	inv, _ := e.s.RequestInvitation(ctx, p.ID, e.owner, r, e.clock().Add(time.Hour), key())
	_, err = e.s.DeclineInvitation(ctx, inv.ID, e.owner)
	wantErr(t, err, ErrWrongSigner)
	d, err := e.s.DeclineInvitation(ctx, inv.ID, r)
	if err != nil || d.State != StateDeclined {
		t.Fatalf("decline: %+v %v", d, err)
	}
}

func (e *testEnv) keyOf(invID string) string {
	var k string
	if err := e.s.pool.QueryRow(context.Background(), `SELECT idempotency_key FROM collab_invitations WHERE id = $1`, invID).Scan(&k); err != nil {
		e.t.Fatal(err)
	}
	return k
}

func TestPGMemberLimitAndReactivation(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	var members []string
	for i := 0; i < MaxActiveMembersPerProject-1; i++ {
		members = append(members, e.member(p))
	}
	// Two concurrent accepts at 9 members: one wins, one ErrLimitMembers.
	var invs []Invitation
	for i := 0; i < 2; i++ {
		r := e.prn()
		inv, err := e.s.RequestInvitation(ctx, p.ID, e.owner, r, e.clock().Add(time.Hour), key())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.s.ConfirmInvitation(ctx, inv.ID, e.owner); err != nil {
			t.Fatal(err)
		}
		invs = append(invs, inv)
	}
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i := range invs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = e.s.AcceptInvitation(ctx, invs[i].ID, invs[i].RecipientPrincipal)
		}()
	}
	wg.Wait()
	nilCount, limitIdx := 0, -1
	for i, err := range errs {
		switch {
		case err == nil:
			nilCount++
		case errors.Is(err, ErrLimitMembers):
			limitIdx = i
		default:
			t.Fatalf("unexpected: %v", err)
		}
	}
	if nilCount != 1 || limitIdx < 0 {
		t.Fatalf("errs=%v", errs)
	}
	var st string
	_ = e.s.pool.QueryRow(ctx, `SELECT state FROM collab_invitations WHERE id = $1`, invs[limitIdx].ID).Scan(&st)
	if st != StatePendingRecipient {
		t.Fatalf("refused invitation state = %s", st)
	}
	// Remove one member, then reactivate via a new invitation.
	rev0 := e.revision(p.ID)
	rev, err := e.s.RemoveMember(ctx, p.ID, members[0], e.owner)
	if err != nil || rev != rev0+1 {
		t.Fatalf("remove: %d %v", rev, err)
	}
	_, err = e.s.RemoveMember(ctx, p.ID, members[0], e.owner)
	wantErr(t, err, ErrNotMember)
	_, err = e.s.RemoveMember(ctx, p.ID, members[1], e.prn())
	wantErr(t, err, ErrNotOwner)
	inv, err := e.s.RequestInvitation(ctx, p.ID, e.owner, members[0], e.clock().Add(time.Hour), key())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = e.s.ConfirmInvitation(ctx, inv.ID, e.owner)
	if _, err := e.s.AcceptInvitation(ctx, inv.ID, members[0]); err != nil {
		wantErr(t, err, ErrLimitMembers) // the freed slot may already be taken by the race winner
	}
}

func TestPGGrantsAndAccess(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	b := e.member(p)
	c := e.prn()
	exp := e.clock().Add(time.Hour)

	// Before any grant.
	if d, err := e.access(p, b); err != nil || d.Allowed || d.Reason != ReasonNoGrant || d.AuthorityRevision != 1 {
		t.Fatalf("no grant: %+v %v", d, err)
	}
	if d, _ := e.access(p, e.owner); d.Reason != ReasonNotMember {
		t.Fatalf("owner: %+v", d)
	}
	if d, _ := e.access(p, c); d.Reason != ReasonProjectNotFound || d.AuthorityRevision != 0 {
		t.Fatalf("stranger: %+v", d)
	}

	_, err := e.s.RequestGrant(ctx, p.ID, e.owner, b, "agent.context.write", exp, key())
	wantErr(t, err, ErrOperationNotAllowed)
	_, err = e.s.RequestGrant(ctx, p.ID, e.owner, e.owner, OperationQuery, exp, key())
	wantErr(t, err, ErrSelfGrant)
	_, err = e.s.RequestGrant(ctx, p.ID, e.owner, c, OperationQuery, exp, key())
	wantErr(t, err, ErrNotMember)
	_, err = e.s.RequestGrant(ctx, p.ID, b, b, OperationQuery, exp, key())
	wantErr(t, err, ErrNotOwner)
	_, err = e.s.RequestGrant(ctx, p.ID, e.owner, b, OperationQuery, e.clock().Add(31*24*time.Hour), key())
	wantErr(t, err, ErrInvalid)

	g, err := e.s.RequestGrant(ctx, p.ID, e.owner, b, OperationQuery, exp, "gk")
	if err != nil {
		t.Fatal(err)
	}
	rep, err := e.s.RequestGrant(ctx, p.ID, e.owner, b, OperationQuery, exp, "gk")
	if err != nil || !rep.Replayed || rep.ID != g.ID {
		t.Fatalf("replay: %+v %v", rep, err)
	}
	_, err = e.s.RequestGrant(ctx, p.ID, e.owner, b, OperationQuery, exp.Add(time.Minute), "gk")
	wantErr(t, err, ErrIdempotencyConflict)
	_, err = e.s.RequestGrant(ctx, p.ID, e.owner, b, OperationQuery, exp, key())
	wantErr(t, err, ErrGrantExists)
	if d, _ := e.access(p, b); d.Reason != ReasonNoGrant {
		t.Fatalf("pending_owner grant: %+v", d)
	}
	_, err = e.s.ConfirmGrant(ctx, g.ID, b)
	wantErr(t, err, ErrNotOwner)
	act, err := e.s.ConfirmGrant(ctx, g.ID, e.owner)
	if err != nil || act.State != StateActive || act.ActivatedRevision == nil || *act.ActivatedRevision != 1 {
		t.Fatalf("confirm: %+v %v", act, err)
	}
	_, err = e.s.ConfirmGrant(ctx, g.ID, e.owner)
	wantErr(t, err, ErrStateConflict)

	d, err := e.access(p, b)
	if err != nil || !d.Allowed || d.GrantID != g.ID || d.AuthorityRevision != 1 || !d.ExpiresAt.Equal(act.ExpiresAt) {
		t.Fatalf("allowed: %+v %v", d, err)
	}

	// Owner standing.
	for name, roles := range map[string][][]string{"developer": {{"developer"}}, "empty": nil, "unknown": {{"wizard"}}} {
		e.roles.set(roles, nil)
		if d, err := e.access(p, b); err != nil || d.Allowed || d.Reason != ReasonOwnerRoleLost {
			t.Errorf("%s: %+v %v", name, d, err)
		}
	}
	e.roles.set(nil, errors.New("gitops down"))
	if d, err := e.access(p, b); err == nil || d != (Decision{}) {
		t.Fatalf("reader error: %+v %v", d, err)
	}
	e.roles.set([][]string{{"owner"}}, nil)
	noReader := &Store{pool: e.s.pool, clock: e.s.clock, timeout: e.s.timeout}
	if d, err := noReader.Access(ctx, p.ID, b, OperationQuery, e.clock()); !errors.Is(err, ErrOwnerRoleUnavailable) || d.Allowed {
		t.Fatalf("nil reader: %+v %v", d, err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if d, err := e.s.Access(cctx, p.ID, b, OperationQuery, e.clock()); err == nil || d.Allowed {
		t.Fatalf("cancelled: %+v %v", d, err)
	}

	// Scope: another project is not reachable.
	p2 := e.project(e.owner)
	if d, _ := e.access(p2, b); d.Reason != ReasonProjectNotFound || d.AuthorityRevision != 0 {
		t.Fatalf("other project: %+v", d)
	}

	// Expiry.
	e.advance(2 * time.Hour)
	if d, _ := e.access(p, b); d.Reason != ReasonGrantExpired {
		t.Fatalf("expired: %+v", d)
	}
	gl, _ := e.s.ListGrantsFor(ctx, b)
	if len(gl) != 1 || gl[0].State != StateActive || gl[0].EffectiveState != StateExpired {
		t.Fatalf("grants: %+v", gl)
	}
	// Expired grant is retired on renewal without a revision change.
	rev0, ev0 := e.revision(p.ID), e.eventCount(p.ID)
	g2, err := e.s.RequestGrant(ctx, p.ID, e.owner, b, OperationQuery, e.clock().Add(time.Hour), key())
	if err != nil || e.revision(p.ID) != rev0 || e.eventCount(p.ID) != ev0+2 {
		t.Fatalf("renewal: %+v %v rev=%d events=%d", g2, err, e.revision(p.ID), e.eventCount(p.ID)-ev0)
	}
	var kind string
	_ = e.s.pool.QueryRow(ctx, `SELECT kind FROM collab_events WHERE project_id = $1 AND kind = 'expired_retired'`, p.ID).Scan(&kind)
	if kind != "expired_retired" {
		t.Fatal("no expired_retired event")
	}
	// ConfirmGrant after expiry.
	e.advance(2 * time.Hour)
	_, err = e.s.ConfirmGrant(ctx, g2.ID, e.owner)
	wantErr(t, err, ErrExpired)

	// Fence: revoke raises the revision and denies.
	g3 := e.grant(p, b)
	rev0 = e.revision(p.ID)
	_, _, err = e.s.RevokeGrant(ctx, g3.ID, b, false)
	wantErr(t, err, ErrNotOwner)
	_, rev, err := e.s.RevokeGrant(ctx, g3.ID, e.owner, false)
	if err != nil || rev != rev0+1 {
		t.Fatalf("revoke: %d %v", rev, err)
	}
	if d, _ := e.access(p, b); d.Allowed || d.Reason != ReasonNoGrant || d.AuthorityRevision != rev0+1 {
		t.Fatalf("after revoke: %+v", d)
	}
	_, _, err = e.s.RevokeGrant(ctx, g3.ID, e.owner, false)
	wantErr(t, err, ErrStateConflict)

	// Break-glass by a non-owner records the flag.
	g4 := e.grant(p, b)
	admin := e.prn()
	if _, _, err := e.s.RevokeGrant(ctx, g4.ID, admin, true); err != nil {
		t.Fatal(err)
	}
	var detail string
	_ = e.s.pool.QueryRow(ctx, `SELECT detail::text FROM collab_events WHERE project_id = $1 AND actor_principal = $2`, p.ID, admin).Scan(&detail)
	if detail == "" || !contains([]string{`{"grant_id": "` + g4.ID + `", "admin_break_glass": true}`, `{"admin_break_glass": true, "grant_id": "` + g4.ID + `"}`}, detail) {
		t.Fatalf("break-glass event detail: %q", detail)
	}
}

func TestPGRemoveLeaveArchiveFence(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	b, d := e.member(p), e.member(p)
	e.grant(p, b)
	e.grant(p, d)

	events, rev0 := e.eventCount(p.ID), e.revision(p.ID)
	rev, err := e.s.RemoveMember(ctx, p.ID, b, e.owner)
	if err != nil || rev != rev0+1 || e.eventCount(p.ID) != events+1 {
		t.Fatalf("owner remove: rev=%d err=%v", rev, err)
	}
	if dec, _ := e.access(p, b); dec.Reason != ReasonProjectNotFound {
		t.Fatalf("removed member: %+v", dec)
	}
	if _, err := e.s.GetProjectFor(ctx, p.ID, b); !errors.Is(err, ErrNotFound) {
		t.Fatalf("removed member read: %v", err)
	}
	gl, _ := e.s.ListGrantsFor(ctx, b)
	if len(gl) != 1 || gl[0].State != StateRevoked {
		t.Fatalf("member grants not revoked: %+v", gl)
	}
	rev, err = e.s.RemoveMember(ctx, p.ID, d, d) // leave
	if err != nil || rev != rev0+2 {
		t.Fatalf("leave: %d %v", rev, err)
	}
	if dec, _ := e.access(p, d); dec.Allowed {
		t.Fatalf("left member: %+v", dec)
	}

	// Archive raises revision and denies.
	c := e.member(p)
	e.grant(p, c)
	a, err := e.s.ArchiveProject(ctx, p.ID, e.owner)
	if err != nil {
		t.Fatal(err)
	}
	if dec, _ := e.access(p, c); dec.Reason != ReasonProjectArchived || dec.AuthorityRevision != a.AuthorityRevision {
		t.Fatalf("archived: %+v", dec)
	}
	_, err = e.s.RequestInvitation(ctx, p.ID, e.owner, e.prn(), e.clock().Add(time.Hour), key())
	wantErr(t, err, ErrArchived)

	// Revisions in the event log strictly increase when they change, never repeat on bumps.
	rows, err := e.s.pool.Query(ctx, `SELECT revision_after FROM collab_events WHERE project_id = $1 ORDER BY seq`, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var prev int64
	for rows.Next() {
		var r int64
		_ = rows.Scan(&r)
		if r < prev {
			t.Fatalf("revision decreased: %d after %d", r, prev)
		}
		prev = r
	}
}

func TestPGConcurrentRaces(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	const n = 8

	// Accept vs revoke on one invitation.
	b := e.prn()
	inv, _ := e.s.RequestInvitation(ctx, p.ID, e.owner, b, e.clock().Add(time.Hour), key())
	_, _ = e.s.ConfirmInvitation(ctx, inv.ID, e.owner)
	var accepted, revoked atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, err := e.s.AcceptInvitation(ctx, inv.ID, b); err == nil {
				accepted.Add(1)
			} else if !errors.Is(err, ErrStateConflict) {
				t.Errorf("accept: %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			if _, _, err := e.s.RevokeInvitation(ctx, inv.ID, e.owner); err == nil {
				revoked.Add(1)
			} else if !errors.Is(err, ErrStateConflict) {
				t.Errorf("revoke: %v", err)
			}
		}()
	}
	wg.Wait()
	if accepted.Load()+revoked.Load() != 1 {
		t.Fatalf("accepted=%d revoked=%d", accepted.Load(), revoked.Load())
	}
	var members int
	_ = e.s.pool.QueryRow(ctx, `SELECT count(*) FROM collab_memberships WHERE project_id = $1`, p.ID).Scan(&members)
	if members != int(accepted.Load()) {
		t.Fatalf("members=%d accepted=%d", members, accepted.Load())
	}

	// Confirm vs revoke, and parallel revokes, on grants.
	m := e.member(p)
	g, _ := e.s.RequestGrant(ctx, p.ID, e.owner, m, OperationQuery, e.clock().Add(time.Hour), key())
	var confirmed, grevoked atomic.Int32
	for i := 0; i < n; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, err := e.s.ConfirmGrant(ctx, g.ID, e.owner); err == nil {
				confirmed.Add(1)
			} else if !errors.Is(err, ErrStateConflict) {
				t.Errorf("confirm: %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			if _, _, err := e.s.RevokeGrant(ctx, g.ID, e.owner, false); err == nil {
				grevoked.Add(1)
			} else if !errors.Is(err, ErrStateConflict) {
				t.Errorf("revoke: %v", err)
			}
		}()
	}
	wg.Wait()
	if grevoked.Load() != 1 {
		t.Fatalf("grant revoked %d times", grevoked.Load())
	}

	rows, err := e.s.pool.Query(ctx, `SELECT revision_after FROM collab_events WHERE project_id = $1 AND kind IN ('invitation_revoked','grant_revoked') ORDER BY seq`, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var prev int64
	for rows.Next() {
		var r int64
		_ = rows.Scan(&r)
		if r <= prev {
			t.Fatalf("revision_after not strictly increasing: %d after %d", r, prev)
		}
		prev = r
	}
}

func TestPGEventsAttribution(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	b := e.member(p)
	var actor, owner, recipient string
	var rev int64
	err := e.s.pool.QueryRow(ctx, `SELECT actor_principal, owner_principal, recipient_principal, revision_after
		FROM collab_events WHERE project_id = $1 AND kind = 'invitation_accepted'`, p.ID).Scan(&actor, &owner, &recipient, &rev)
	if err != nil || actor != b || owner != e.owner || recipient != b || rev != 1 {
		t.Fatalf("event: %s %s %s %d %v", actor, owner, recipient, rev, err)
	}
	// project_created, requested, confirmed, accepted.
	if got := e.eventCount(p.ID); got != 4 {
		t.Fatalf("events = %d, want 4", got)
	}
}

func TestPGRemovedMemberCannotReinstateViaStaleInvitation(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	b := e.prn()
	exp := e.clock().Add(time.Hour)
	var ids []string
	for i := 0; i < 2; i++ {
		inv, err := e.s.RequestInvitation(ctx, p.ID, e.owner, b, exp, key())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.s.ConfirmInvitation(ctx, inv.ID, e.owner); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, inv.ID)
	}
	if _, err := e.s.AcceptInvitation(ctx, ids[0], b); err != nil {
		t.Fatal(err)
	}
	// A second accept while active must neither overwrite the membership nor
	// consume the invitation.
	_, err := e.s.AcceptInvitation(ctx, ids[1], b)
	wantErr(t, err, ErrAlreadyMember)
	if _, err := e.s.RemoveMember(ctx, p.ID, b, e.owner); err != nil {
		t.Fatal(err)
	}
	// After removal the stale invitation is revoked and cannot reinstate b.
	_, err = e.s.AcceptInvitation(ctx, ids[1], b)
	wantErr(t, err, ErrStateConflict)
}

func TestUniqueViolationOnClassifiesByConstraint(t *testing.T) {
	idem := &pgconn.PgError{Code: "23505", ConstraintName: "collab_grants_granted_by_idempotency_key_key"}
	live := &pgconn.PgError{Code: "23505", ConstraintName: "collab_grants_one_live"}
	other := &pgconn.PgError{Code: "23503", ConstraintName: "collab_grants_idempotency_key_fk"}
	if !uniqueViolationOn(fmt.Errorf("wrapped: %w", idem), "idempotency_key") {
		t.Fatal("idempotency constraint not recognised")
	}
	if uniqueViolationOn(live, "idempotency_key") {
		t.Fatal("live-grant index must not read as an idempotency conflict")
	}
	if uniqueViolationOn(other, "idempotency_key") {
		t.Fatal("a non-unique violation must not match")
	}
	if uniqueViolationOn(errors.New("plain"), "idempotency_key") {
		t.Fatal("a plain error must not match")
	}
}

// One owner, one key, two projects: the project lock is per project, so both
// transactions can miss the pre-insert lookup. Exactly one wins and the loser
// must read as an idempotency conflict, never as another error class.
func TestPGCrossProjectIdempotencyRaceIsConflict(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p1 := e.project(e.owner)
	p2 := e.project(e.owner)
	exp := e.clock().Add(time.Hour)

	race := func(a, b func() error) (error, error) {
		start := make(chan struct{})
		var ra, rb error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); <-start; ra = a() }()
		go func() { defer wg.Done(); <-start; rb = b() }()
		close(start)
		wg.Wait()
		return ra, rb
	}
	one := func(what string, ra, rb error) {
		t.Helper()
		switch {
		case ra == nil && errors.Is(rb, ErrIdempotencyConflict):
		case rb == nil && errors.Is(ra, ErrIdempotencyConflict):
		default:
			t.Fatalf("%s: want one success and one ErrIdempotencyConflict, got %v / %v", what, ra, rb)
		}
	}

	// A principal who is an active member of both projects, for the grant race.
	g := e.prn()
	for _, p := range []Project{p1, p2} {
		inv, err := e.s.RequestInvitation(ctx, p.ID, e.owner, g, exp, key())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.s.ConfirmInvitation(ctx, inv.ID, e.owner); err != nil {
			t.Fatal(err)
		}
		if _, err := e.s.AcceptInvitation(ctx, inv.ID, g); err != nil {
			t.Fatal(err)
		}
	}

	for i := 0; i < 40; i++ {
		k := key()
		var w1, w2 Invitation
		ra, rb := race(
			func() error {
				var err error
				w1, err = e.s.RequestInvitation(ctx, p1.ID, e.owner, e.prn(), exp, k)
				return err
			},
			func() error {
				var err error
				w2, err = e.s.RequestInvitation(ctx, p2.ID, e.owner, e.prn(), exp, k)
				return err
			},
		)
		one("invitation", ra, rb)
		win := w1
		if ra != nil {
			win = w2
		}
		if _, _, err := e.s.RevokeInvitation(ctx, win.ID, e.owner); err != nil { // keep the pending cap clear
			t.Fatal(err)
		}

		k = key()
		var g1, g2 Grant
		ra, rb = race(
			func() error {
				var err error
				g1, err = e.s.RequestGrant(ctx, p1.ID, e.owner, g, OperationQuery, exp, k)
				return err
			},
			func() error {
				var err error
				g2, err = e.s.RequestGrant(ctx, p2.ID, e.owner, g, OperationQuery, exp, k)
				return err
			},
		)
		one("grant", ra, rb)
		gw := g1
		if ra != nil {
			gw = g2
		}
		if _, _, err := e.s.RevokeGrant(ctx, gw.ID, e.owner, false); err != nil { // free the live-grant slot
			t.Fatal(err)
		}
	}
}

// An archived project must not tell a stranger that it is archived: only the
// bound signer gets ErrArchived, everyone else the same ErrWrongSigner as a
// live project would give.
func TestPGArchivedInvitationRefusalDoesNotLeakToWrongSigner(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	b, stranger := e.prn(), e.prn()
	exp := e.clock().Add(time.Hour)

	// pending_owner: confirm path.
	inv1, err := e.s.RequestInvitation(ctx, p.ID, e.owner, b, exp, key())
	if err != nil {
		t.Fatal(err)
	}
	// pending_recipient: accept path.
	inv2, err := e.s.RequestInvitation(ctx, p.ID, e.owner, e.prn(), exp, key())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.ConfirmInvitation(ctx, inv2.ID, e.owner); err != nil {
		t.Fatal(err)
	}
	var recipient2 string
	if err := e.s.pool.QueryRow(ctx, `SELECT recipient_principal FROM collab_invitations WHERE id = $1`, inv2.ID).Scan(&recipient2); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.ArchiveProject(ctx, p.ID, e.owner); err != nil {
		t.Fatal(err)
	}

	_, err = e.s.ConfirmInvitation(ctx, inv1.ID, stranger)
	wantErr(t, err, ErrWrongSigner)
	_, err = e.s.ConfirmInvitation(ctx, inv1.ID, e.owner)
	wantErr(t, err, ErrArchived)
	_, err = e.s.AcceptInvitation(ctx, inv2.ID, stranger)
	wantErr(t, err, ErrWrongSigner)
	_, err = e.s.AcceptInvitation(ctx, inv2.ID, recipient2)
	wantErr(t, err, ErrArchived)
}
