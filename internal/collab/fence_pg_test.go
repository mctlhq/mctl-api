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
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// testConn returns TEST_DATABASE_URL with extra query parameters. It is only
// called after newEnv, which skips or fails when there is no database.
func testConn(t *testing.T, params map[string]string) string {
	t.Helper()
	u, err := url.Parse(os.Getenv("TEST_DATABASE_URL"))
	if err != nil || u.Scheme == "" {
		t.Fatalf("TEST_DATABASE_URL must be a URL: %v", err)
	}
	q := u.Query()
	for k, v := range params {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// store opens a second store over the same database, clock and roles.
func (e *testEnv) store(params map[string]string, opts ...Option) *Store {
	e.t.Helper()
	base := []Option{
		WithOwnerRoleReader(e.roles),
		WithClock(func() time.Time { return time.UnixMicro(e.now.Load()) }),
		WithTimeout(20 * time.Second),
	}
	s, err := NewStore(context.Background(), testConn(e.t, params), append(base, opts...)...)
	if err != nil {
		e.t.Fatalf("NewStore: %v", err)
	}
	e.t.Cleanup(s.Close)
	return s
}

// lockRow holds the project row in a transaction outside any store.
func (e *testEnv) lockRow(projectID string) pgx.Tx {
	e.t.Helper()
	ctx := context.Background()
	tx, err := e.s.pool.Begin(ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	if _, err := tx.Exec(ctx, `SELECT 1 FROM collab_projects WHERE id = $1 FOR UPDATE`, projectID); err != nil {
		e.t.Fatal(err)
	}
	return tx
}

// waitForLockWaiter returns once some backend of this database waits for a lock.
func (e *testEnv) waitForLockWaiter() {
	e.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var n int
		if err := e.s.pool.QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&n); err != nil {
			e.t.Fatal(err)
		}
		if n > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	e.t.Fatal("nobody waited for the lock")
}

// grantFence runs the grantee path in a bounded fence.
func grantFence(ctx context.Context, s *Store, projectID, caller string) (AccessEvidence, error) {
	var ev AccessEvidence
	err := s.withFence(ctx, projectID, fenceBounded, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
		var err error
		ev, err = s.requireGrantInTx(ctx, tx, p, caller, OperationQuery, now)
		return err
	})
	return ev, err
}

func noop(context.Context, pgx.Tx, *Project, time.Time) error { return nil }

// holder is a fence kept open inside fn until release.
type holder struct {
	entered chan struct{}
	release func()
	done    chan error
}

func hold(t *testing.T, s *Store, projectID string, class fenceClass) *holder {
	t.Helper()
	gate := make(chan struct{})
	var once sync.Once
	h := &holder{entered: make(chan struct{}), done: make(chan error, 1), release: func() { once.Do(func() { close(gate) }) }}
	t.Cleanup(h.release)
	go func() {
		h.done <- s.withFence(context.Background(), projectID, class, func(context.Context, pgx.Tx, *Project, time.Time) error {
			close(h.entered)
			<-gate
			return nil
		})
	}()
	select {
	case <-h.entered:
	case err := <-h.done:
		t.Fatalf("holder did not enter: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("holder did not enter")
	}
	return h
}

func (h *holder) finish(t *testing.T) {
	t.Helper()
	h.release()
	if err := recv(t, h.done); err != nil {
		t.Fatalf("holder: %v", err)
	}
}

func recv(t *testing.T, ch <-chan error) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(15 * time.Second):
		t.Fatal("timed out")
		return nil
	}
}

func TestPGAccessParityInTx(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	granted, bare, pending, revoked, removed := e.member(p), e.member(p), e.member(p), e.member(p), e.member(p)
	g := e.grant(p, granted)
	if _, err := e.s.RequestGrant(ctx, p.ID, e.owner, pending, OperationQuery, e.clock().Add(time.Hour), key()); err != nil {
		t.Fatal(err)
	}
	rg := e.grant(p, revoked)
	if _, _, err := e.s.RevokeGrant(ctx, rg.ID, e.owner, false); err != nil {
		t.Fatal(err)
	}
	e.grant(p, removed)
	if _, err := e.s.RemoveMember(ctx, p.ID, removed, e.owner); err != nil {
		t.Fatal(err)
	}
	arch := e.project(e.owner)
	archMember := e.member(arch)
	e.grant(arch, archMember)
	if _, err := e.s.ArchiveProject(ctx, arch.ID, e.owner); err != nil {
		t.Fatal(err)
	}
	now := e.clock()
	owner := [][]string{{"owner"}}

	seen := map[Reason]bool{}
	both := func(name, projectID, caller, op string, at time.Time) (Decision, error, Decision, error) {
		t.Helper()
		outside, outErr := e.s.Access(ctx, projectID, caller, op, at)
		var inside Decision
		var inErr error
		if err := e.s.withFence(ctx, projectID, fenceBounded, func(ctx context.Context, tx pgx.Tx, p *Project, _ time.Time) error {
			inside, inErr = e.s.accessInTx(ctx, tx, p, caller, op, at)
			return nil
		}); err != nil {
			t.Fatalf("%s: fence: %v", name, err)
		}
		return outside, outErr, inside, inErr
	}
	for _, c := range []struct {
		name, project, caller, op string
		at                        time.Time
		roles                     [][]string
		want                      Reason // empty: allowed
	}{
		{"allowed", p.ID, granted, OperationQuery, now, owner, ""},
		{"unknown operation", p.ID, granted, "agent.context.write", now, owner, ReasonOperationNotAllowed},
		{"ask while disabled", p.ID, granted, OperationAsk, now, owner, ReasonOperationNotAllowed},
		{"malformed caller", p.ID, "nope", OperationQuery, now, owner, ReasonProjectNotFound},
		{"stranger", p.ID, e.prn(), OperationQuery, now, owner, ReasonProjectNotFound},
		{"removed member", p.ID, removed, OperationQuery, now, owner, ReasonProjectNotFound},
		{"archived member", arch.ID, archMember, OperationQuery, now, owner, ReasonProjectArchived},
		{"archived owner", arch.ID, e.owner, OperationQuery, now, owner, ReasonProjectArchived},
		{"owner", p.ID, e.owner, OperationQuery, now, owner, ReasonNotMember},
		{"no grant", p.ID, bare, OperationQuery, now, owner, ReasonNoGrant},
		{"pending grant", p.ID, pending, OperationQuery, now, owner, ReasonNoGrant},
		{"revoked grant", p.ID, revoked, OperationQuery, now, owner, ReasonNoGrant},
		{"expiry instant", p.ID, granted, OperationQuery, g.ExpiresAt, owner, ReasonGrantExpired},
		{"expired", p.ID, granted, OperationQuery, now.Add(2 * time.Hour), owner, ReasonGrantExpired},
		{"role lost", p.ID, granted, OperationQuery, now, [][]string{{"developer"}}, ReasonOwnerRoleLost},
		{"no role", p.ID, granted, OperationQuery, now, nil, ReasonOwnerRoleLost},
	} {
		e.roles.set(c.roles, nil)
		outside, outErr, inside, inErr := both(c.name, c.project, c.caller, c.op, c.at)
		if outErr != nil || inErr != nil {
			t.Fatalf("%s: %v / %v", c.name, outErr, inErr)
		}
		if outside != inside {
			t.Errorf("%s: Access %+v, accessInTx %+v", c.name, outside, inside)
		}
		if inside.Reason != c.want || inside.Allowed != (c.want == "") {
			t.Errorf("%s: %+v, want reason %q", c.name, inside, c.want)
		}
		seen[inside.Reason] = true
	}
	for _, r := range []Reason{"", ReasonOperationNotAllowed, ReasonProjectNotFound, ReasonProjectArchived,
		ReasonNotMember, ReasonNoGrant, ReasonGrantExpired, ReasonOwnerRoleLost} {
		if !seen[r] {
			t.Errorf("reason %q not covered", r)
		}
	}

	// A project id that is not one, which no fence can lock.
	outside, outErr := e.s.Access(ctx, "nope", granted, OperationQuery, now)
	inside, inErr := e.s.accessInTx(ctx, nil, &Project{ID: "nope"}, granted, OperationQuery, now)
	if outErr != nil || inErr != nil || outside != inside || inside.Reason != ReasonProjectNotFound {
		t.Fatalf("malformed project: %+v %v / %+v %v", outside, outErr, inside, inErr)
	}

	// An unreadable role is an error from both, with a zero decision.
	e.roles.set(nil, errors.New("gitops down"))
	outside, outErr, inside, inErr = both("unreadable role", p.ID, granted, OperationQuery, now)
	if !errors.Is(outErr, ErrOwnerRoleUnavailable) || !errors.Is(inErr, ErrOwnerRoleUnavailable) ||
		outside != (Decision{}) || inside != (Decision{}) {
		t.Fatalf("unreadable role: %+v %v / %+v %v", outside, outErr, inside, inErr)
	}
	e.roles.set(owner, nil)
	e.s.roles = nil
	outside, outErr, inside, inErr = both("no reader", p.ID, granted, OperationQuery, now)
	if !errors.Is(outErr, ErrOwnerRoleUnavailable) || !errors.Is(inErr, ErrOwnerRoleUnavailable) ||
		outside != (Decision{}) || inside != (Decision{}) {
		t.Fatalf("no reader: %+v %v / %+v %v", outside, outErr, inside, inErr)
	}
}

func TestPGRequireGrantInTx(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	b, bare := e.member(p), e.member(p)
	g := e.grant(p, b)

	ev, err := grantFence(ctx, e.s, p.ID, b)
	if err != nil || ev.GrantID != g.ID || ev.AuthorityRevision != 1 || !ev.ExpiresAt.Equal(g.ExpiresAt) {
		t.Fatalf("evidence: %+v %v", ev, err)
	}
	deniedFor := func(caller string, want Reason) {
		t.Helper()
		ev, err := grantFence(ctx, e.s, p.ID, caller)
		var de *DeniedError
		if !errors.As(err, &de) || de.Reason != want || ev != (AccessEvidence{}) {
			t.Fatalf("want denied %s, got %+v %v", want, ev, err)
		}
	}
	deniedFor(bare, ReasonNoGrant)
	deniedFor(e.owner, ReasonNotMember)
	_, err = grantFence(ctx, e.s, p.ID, e.prn())
	wantErr(t, err, ErrNotFound)
	missing, err := newID(projectPrefix, e.clock())
	if err != nil {
		t.Fatal(err)
	}
	wantErr(t, e.s.withFence(ctx, missing, fenceBounded, noop), ErrNotFound)
	wantErr(t, e.s.withFence(ctx, missing, fenceDeescalate, noop), ErrNotFound)

	e.roles.set([][]string{{"developer"}}, nil)
	deniedFor(b, ReasonOwnerRoleLost)
	e.roles.set(nil, errors.New("gitops down"))
	ev, err = grantFence(ctx, e.s, p.ID, b)
	if !errors.Is(err, ErrOwnerRoleUnavailable) || errors.Is(err, ErrAccessDenied) || errors.Is(err, ErrNotFound) || ev != (AccessEvidence{}) {
		t.Fatalf("unreadable role: %+v %v", ev, err)
	}
	e.roles.set([][]string{{"owner"}}, nil)

	if _, err := e.s.ArchiveProject(ctx, p.ID, e.owner); err != nil {
		t.Fatal(err)
	}
	_, err = grantFence(ctx, e.s, p.ID, b)
	wantErr(t, err, ErrArchived)
}

// join makes an existing principal an active member of p.
func (e *testEnv) join(p Project, principal string) {
	e.t.Helper()
	ctx := context.Background()
	inv, err := e.s.RequestInvitation(ctx, p.ID, p.OwnerPrincipal, principal, e.clock().Add(time.Hour), key())
	if err != nil {
		e.t.Fatalf("RequestInvitation: %v", err)
	}
	if _, err := e.s.ConfirmInvitation(ctx, inv.ID, p.OwnerPrincipal); err != nil {
		e.t.Fatalf("ConfirmInvitation: %v", err)
	}
	if _, err := e.s.AcceptInvitation(ctx, inv.ID, principal); err != nil {
		e.t.Fatalf("AcceptInvitation: %v", err)
	}
}

// both asks Access and the fence about the same caller and fails if they differ.
func (e *testEnv) both(projectID, caller string) (Decision, AccessEvidence, error) {
	e.t.Helper()
	ctx := context.Background()
	outside, err := e.s.Access(ctx, projectID, caller, OperationQuery, e.clock())
	if err != nil {
		e.t.Fatalf("Access: %v", err)
	}
	var inside Decision
	if err := e.s.withFence(ctx, projectID, fenceBounded, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
		var err error
		inside, err = e.s.accessInTx(ctx, tx, p, caller, OperationQuery, now)
		return err
	}); err != nil {
		e.t.Fatalf("accessInTx: %v", err)
	}
	if inside != outside {
		e.t.Fatalf("Access %+v, accessInTx %+v", outside, inside)
	}
	ev, err := grantFence(ctx, e.s, projectID, caller)
	return inside, ev, err
}

// A grant and a membership count in their own project only.
func TestPGAccessIsScopedToTheProject(t *testing.T) {
	e := newEnv(t)
	a, b := e.project(e.owner), e.project(e.owner)
	inBoth, onlyA := e.member(a), e.member(a)
	e.join(b, inBoth)
	g := e.grant(a, inBoth)
	e.grant(a, onlyA)

	if d, ev, err := e.both(a.ID, inBoth); !d.Allowed || err != nil || ev.GrantID != g.ID {
		t.Fatalf("granted project: %+v %+v %v", d, ev, err)
	}
	for _, c := range []struct {
		name, caller string
		want         Reason
		err          error
	}{
		{"grant on another project", inBoth, ReasonNoGrant, ErrAccessDenied},
		{"member of another project", onlyA, ReasonProjectNotFound, ErrNotFound},
	} {
		d, ev, err := e.both(b.ID, c.caller)
		if d.Allowed || d.Reason != c.want || !errors.Is(err, c.err) || ev != (AccessEvidence{}) {
			t.Errorf("%s: %+v %+v %v", c.name, d, ev, err)
		}
	}
}

// Every path looks the owner role up for the stored tenant and owner.
func TestPGOwnerRoleIsReadForTheStoredOwner(t *testing.T) {
	e := newEnv(t)
	p := e.project(e.owner)
	b := e.member(p)
	g := e.grant(p, b)
	e.s.roles = pairRoles{tenant: p.OwnerTenant, principal: p.OwnerPrincipal}
	if d, ev, err := e.both(p.ID, b); !d.Allowed || err != nil || ev.GrantID != g.ID {
		t.Fatalf("grantee path: %+v %+v %v", d, ev, err)
	}
	if err := e.s.withFence(context.Background(), p.ID, fenceBounded, func(_ context.Context, _ pgx.Tx, p *Project, _ time.Time) error {
		return e.s.requireOwnerInTx(p, p.OwnerPrincipal, true)
	}); err != nil {
		t.Fatalf("owner path: %v", err)
	}
}

func TestPGFenceCommitsOnlyOnSuccess(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	boom := errors.New("boom")
	for _, c := range []struct {
		ret   error
		added int
	}{{boom, 0}, {nil, 1}} {
		before := e.eventCount(p.ID)
		err := e.s.withFence(ctx, p.ID, fenceBounded, func(ctx context.Context, tx pgx.Tx, p *Project, _ time.Time) error {
			if err := e.s.appendEvent(ctx, tx, p, "test_event", e.owner, "", nil); err != nil {
				return err
			}
			return c.ret
		})
		if !errors.Is(err, c.ret) || e.eventCount(p.ID) != before+c.added {
			t.Fatalf("fn returned %v: err %v, events added %d", c.ret, err, e.eventCount(p.ID)-before)
		}
	}
}

// A revoke cannot pass a fence that holds the lock, and the next fence sees it.
func TestPGFenceBlocksRevokeThenDenies(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	b := e.member(p)
	g := e.grant(p, b)

	atCommit, proceed := make(chan struct{}), make(chan struct{})
	var once sync.Once
	e.s.fenceHook = func(point string) {
		if point == fencePointBeforeCommit {
			once.Do(func() { close(atCommit); <-proceed })
		}
	}
	released := make(chan error, 1)
	go func() {
		_, err := grantFence(ctx, e.s, p.ID, b)
		released <- err
	}()
	<-atCommit
	revoked := make(chan error, 1)
	go func() {
		_, _, err := e.s.RevokeGrant(ctx, g.ID, e.owner, false)
		revoked <- err
	}()
	select {
	case err := <-revoked:
		close(proceed)
		t.Fatalf("revoke completed while the fence held the lock: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	close(proceed)
	if err := recv(t, released); err != nil {
		t.Fatalf("release before revoke: %v", err)
	}
	if err := recv(t, revoked); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	_, err := grantFence(ctx, e.s, p.ID, b)
	var de *DeniedError
	if !errors.As(err, &de) || de.Reason != ReasonNoGrant {
		t.Fatalf("fence after revoke: %v", err)
	}
}

// The other order: a fence waiting behind a revoke decides on what the revoke
// committed, not on a snapshot taken before the wait.
func TestPGFenceBehindRevokeSeesIt(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	b := e.member(p)
	g := e.grant(p, b)

	tx := e.lockRow(p.ID)
	if _, err := tx.Exec(ctx, `UPDATE collab_grants SET state = 'revoked', revoked_at = now() WHERE id = $1`, g.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := grantFence(ctx, e.s, p.ID, b)
		done <- err
	}()
	e.waitForLockWaiter()
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	err := recv(t, done)
	var de *DeniedError
	if !errors.As(err, &de) || de.Reason != ReasonNoGrant {
		t.Fatalf("fence behind revoke: %v", err)
	}
}

// A grant that expires while the fence waits for the lock is expired.
func TestPGFenceReadsClockAfterLock(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	b := e.member(p)
	e.grant(p, b) // one hour

	tx := e.lockRow(p.ID)
	done := make(chan error, 1)
	go func() {
		_, err := grantFence(ctx, e.s, p.ID, b)
		done <- err
	}()
	e.waitForLockWaiter()
	e.advance(2 * time.Hour)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	err := recv(t, done)
	var de *DeniedError
	if !errors.As(err, &de) || de.Reason != ReasonGrantExpired {
		t.Fatalf("expiry during the wait: %v", err)
	}
}

func TestPGFenceLockTimeoutIsBusy(t *testing.T) {
	e := newEnv(t)
	p := e.project(e.owner)
	tx := e.lockRow(p.ID)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	start := time.Now()
	err := e.s.withFence(ctx, p.ID, fenceBounded, noop)
	if elapsed := time.Since(start); !errors.Is(err, ErrBusy) || elapsed < time.Second || elapsed > 4*time.Second {
		t.Fatalf("bounded fence behind a held lock: %v after %s", err, elapsed)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// Both slots came back.
	if err := e.s.withFence(ctx, p.ID, fenceBounded, noop); err != nil {
		t.Fatalf("after busy: %v", err)
	}
}

// The contract value, on both bounded fences and not on a de-escalation.
func TestPGFenceLockTimeoutSetting(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	var unset string
	if err := e.s.pool.QueryRow(ctx, `SHOW lock_timeout`).Scan(&unset); err != nil {
		t.Fatal(err)
	}
	var got string
	show := func(ctx context.Context, tx pgx.Tx, _ *Project, _ time.Time) error {
		return tx.QueryRow(ctx, `SHOW lock_timeout`).Scan(&got)
	}
	for _, c := range []struct {
		name, want string
		run        func() error
	}{
		{"bounded", "1500ms", func() error { return e.s.withFence(ctx, p.ID, fenceBounded, show) }},
		{"ask", "1500ms", func() error { return e.s.withAskFence(ctx, p.ID, e.prn(), show) }},
		{"de-escalation", unset, func() error { return e.s.withFence(ctx, p.ID, fenceDeescalate, show) }},
	} {
		if err := c.run(); err != nil || got != c.want {
			t.Errorf("%s: lock_timeout %q, want %q (%v)", c.name, got, c.want, err)
		}
	}
}

// A de-escalation does not wait for the project slot a release holds: it goes
// straight to the row lock and stays there however long the release takes.
func TestPGDeescalationSkipsTheProjectSlot(t *testing.T) {
	e := newEnv(t)
	p := e.project(e.owner)
	h := hold(t, e.s, p.ID, fenceBounded)
	done := make(chan error, 1)
	go func() { done <- e.s.withFence(context.Background(), p.ID, fenceDeescalate, noop) }()
	e.waitForLockWaiter()
	select {
	case err := <-done:
		t.Fatalf("de-escalation gave up behind a release: %v", err)
	case <-time.After(fenceSlotWait + 500*time.Millisecond):
	}
	h.finish(t)
	if err := recv(t, done); err != nil {
		t.Fatalf("de-escalation: %v", err)
	}
}

func TestPGDeescalationNeitherQueuesNorTimesOut(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	s := e.store(map[string]string{"pool_max_conns": "4"}) // two global slots
	a, b, c := e.project(e.owner), e.project(e.owner), e.project(e.owner)

	ha, hb := hold(t, s, a.ID, fenceBounded), hold(t, s, b.ID, fenceBounded)
	start := time.Now()
	if err := s.withFence(ctx, c.ID, fenceDeescalate, noop); err != nil || time.Since(start) > time.Second {
		t.Fatalf("de-escalation with all slots taken: %v after %s", err, time.Since(start))
	}
	ha.finish(t)
	hb.finish(t)

	// Longer than both the lock timeout and the slot wait.
	tx := e.lockRow(c.ID)
	done := make(chan error, 1)
	go func() { done <- s.withFence(ctx, c.ID, fenceDeescalate, noop) }()
	select {
	case err := <-done:
		t.Fatalf("de-escalation gave up on a held lock: %v", err)
	case <-time.After(fenceSlotWait + 500*time.Millisecond):
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := recv(t, done); err != nil {
		t.Fatalf("de-escalation: %v", err)
	}
}

// With a pool of four, bounded fences can hold at most two connections, so a
// revoke always finds one.
func TestPGFenceSaturationLeavesRoomForRevoke(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	s := e.store(map[string]string{"pool_max_conns": "4"})
	var projects []Project
	var members []string
	var grants []Grant
	for i := 0; i < 5; i++ {
		p := e.project(e.owner)
		m := e.member(p)
		projects, members, grants = append(projects, p), append(members, m), append(grants, e.grant(p, m))
	}
	a, b, c, d, free := 0, 1, 2, 3, 4
	revoke := func(i int) {
		t.Helper()
		rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		start := time.Now()
		if _, _, err := s.RevokeGrant(rctx, grants[i].ID, e.owner, false); err != nil {
			t.Fatalf("revoke under saturation: %v after %s", err, time.Since(start))
		}
	}

	ha, hb := hold(t, s, projects[a].ID, fenceBounded), hold(t, s, projects[b].ID, fenceBounded)

	excess := []int{a, a, a, c, c, c, d, d, d}
	stuck := make(chan struct{})
	var unstick sync.Once
	t.Cleanup(func() { unstick.Do(func() { close(stuck) }) })
	var ran atomic.Int32
	results := make(chan error, len(excess))
	start := time.Now()
	for _, i := range excess {
		go func() {
			results <- s.withFence(ctx, projects[i].ID, fenceBounded, func(context.Context, pgx.Tx, *Project, time.Time) error {
				ran.Add(1)
				<-stuck
				return nil
			})
		}()
	}
	time.Sleep(300 * time.Millisecond)
	if n := s.pool.Stat().AcquiredConns(); n != 2 {
		t.Errorf("acquired connections under saturation = %d, want 2", n)
	}
	revoke(c)
	revoke(free)
	for range excess {
		if err := recv(t, results); !errors.Is(err, ErrBusy) {
			t.Fatalf("excess release: %v", err)
		}
	}
	if elapsed := time.Since(start); ran.Load() != 0 || elapsed < 1500*time.Millisecond || elapsed > 6*time.Second {
		t.Fatalf("excess releases: ran=%d elapsed=%s", ran.Load(), elapsed)
	}

	// A revoke on a held project waits for that one release, and releases
	// queued behind it are decided after it.
	revoked := make(chan error, 1)
	go func() {
		_, _, err := s.RevokeGrant(ctx, grants[a].ID, e.owner, false)
		revoked <- err
	}()
	e.waitForLockWaiter()
	late := make(chan error, 3)
	for range 3 {
		go func() {
			_, err := grantFence(ctx, s, projects[a].ID, members[a])
			late <- err
		}()
	}
	time.Sleep(100 * time.Millisecond)
	ha.finish(t)
	if err := recv(t, revoked); err != nil {
		t.Fatalf("revoke on the held project: %v", err)
	}
	for range 3 {
		if err := recv(t, late); !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("release queued behind a revoke: %v", err)
		}
	}
	hb.finish(t)
	// Every slot came back.
	for _, p := range projects {
		if err := s.withFence(ctx, p.ID, fenceBounded, noop); err != nil {
			t.Fatalf("after saturation: %v", err)
		}
	}
}

// Releases waiting for one project hold neither a global slot nor a
// connection, so other projects are unaffected.
func TestPGFencePerProjectSlot(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	s := e.store(map[string]string{"pool_max_conns": "4"})
	a, b := e.project(e.owner), e.project(e.owner)
	ha := hold(t, s, a.ID, fenceBounded)
	waiters := make(chan error, 3)
	for range 3 {
		go func() { waiters <- s.withFence(ctx, a.ID, fenceBounded, noop) }()
	}
	time.Sleep(300 * time.Millisecond)
	if n := s.pool.Stat().AcquiredConns(); n != 1 {
		t.Errorf("acquired connections = %d, want 1", n)
	}
	start := time.Now()
	if err := s.withFence(ctx, b.ID, fenceBounded, noop); err != nil || time.Since(start) > time.Second {
		t.Fatalf("other project: %v after %s", err, time.Since(start))
	}
	ha.finish(t)
	for range 3 {
		if err := recv(t, waiters); err != nil {
			t.Fatalf("queued release: %v", err)
		}
	}
}

// Two asks that name the same two principals in opposite roles take the locks
// in one order.
func TestPGAskFenceOppositeOrderNoDeadlock(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	x, y := e.owner, e.prn()
	px, py := e.project(x), e.project(y)
	for i := 0; i < 5; i++ {
		var arrived atomic.Int32
		second := make(chan struct{})
		e.s.fenceHook = func(point string) {
			if point != fencePointAskPrincipal {
				return
			}
			if arrived.Add(1) == 2 {
				close(second)
				return
			}
			// With one order the other call is blocked on the lock held here
			// and never arrives; with two orders it does, and they deadlock.
			select {
			case <-second:
			case <-time.After(200 * time.Millisecond):
			}
		}
		done := make(chan error, 2)
		go func() { done <- e.s.withAskFence(ctx, px.ID, y, noop) }()
		go func() { done <- e.s.withAskFence(ctx, py.ID, x, noop) }()
		for range 2 {
			if err := recv(t, done); err != nil {
				t.Fatalf("opposite order, round %d: %v", i, err)
			}
		}
	}
}

// Asks that share a principal in any role serialize, even across projects.
func TestPGAskFenceSerializesSharedPrincipals(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	x, y, z := e.owner, e.prn(), e.prn()
	px, px2, py := e.project(x), e.project(x), e.project(y)
	type ask struct{ project, sender string }
	for _, c := range []struct {
		name          string
		first, second ask
	}{
		{"same sender", ask{px.ID, z}, ask{py.ID, z}},
		{"same recipient", ask{px.ID, y}, ask{px2.ID, z}},
		{"recipient of one sends the other", ask{px.ID, z}, ask{py.ID, x}},
		{"sender of one receives the other", ask{py.ID, x}, ask{px.ID, z}},
	} {
		atCommit, proceed := make(chan struct{}), make(chan struct{})
		var once sync.Once
		e.s.fenceHook = func(point string) {
			if point == fencePointBeforeCommit {
				once.Do(func() { close(atCommit); <-proceed })
			}
		}
		first, second := make(chan error, 1), make(chan error, 1)
		go func() { first <- e.s.withAskFence(ctx, c.first.project, c.first.sender, noop) }()
		<-atCommit
		entered := make(chan struct{})
		go func() {
			second <- e.s.withAskFence(ctx, c.second.project, c.second.sender, func(context.Context, pgx.Tx, *Project, time.Time) error {
				close(entered)
				return nil
			})
		}()
		select {
		case <-entered:
			close(proceed)
			t.Fatalf("%s: second ask ran beside the first", c.name)
		case err := <-second:
			close(proceed)
			t.Fatalf("%s: second ask ended early: %v", c.name, err)
		case <-time.After(300 * time.Millisecond):
		}
		close(proceed)
		for _, ch := range []chan error{first, second} {
			if err := recv(t, ch); err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
		}
	}
}

func TestPGAskFenceRefusalsAndBounds(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	sender := e.member(p)
	wantErr(t, e.s.withAskFence(ctx, p.ID, "nope", noop), ErrInvalid)
	missing, err := newID(projectPrefix, e.clock())
	if err != nil {
		t.Fatal(err)
	}
	wantErr(t, e.s.withAskFence(ctx, missing, sender, noop), ErrNotFound)
	// The owner asking itself takes one lock and is not an error of the fence.
	if err := e.s.withAskFence(ctx, p.ID, e.owner, noop); err != nil {
		t.Fatal(err)
	}

	// It is a bounded fence: a held row is ErrBusy.
	tx := e.lockRow(p.ID)
	bctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	wantErr(t, e.s.withAskFence(bctx, p.ID, sender, noop), ErrBusy)
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	// The owner read ahead of the lock is checked against the locked row. No
	// store method changes an owner, so force it.
	other := e.prn()
	e.ids = append(e.ids, other)
	e.s.fenceHook = func(point string) {
		if point == fencePointAskPrincipal {
			if _, err := e.s.pool.Exec(ctx, `UPDATE collab_projects SET owner_principal = $2 WHERE id = $1`, p.ID, other); err != nil {
				t.Error(err)
			}
		}
	}
	ran := false
	err = e.s.withAskFence(ctx, p.ID, sender, func(context.Context, pgx.Tx, *Project, time.Time) error {
		ran = true
		return nil
	})
	if err == nil || ran {
		t.Fatalf("owner changed under the fence: err=%v ran=%v", err, ran)
	}
}

// The lock timeout is set before the principal locks, so an ask waiting for one
// is busy rather than holding its slot and connection for the whole call.
func TestPGAskFenceBoundsPrincipalLocks(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	sender := e.member(p)
	for _, prn := range []string{sender, p.OwnerPrincipal} {
		tx, err := e.s.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('collab_ask:' || $1, 0))`, prn); err != nil {
			t.Fatal(err)
		}
		bctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		start := time.Now()
		err = e.s.withAskFence(bctx, p.ID, sender, noop)
		cancel()
		if elapsed := time.Since(start); !errors.Is(err, ErrBusy) || elapsed < time.Second || elapsed > 4*time.Second {
			t.Fatalf("ask behind a held principal lock: %v after %s", err, elapsed)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.s.withAskFence(ctx, p.ID, sender, noop); err != nil {
		t.Fatalf("after busy: %v", err)
	}
}

func TestPGAskOperationGating(t *testing.T) {
	e := newEnv(t) // e.s is dark: no EnableAskOperation
	ctx := context.Background()
	enabled := e.store(nil)
	enabled.EnableAskOperation()
	p := e.project(e.owner)
	b, c := e.member(p), e.member(p)
	exp := e.clock().Add(time.Hour)

	_, err := e.s.RequestGrant(ctx, p.ID, e.owner, b, OperationAsk, exp, key())
	wantErr(t, err, ErrOperationNotAllowed)
	g, err := enabled.RequestGrant(ctx, p.ID, e.owner, b, OperationAsk, exp, key())
	if err != nil || g.State != StatePendingOwner {
		t.Fatalf("enabled request: %+v %v", g, err)
	}

	events := e.eventCount(p.ID)
	_, err = e.s.ConfirmGrant(ctx, g.ID, e.owner)
	wantErr(t, err, ErrOperationNotAllowed)
	_, err = e.s.ConfirmGrant(ctx, g.ID, b) // the signer is refused first
	wantErr(t, err, ErrNotOwner)
	d, err := e.s.GetGrantFor(ctx, g.ID, e.owner)
	if err != nil || d.State != StatePendingOwner || d.ActivatedAt != nil || e.eventCount(p.ID) != events {
		t.Fatalf("refused confirm changed something: %+v %v", d.Grant, err)
	}
	if _, err := enabled.ConfirmGrant(ctx, g.ID, e.owner); err != nil {
		t.Fatalf("enabled confirm: %v", err)
	}

	decide := func(s *Store, caller, op string) (Decision, error) {
		t.Helper()
		outside, err := s.Access(ctx, p.ID, caller, op, e.clock())
		if err != nil {
			t.Fatal(err)
		}
		var inErr error
		var inside Decision
		if err := s.withFence(ctx, p.ID, fenceBounded, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
			inside, inErr = s.accessInTx(ctx, tx, p, caller, op, now)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if inside != outside {
			t.Fatalf("parity: %+v %+v", outside, inside)
		}
		return inside, inErr
	}
	if d, err := decide(enabled, b, OperationAsk); err != nil || !d.Allowed || d.GrantID != g.ID {
		t.Fatalf("enabled access: %+v %v", d, err)
	}
	if d, _ := decide(e.s, b, OperationAsk); d.Allowed || d.Reason != ReasonOperationNotAllowed {
		t.Fatalf("dark access to an active ask grant: %+v", d)
	}
	// Neither operation implies the other.
	if d, _ := decide(enabled, b, OperationQuery); d.Allowed || d.Reason != ReasonNoGrant {
		t.Fatalf("ask grant allowed query: %+v", d)
	}
	e.grant(p, c)
	if d, _ := decide(enabled, c, OperationAsk); d.Allowed || d.Reason != ReasonNoGrant {
		t.Fatalf("query grant allowed ask: %+v", d)
	}

	// Revocation never depends on the allowed set: active and pending.
	if _, _, err := e.s.RevokeGrant(ctx, g.ID, e.owner, false); err != nil {
		t.Fatalf("dark revoke of an active ask grant: %v", err)
	}
	pend, err := enabled.RequestGrant(ctx, p.ID, e.owner, c, OperationAsk, exp, key())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.s.RevokeGrant(ctx, pend.ID, e.owner, false); err != nil {
		t.Fatalf("dark revoke of a pending ask grant: %v", err)
	}
}

// freshSchema creates an empty Postgres schema and returns the parameters that
// make a connection use it.
func (e *testEnv) freshSchema() (string, map[string]string) {
	e.t.Helper()
	id, err := newULID(time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	name := "collab_fresh_" + strings.ToLower(id)
	if _, err := e.s.pool.Exec(context.Background(), `CREATE SCHEMA `+name); err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _, _ = e.s.pool.Exec(context.Background(), `DROP SCHEMA `+name+` CASCADE`) })
	return name, map[string]string{"search_path": name}
}

func (e *testEnv) tables(schemaName string) string {
	e.t.Helper()
	var got string
	if err := e.s.pool.QueryRow(context.Background(), `SELECT COALESCE(string_agg(table_name, ',' ORDER BY table_name COLLATE "C"), '')
		FROM information_schema.tables WHERE table_schema = $1`, schemaName).Scan(&got); err != nil {
		e.t.Fatal(err)
	}
	return got
}

const baseTables = "collab_events,collab_grants,collab_invitations,collab_memberships,collab_projects"

const baseAndSnapshotTables = "collab_events,collab_grants,collab_invitations,collab_memberships,collab_projects,collab_snapshot_documents,collab_snapshots"

// inboxTables are the tables of a store built WithInbox.
const inboxTables = baseTables + ",collab_requests"

const allTables = "collab_events,collab_grants,collab_invitations,collab_memberships,collab_projects,collab_requests,collab_snapshot_documents,collab_snapshots"

func TestPGFreshSchemaTablesFollowTheOptions(t *testing.T) {
	e := newEnv(t)
	for i, c := range []struct {
		opts []Option
		want string
	}{
		{nil, baseTables},
		{[]Option{WithSnapshots()}, baseAndSnapshotTables},
		{[]Option{WithInbox()}, inboxTables},
		{[]Option{WithSnapshots(), WithInbox()}, allTables},
	} {
		name, params := e.freshSchema()
		e.store(params, c.opts...)
		e.store(params, c.opts...) // a second replica over the same schema
		if got := e.tables(name); got != c.want {
			t.Errorf("variant %d: tables = %s", i, got)
		}
	}
}

func TestPGNewStoreAppliesOptionsBeforeSchema(t *testing.T) {
	e := newEnv(t)
	name, params := e.freshSchema()
	e.store(params, func(s *Store) {
		s.features = append(s.features, featureDDL{"probe", `CREATE TABLE IF NOT EXISTS collab_probe (x int)`})
	})
	if got := e.tables(name); !strings.Contains(got, "collab_probe") {
		t.Fatalf("feature schema of an option was not applied: %s", got)
	}
}

func TestPGFeatureSchemaSharesTransaction(t *testing.T) {
	e := newEnv(t)
	name, params := e.freshSchema()
	pool, err := pgxpool.New(context.Background(), testConn(t, params))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	err = ensureSchema(context.Background(), pool,
		featureDDL{"empty", ""},
		featureDDL{"probe", `CREATE TABLE collab_probe (x int)`},
		featureDDL{"broken", `THIS IS NOT SQL`})
	if err == nil || !strings.Contains(err.Error(), "broken") {
		t.Fatalf("broken feature schema: %v", err)
	}
	if got := e.tables(name); got != "" {
		t.Fatalf("a failed schema left tables behind: %s", got)
	}
}

type cancelAfter struct {
	marker string
	cancel context.CancelFunc
}

type cancelKey struct{}

func (c *cancelAfter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, cancelKey{}, strings.Contains(d.SQL, c.marker))
}

func (c *cancelAfter) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	if hit, _ := ctx.Value(cancelKey{}).(bool); hit {
		c.cancel()
	}
}

// A schema run cancelled between statements still rolls back on its
// connection instead of destroying it (mctl-api#1242).
func TestPGSchemaRollbackSurvivesCancel(t *testing.T) {
	e := newEnv(t)
	name, params := e.freshSchema()
	cfg, err := pgxpool.ParseConfig(testConn(t, params))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg.MaxConns = 1
	cfg.ConnConfig.Tracer = &cancelAfter{marker: "collab_probe", cancel: cancel}
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	backend := func() (pid int) {
		if err := pool.QueryRow(context.Background(), `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		return pid
	}
	before := backend()
	// The statement after the probe is refused unsent, which leaves the
	// transaction open for the deferred rollback. (A commit refused the same
	// way makes pgx close the connection itself.)
	err = ensureSchema(ctx, pool,
		featureDDL{"probe", `CREATE TABLE collab_probe (x int)`},
		featureDDL{"after", `CREATE TABLE collab_after (x int)`})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled schema: %v", err)
	}
	if after := backend(); after != before {
		t.Fatalf("connection was destroyed: backend %d, then %d", before, after)
	}
	if got := e.tables(name); got != "" {
		t.Fatalf("cancelled schema left tables: %s", got)
	}
}

// ownStore is a store on a pool of its own that the test can instrument.
func (e *testEnv) ownStore(maxConns int32, configure func(*pgxpool.Config)) *Store {
	e.t.Helper()
	cfg, err := pgxpool.ParseConfig(testConn(e.t, nil))
	if err != nil {
		e.t.Fatal(err)
	}
	cfg.MaxConns = maxConns
	configure(cfg)
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(pool.Close)
	return &Store{pool: pool, slots: &fenceSlots{}, roles: e.roles, clock: e.s.clock, timeout: 20 * time.Second}
}

// A transaction that cannot commit is an error, so nothing read in it is
// released and nothing it wrote is reported as done.
func TestPGCommitFailureIsAnError(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	b := e.member(p)
	e.grant(p, b)

	// A statement error that fn swallows leaves a transaction that cannot commit.
	abort := func(ctx context.Context, tx pgx.Tx, _ *Project, _ time.Time) error {
		_, _ = tx.Exec(ctx, `SELECT 1/0`)
		return nil
	}
	for name, err := range map[string]error{
		"bounded":       e.s.withFence(ctx, p.ID, fenceBounded, abort),
		"de-escalation": e.s.withFence(ctx, p.ID, fenceDeescalate, abort),
		"ask":           e.s.withAskFence(ctx, p.ID, b, abort),
	} {
		if !errors.Is(err, pgx.ErrTxCommitRollback) {
			t.Errorf("%s fence with a failed commit: %v", name, err)
		}
	}

	name, params := e.freshSchema()
	pool, err := pgxpool.New(ctx, testConn(t, params))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	err = ensureSchema(ctx, pool, featureDDL{"deferred",
		`CREATE TABLE collab_probe (x int UNIQUE DEFERRABLE INITIALLY DEFERRED); INSERT INTO collab_probe VALUES (1), (1)`})
	if err == nil || !strings.Contains(err.Error(), "commit schema") || e.tables(name) != "" {
		t.Errorf("schema with a failed commit: %v", err)
	}

	// Access: the caller goes away after the last read, before the commit.
	actx, cancel := context.WithCancel(ctx)
	defer cancel()
	s := e.ownStore(1, func(cfg *pgxpool.Config) {
		cfg.ConnConfig.Tracer = &cancelAfter{marker: "FROM collab_grants", cancel: cancel}
	})
	d, err := s.Access(actx, p.ID, b, OperationQuery, e.clock())
	if !errors.Is(err, context.Canceled) || d != (Decision{}) {
		t.Errorf("Access with a failed commit: %+v %v", d, err)
	}
}

// A transaction abandoned by a cancelled caller still rolls back on its
// connection instead of destroying it (the schema case is above).
func TestPGRollbackSurvivesCancel(t *testing.T) {
	e := newEnv(t)
	p := e.project(e.owner)
	tracer := &cancelAfter{marker: "no statement"}
	s := e.ownStore(1, func(cfg *pgxpool.Config) { cfg.ConnConfig.Tracer = tracer })
	backend := func() (pid int) {
		if err := s.pool.QueryRow(context.Background(), `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		return pid
	}
	boom := errors.New("boom")
	for _, c := range []struct {
		name, marker string
		run          func(ctx context.Context, cancel context.CancelFunc) error
		want         error
	}{
		{"fence", "no statement", func(ctx context.Context, cancel context.CancelFunc) error {
			return s.withFence(ctx, p.ID, fenceBounded, func(context.Context, pgx.Tx, *Project, time.Time) error {
				cancel()
				return boom
			})
		}, boom},
		{"project transaction", "no statement", func(ctx context.Context, cancel context.CancelFunc) error {
			return s.withProjectTx(ctx, p.ID, func(context.Context, pgx.Tx, *Project) error {
				cancel()
				return boom
			})
		}, boom},
		// A refusal by Access ends in the rollback too.
		{"access", "FROM collab_memberships", func(ctx context.Context, _ context.CancelFunc) error {
			d, err := s.Access(ctx, p.ID, e.prn(), OperationQuery, e.clock())
			if err == nil && d.Reason != ReasonProjectNotFound {
				t.Errorf("access: %+v", d)
			}
			return err
		}, nil},
	} {
		before := backend()
		ctx, cancel := context.WithCancel(context.Background())
		tracer.marker, tracer.cancel = c.marker, cancel
		err := c.run(ctx, cancel)
		cancelled := ctx.Err() != nil
		tracer.marker = "no statement"
		cancel()
		if !errors.Is(err, c.want) || !cancelled {
			t.Fatalf("%s: err %v, cancelled %v", c.name, err, cancelled)
		}
		if after := backend(); after != before {
			t.Errorf("%s: connection was destroyed: backend %d, then %d", c.name, before, after)
		}
	}
}

// stallConn drops what the client writes once stalled and reports success, like
// a network that stopped carrying the client's bytes: no answer ever comes.
type stallConn struct {
	net.Conn
	stalled atomic.Bool
}

func (c *stallConn) Write(b []byte) (int, error) {
	if c.stalled.Load() {
		return len(b), nil
	}
	return c.Conn.Write(b)
}

// stallOn stalls the connection that is about to send sql and records its
// backend.
type stallOn struct {
	sql      string
	backends *sync.Map
}

func (s stallOn) TraceQueryStart(ctx context.Context, conn *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if c, ok := conn.PgConn().Conn().(*stallConn); ok && d.SQL == s.sql {
		c.stalled.Store(true)
		s.backends.Store(conn.PgConn().PID(), true)
	}
	return ctx
}

func (stallOn) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// stallingStore is a store on a pool of its own whose connections stall when
// they are about to send sql. stalled collects their backends.
func (e *testEnv) stallingStore(sql string, stalled *sync.Map) *Store {
	e.t.Helper()
	var mu sync.Mutex
	var conns []net.Conn
	s := e.ownStore(4, func(cfg *pgxpool.Config) {
		cfg.ConnConfig.TLSConfig, cfg.ConnConfig.Fallbacks = nil, nil
		cfg.ConnConfig.Tracer = stallOn{sql, stalled}
		cfg.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			mu.Lock()
			defer mu.Unlock()
			conns = append(conns, c)
			return &stallConn{Conn: c}, nil
		}
	})
	// Runs before the pool closes: it unblocks a call that never gave up.
	e.t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	return s
}

// A rollback on a stalled connection gives up, so the call returns and a fence
// gives its slots back.
func TestPGRollbackIsBoundedOnAStalledConnection(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	var stalled sync.Map
	s := e.stallingStore("rollback", &stalled)
	boom := errors.New("boom")
	bounded := func(name string, run func() error) error {
		t.Helper()
		done := make(chan error, 1)
		start := time.Now()
		go func() { done <- run() }()
		select {
		case err := <-done:
			if elapsed := time.Since(start); elapsed < 1500*time.Millisecond || elapsed > 5*time.Second {
				t.Fatalf("%s: returned after %s, want the rollback timeout", name, elapsed)
			}
			return err
		case <-time.After(8 * time.Second):
			t.Fatalf("%s: the rollback never gave up", name)
			return nil
		}
	}

	wantErr(t, bounded("fence", func() error {
		return s.withFence(ctx, p.ID, fenceBounded, func(context.Context, pgx.Tx, *Project, time.Time) error { return boom })
	}), boom)
	// The slots came back and the server dropped the row lock with the socket.
	if err := s.withFence(ctx, p.ID, fenceBounded, noop); err != nil {
		t.Fatalf("fence after a stalled one: %v", err)
	}
	wantErr(t, bounded("project transaction", func() error {
		return s.withProjectTx(ctx, p.ID, func(context.Context, pgx.Tx, *Project) error { return boom })
	}), boom)
	if err := bounded("access", func() error {
		_, err := s.Access(ctx, p.ID, e.prn(), OperationQuery, e.clock())
		return err
	}); err != nil {
		t.Fatalf("access: %v", err)
	}
	if err := bounded("schema", func() error {
		return ensureSchema(ctx, s.pool, featureDDL{"broken", `THIS IS NOT SQL`})
	}); err == nil || !strings.Contains(err.Error(), "broken") {
		t.Fatalf("schema: %v", err)
	}
	// No connection whose rollback failed went back to the pool.
	n := 0
	stalled.Range(func(any, any) bool { n++; return true })
	// The pool destroys a released connection asynchronously.
	for deadline := time.Now().Add(5 * time.Second); s.pool.Stat().AcquiredConns() != 0 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if n != 4 || s.pool.Stat().AcquiredConns() != 0 {
		t.Fatalf("stalled backends = %d, want 4; acquired = %d", n, s.pool.Stat().AcquiredConns())
	}
	for _, c := range s.pool.AcquireAllIdle(ctx) {
		if _, ok := stalled.Load(c.Conn().PgConn().PID()); ok {
			t.Errorf("backend %d went back to the pool after a failed rollback", c.Conn().PgConn().PID())
		}
		c.Release()
	}
}

// A commit on a stalled connection fails when the call's time is up, and the
// server loses the transaction with the socket at once: the next fence gets the
// project lock within its lock timeout. pgx itself would keep the socket open
// for 15 seconds after the failure (jackc/pgx#2584), and the backend with it.
func TestPGCommitOnAStalledConnectionReleasesTheTransaction(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	b := e.member(p)
	e.grant(p, b)
	var stalled sync.Map
	s := e.stallingStore("commit", &stalled)
	s.timeout = 2 * time.Second

	failed := func(name string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "commit") {
			t.Fatalf("%s: %v, want a failed commit", name, err)
		}
	}
	// gone waits for the backend of the one stalled commit to leave the server.
	gone := func(name string) {
		t.Helper()
		var pids []uint32
		stalled.Range(func(k, _ any) bool {
			pids = append(pids, k.(uint32))
			stalled.Delete(k)
			return true
		})
		if len(pids) != 1 {
			t.Fatalf("%s: %d stalled commits, want 1", name, len(pids))
		}
		for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			var n int
			if err := e.s.pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE pid = $1`, int64(pids[0])).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n == 0 {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: backend %d of the stalled commit is still there", name, pids[0])
			}
		}
	}

	failed("fence", s.withFence(ctx, p.ID, fenceBounded, noop))
	if err := e.s.withFence(ctx, p.ID, fenceBounded, noop); err != nil {
		t.Fatalf("fence after a stalled commit: %v", err)
	}
	gone("fence")

	failed("project transaction", s.withProjectTx(ctx, p.ID, func(context.Context, pgx.Tx, *Project) error { return nil }))
	if err := e.s.withFence(ctx, p.ID, fenceBounded, noop); err != nil {
		t.Fatalf("fence after a stalled project transaction: %v", err)
	}
	gone("project transaction")

	_, err := s.Access(ctx, p.ID, b, OperationQuery, e.clock())
	failed("access", err)
	gone("access")

	sctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	failed("schema", applySchema(sctx, s.pool, "collab-test-stalled-commit", ""))
	gone("schema")
}

func TestPGSnapshotEndedIsNoOp(t *testing.T) {
	e := newEnv(t)
	p := e.project(e.owner)
	before := e.eventCount(p.ID)
	id, err := newID(snapshotPrefix, e.clock())
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.withFence(context.Background(), p.ID, fenceDeescalate, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
		return e.s.snapshotEnded(ctx, tx, p, id, now)
	}); err != nil || e.eventCount(p.ID) != before {
		t.Fatalf("snapshotEnded: %v", err)
	}
}
