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
	"runtime"
	"strings"
	"testing"
	"time"
	"weak"

	"github.com/jackc/pgx/v5/pgxpool"
)

// None of these needs a database.

func TestOperationSetIsPerStore(t *testing.T) {
	var dark, enabled Store
	enabled.EnableAskOperation()
	for _, c := range []struct {
		s    *Store
		op   string
		want bool
	}{
		{&dark, OperationQuery, true},
		{&dark, OperationAsk, false},
		{&enabled, OperationQuery, true},
		{&enabled, OperationAsk, true},
		{&enabled, "agent.context.write", false},
		{&enabled, "", false},
	} {
		if got := c.s.operationAllowed(c.op); got != c.want {
			t.Errorf("operationAllowed(%q) = %v, want %v", c.op, got, c.want)
		}
	}
	if OperationAsk != "agent.question.ask" || IsAllowedOperation(OperationAsk) {
		t.Fatal("ask must not be allowed process-wide")
	}
}

func TestSnapshotAndRequestIDs(t *testing.T) {
	for prefix, re := range map[string]interface{ MatchString(string) bool }{
		snapshotPrefix: csnRe, requestPrefix: creqRe,
	} {
		id, err := newID(prefix, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if !re.MatchString(id) || !strings.HasPrefix(id, prefix) || re.MatchString(id+"0") || re.MatchString("x"+id) {
			t.Fatalf("bad id %q for %s", id, prefix)
		}
	}
	body := strings.Repeat("0", 26)
	if csnRe.MatchString("creq_"+body) || creqRe.MatchString("csn_"+body) || snapshotPrefix != "csn_" || requestPrefix != "creq_" {
		t.Fatal("snapshot and request ids are not distinct")
	}
}

func TestSnapshotRef(t *testing.T) {
	s := Snapshot{ID: "csn_x", Version: 3, ManifestDigest: "sha256:y"}
	if s.Ref() != (SnapshotRef{SnapshotID: "csn_x", Version: 3, ManifestDigest: "sha256:y"}) {
		t.Fatalf("ref = %+v", s.Ref())
	}
}

func TestTypedRefusals(t *testing.T) {
	var err error = &DeniedError{Reason: ReasonNoGrant}
	var de *DeniedError
	if !errors.Is(err, ErrAccessDenied) || !errors.As(err, &de) || de.Reason != ReasonNoGrant {
		t.Fatalf("denied: %v", err)
	}
	if err.Error() != "collab: access denied: no_grant" {
		t.Fatalf("denied string %q", err)
	}
	for _, c := range []struct {
		kind, want, not error
		text            string
	}{
		{ErrUnsafePath, ErrUnsafePath, ErrProhibitedContent, "collab: unsafe path: document 2, rule r"},
		{ErrProhibitedContent, ErrProhibitedContent, ErrUnsafePath, "collab: prohibited content: document 2, rule r"},
		{nil, ErrProhibitedContent, ErrUnsafePath, "collab: prohibited content: document 2, rule r"},
		// An arbitrary cause could carry content: it is neither wrapped nor printed.
		{errors.New("SENTINEL"), ErrProhibitedContent, ErrUnsafePath, "collab: prohibited content: document 2, rule r"},
	} {
		err := error(&ContentError{Index: 2, Rule: "r", Kind: c.kind})
		if !errors.Is(err, c.want) || errors.Is(err, c.not) || err.Error() != c.text {
			t.Errorf("content error with kind %v: %q", c.kind, err)
		}
	}
}

func TestDefaultSnapshotGateFailsClosed(t *testing.T) {
	ctx := context.Background()
	check := func(g SnapshotGate) {
		t.Helper()
		ref, e1 := g.ResolveForReader(ctx, nil, Project{}, "", "", time.Now())
		e2 := g.CheckForReader(ctx, nil, Project{}, "", SnapshotRef{}, time.Now())
		src, e3 := g.VerifyCitations(ctx, nil, Project{}, SnapshotRef{}, nil, time.Now())
		for _, err := range []error{e1, e2, e3} {
			// A failed read: none of the definitive refusals.
			if !errors.Is(err, ErrSnapshotUnavailable) || errors.Is(err, ErrSnapshotNotFound) || errors.Is(err, ErrSnapshotSuperseded) {
				t.Fatalf("closed gate: %v", err)
			}
		}
		if ref != (SnapshotRef{}) || src != nil {
			t.Fatalf("closed gate released %+v %+v", ref, src)
		}
	}
	var s Store
	check(s.gate())
	fake := &fakeGate{}
	WithSnapshotGate(fake)(&s)
	if s.gate() != SnapshotGate(fake) {
		t.Fatal("WithSnapshotGate ignored")
	}
	s.SetSnapshotGate(nil)
	check(s.gate())
	s.SetSnapshotGate(fake)
	if s.gate() != SnapshotGate(fake) {
		t.Fatal("SetSnapshotGate ignored")
	}
}

type fakeGate struct{ SnapshotGate }

func TestRequireOwnerInTx(t *testing.T) {
	roles := &fakeRoles{roles: [][]string{{"owner"}}}
	s := &Store{roles: roles}
	owner, other := "prn_owner", "prn_other"
	now := time.Now()
	live := &Project{OwnerPrincipal: owner, OwnerTenant: "ta"}
	archived := &Project{OwnerPrincipal: owner, OwnerTenant: "ta", ArchivedAt: &now}
	denied := func(err error) bool {
		var de *DeniedError
		return errors.As(err, &de) && de.Reason == ReasonOwnerRoleLost
	}

	for _, needRole := range []bool{false, true} {
		wantErr(t, s.requireOwnerInTx(live, other, needRole), ErrNotOwner)
		wantErr(t, s.requireOwnerInTx(archived, other, needRole), ErrNotOwner)
	}
	if err := s.requireOwnerInTx(live, owner, true); err != nil {
		t.Fatal(err)
	}
	wantErr(t, s.requireOwnerInTx(archived, owner, true), ErrArchived)

	roles.set([][]string{{"developer"}}, nil)
	if err := s.requireOwnerInTx(live, owner, true); !denied(err) {
		t.Fatalf("role lost: %v", err)
	}
	roles.set(nil, errors.New("gitops down"))
	err := s.requireOwnerInTx(live, owner, true)
	if !errors.Is(err, ErrOwnerRoleUnavailable) || errors.Is(err, ErrAccessDenied) || errors.Is(err, ErrNotFound) {
		t.Fatalf("unreadable role: %v", err)
	}
	wantErr(t, (&Store{}).requireOwnerInTx(live, owner, true), ErrOwnerRoleUnavailable)

	// A de-escalation skips archive and role, whatever their state.
	if err := s.requireOwnerInTx(archived, owner, false); err != nil {
		t.Fatal(err)
	}
}

func TestFeatureOptionsSelectSchema(t *testing.T) {
	names := func(opts ...Option) string {
		var s Store
		for _, o := range opts {
			o(&s)
		}
		var out []string
		for _, f := range s.features {
			out = append(out, f.name)
		}
		if s.askEnabled.Load() {
			out = append(out, "ask-enabled")
		}
		return strings.Join(out, ",")
	}
	for _, c := range []struct{ got, want string }{
		{names(), ""},
		{names(WithSnapshots()), "snapshots"},
		{names(WithInbox()), "inbox"},
		{names(WithSnapshots(), WithInbox()), "snapshots,inbox"},
	} {
		if c.got != c.want {
			t.Errorf("features = %q, want %q", c.got, c.want)
		}
	}
}

// pairRoles answers owner only for the one tenant and principal it was built
// with, so a lookup with the wrong arguments denies.
type pairRoles struct{ tenant, principal string }

func (r pairRoles) MemberRolesForPrincipal(tenant, principalID string) ([][]string, error) {
	if tenant == r.tenant && principalID == r.principal {
		return [][]string{{"owner"}}, nil
	}
	return nil, nil
}

func (pairRoles) LoadPrincipalMembership() {}

func (r pairRoles) LoadedMemberRolesForPrincipal(tenant, principalID string) ([][]string, error) {
	return r.MemberRolesForPrincipal(tenant, principalID)
}

func TestRequireOwnerInTxReadsTheStoredOwner(t *testing.T) {
	s := &Store{roles: pairRoles{"ta", "prn_owner"}}
	if err := s.requireOwnerInTx(&Project{OwnerPrincipal: "prn_owner", OwnerTenant: "ta"}, "prn_owner", true); err != nil {
		t.Fatalf("owner role looked up for the wrong tenant or principal: %v", err)
	}
}

// The slot wait is one bound for both slots together, and a waiter that gets
// its project slot but no global one gives the project slot back.
func TestFenceSlotWaitCoversBothSlots(t *testing.T) {
	var f fenceSlots
	size := func() int { return 1 }
	release, err := f.acquire(context.Background(), "a", size, fenceSlotWait)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	// Another reference keeps the entry of b, so that a leaked slot stays
	// visible; its slot is taken now and freed late in the wait.
	b, _ := f.ref("b", size)
	b.ch <- struct{}{}
	time.AfterFunc(1500*time.Millisecond, func() { <-b.ch })

	start := time.Now()
	_, err = f.acquire(context.Background(), "b", size, fenceSlotWait)
	if elapsed := time.Since(start); !errors.Is(err, ErrBusy) || elapsed < 1900*time.Millisecond || elapsed > 3*time.Second {
		t.Fatalf("project slot late, global slot full: %v after %s, want busy after 2s", err, elapsed)
	}
	if held, refs := len(b.ch), b.refs; held != 0 || refs != 1 {
		t.Fatalf("after the refusal: project slot held=%d refs=%d", held, refs)
	}
}

// A select picks at random among ready cases, so a caller can take both slots
// although it is already cancelled or past the wait. It must give them back.
func TestFenceSlotAdmissionIsRechecked(t *testing.T) {
	size := func() int { return 1 }
	idle := func(f *fenceSlots) {
		t.Helper()
		if len(f.projects) != 0 || len(f.global) != 0 {
			t.Fatalf("slots kept: projects=%d global=%d", len(f.projects), len(f.global))
		}
	}

	// Free slots and a cancelled caller: without the check about a quarter of
	// the attempts are admitted.
	var f fenceSlots
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for range 200 {
		if _, err := f.acquire(ctx, "a", size, fenceSlotWait); !errors.Is(err, context.Canceled) || errors.Is(err, ErrBusy) {
			t.Fatalf("cancelled caller: %v", err)
		}
		idle(&f)
	}

	// A caller that resumes only after the deadline, before the timer is seen.
	for _, c := range []struct {
		after time.Duration
		busy  bool
	}{{fenceSlotWait - time.Nanosecond, false}, {fenceSlotWait, true}, {time.Hour, true}} {
		start := time.Now()
		calls := 0
		f := fenceSlots{now: func() time.Time {
			if calls++; calls == 1 {
				return start
			}
			return start.Add(c.after)
		}}
		release, err := f.acquire(context.Background(), "a", size, fenceSlotWait)
		if c.busy != errors.Is(err, ErrBusy) || c.busy != (release == nil) {
			t.Fatalf("resumed after %s: %v", c.after, err)
		}
		if release != nil {
			release()
		}
		idle(&f)
	}
}

// One deadline covers both waits: what is past when the second one starts is
// refused at once, not waited for again.
func TestFenceSlotDeadlineIsAbsolute(t *testing.T) {
	size := func() int { return 1 }
	start := time.Now()
	calls := 0
	// The deadline is set and the project slot taken at start; the caller
	// resumes only after the deadline, with the global slot still occupied.
	f := fenceSlots{now: func() time.Time {
		if calls++; calls <= 2 {
			return start
		}
		return start.Add(fenceSlotWait)
	}}
	_, global := f.ref("other", size)
	global <- struct{}{}
	_, err := f.acquire(context.Background(), "a", size, fenceSlotWait)
	if elapsed := time.Since(start); !errors.Is(err, ErrBusy) || elapsed > time.Second {
		t.Fatalf("expired deadline: %v after %s, want busy at once", err, elapsed)
	}
}

// A pool has one limiter for as long as it lives, whatever stores come and go.
func TestFenceSlotsArePerPool(t *testing.T) {
	one, two := &pgxpool.Pool{}, &pgxpool.Pool{}
	a := fenceSlotsFor(one)
	if fenceSlotsFor(one) != a || fenceSlotsFor(two) == a {
		t.Fatal("limiters are not one per pool")
	}
	runtime.KeepAlive(two)

	// The entry goes with the pool.
	var key weak.Pointer[pgxpool.Pool]
	func() {
		p := &pgxpool.Pool{}
		fenceSlotsFor(p)
		key = weak.Make(p)
	}()
	held := func() bool {
		poolSlots.Lock()
		defer poolSlots.Unlock()
		_, ok := poolSlots.byPool[key]
		return ok
	}
	for deadline := time.Now().Add(5 * time.Second); held(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("limiter of a collected pool kept")
		}
		runtime.GC()
	}
	runtime.KeepAlive(one)
}

func TestFenceSlotsForgetIdleProjects(t *testing.T) {
	var f fenceSlots
	size := func() int { return 1 }
	release, err := f.acquire(context.Background(), "a", size, fenceSlotWait)
	if err != nil {
		t.Fatal(err)
	}
	// A cancelled waiter gets its own context error, not ErrBusy, whether it
	// waits for the project slot or the global one.
	for _, project := range []string{"a", "b"} {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := f.acquire(ctx, project, size, fenceSlotWait); !errors.Is(err, context.Canceled) || errors.Is(err, ErrBusy) {
			t.Fatalf("cancelled waiter on %s: %v", project, err)
		}
	}
	if len(f.projects) != 1 {
		t.Fatalf("projects held = %d, want 1", len(f.projects))
	}
	release()
	if len(f.projects) != 0 || len(f.global) != 0 {
		t.Fatalf("idle: projects=%d global=%d", len(f.projects), len(f.global))
	}
}
