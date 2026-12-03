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
	"strings"
	"testing"
	"time"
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

func TestFenceSlotsForgetIdleProjects(t *testing.T) {
	var f fenceSlots
	size := func() int { return 1 }
	release, err := f.acquire(context.Background(), "a", size)
	if err != nil {
		t.Fatal(err)
	}
	// A cancelled waiter gets its own context error, not ErrBusy, whether it
	// waits for the project slot or the global one.
	for _, project := range []string{"a", "b"} {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := f.acquire(ctx, project, size); !errors.Is(err, context.Canceled) || errors.Is(err, ErrBusy) {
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
