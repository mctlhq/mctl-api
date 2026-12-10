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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// What a snapshot call may cost and tell before and after its fence.

// A grant or a retention that ends while the fence is still reading releases
// nothing: its deadline is looked at again once the fence has committed.
func TestPGSnapshotReadDeadlinePassedBeforeCommit(t *testing.T) {
	e := newSnapEnv(t)
	p := e.project(e.owner)
	m := e.member(p)
	e.grantFor(p, m, OperationQuery, time.Hour)
	snap := e.publish(e.stage(p, m))
	start := e.now.Load()
	// during runs op with the clock moved by d between the reads and the commit.
	during := func(op readOp, caller string, d time.Duration) (any, error) {
		s := e.peer()
		var once sync.Once
		s.fenceHook = func(point string) {
			if point == fencePointBeforeCommit {
				once.Do(func() { e.advance(d) })
			}
		}
		defer e.now.Store(start)
		return op.call(s, snap, caller)
	}
	for _, op := range readOps {
		t.Run("grant/"+op.name, func(t *testing.T) {
			// Exactly at its end a grant is over.
			e.grantEnds(p, m, time.Hour)
			got, err := during(op, m, time.Hour)
			if op.name == "list" {
				if err != nil || gotAnything(got) {
					t.Fatalf("list: %+v %v", got, err)
				}
				return
			}
			wantDenied(t, err, ReasonGrantExpired)
			if gotAnything(got) {
				t.Fatalf("released: %+v", got)
			}
		})
		t.Run("retention/"+op.name, func(t *testing.T) {
			e.grantEnds(p, m, MaxGrantTTL)
			got, err := during(op, m, 7*24*time.Hour)
			if op.name == "list" {
				if err != nil || gotAnything(got) {
					t.Fatalf("list: %+v %v", got, err)
				}
				return
			}
			wantErr(t, err, ErrSnapshotNotFound)
			if gotAnything(got) {
				t.Fatalf("released: %+v", got)
			}
		})
		t.Run("retention, owner/"+op.name, func(t *testing.T) {
			got, err := during(op, e.owner, 7*24*time.Hour)
			switch op.name {
			case "list":
				if err != nil || gotAnything(got) {
					t.Fatalf("list: %+v %v", got, err)
				}
			case "get":
				// As for an owner with nothing published.
				read, _ := got.(SnapshotRead)
				if err != nil || !isZeroSnapshot(read.Snapshot) {
					t.Fatalf("get: %+v %v", got, err)
				}
			default:
				wantErr(t, err, ErrSnapshotNotFound)
				if gotAnything(got) {
					t.Fatalf("released: %+v", got)
				}
			}
		})
	}
}

// A list collects over many fences: what ends while later ones run is not in the
// answer.
func TestPGSnapshotListDropsWhatEndedWhileItRan(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	older, m, oldSnap := e.shared()
	e.advance(time.Second)
	newer := e.project(e.owner)
	e.join(newer, m)
	e.grantFor(newer, m, OperationQuery, MaxGrantTTL)
	newSnap := e.publish(e.stage(newer, m))
	start := e.now.Load()
	// list runs one list with the clock moved by an hour while the second, older,
	// candidate is decided: the newer one has been collected by then.
	list := func(caller string) (SnapshotList, error) {
		s := e.peer()
		var fences int
		s.fenceHook = func(point string) {
			if point == fencePointBeforeCommit {
				if fences++; fences == 2 {
					e.advance(time.Hour)
				}
			}
		}
		defer e.now.Store(start)
		return s.ListSnapshots(ctx, caller)
	}
	onlyOld := func(what, caller string) {
		t.Helper()
		got, err := list(caller)
		if err != nil || got.Truncated || len(got.Items) != 1 || got.Items[0].Snapshot.ID != oldSnap.ID {
			t.Fatalf("%s: %+v %v", what, got, err)
		}
	}
	// Exactly at its end a grant, like a retention, is over.
	e.grantEnds(newer, m, time.Hour)
	onlyOld("grant", m)
	e.grantEnds(newer, m, MaxGrantTTL)
	e.retainUntil(newSnap.ID, e.clock().Add(time.Hour))
	onlyOld("retention", m)
	onlyOld("retention, owner", e.owner)
	// Nothing left is the empty list.
	for _, id := range strings.Fields(e.scalar(`SELECT string_agg(id, ' ') FROM collab_snapshots
		WHERE project_id = $1 AND state = 'published'`, older.ID)) {
		e.retainUntil(id, e.clock().Add(time.Hour))
	}
	if got, err := list(m); err != nil || gotAnything(got) {
		t.Fatalf("nothing left: %+v %v", got, err)
	}
}

// Where a list stops early, it is truncated only if one more than it holds still
// stands once the last of them was decided.
func TestPGSnapshotListTruncatedByWhatStillStands(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	me := e.prn()
	var owner string
	var published []Snapshot
	var projects []Project
	for i := range MaxSharedSnapshotsListed + 2 {
		if i%MaxProjectsPerOwner == 0 {
			owner = e.prn()
		}
		p := e.project(owner)
		e.join(p, me)
		e.grantFor(p, me, OperationQuery, MaxGrantTTL)
		e.advance(time.Second)
		projects = append(projects, p)
		published = append(published, e.publish(e.stage(p, me)))
	}
	newest := len(published) - 1
	e.grantEnds(projects[newest], me, time.Hour)
	start := e.now.Load()
	// list moves the clock past the end of the newest grant while the candidate
	// that is one more than a list holds is decided.
	list := func() SnapshotList {
		t.Helper()
		s := e.peer()
		var fences int
		s.fenceHook = func(point string) {
			if point == fencePointBeforeCommit {
				if fences++; fences == MaxSharedSnapshotsListed+1 {
					e.advance(time.Hour)
				}
			}
		}
		defer e.now.Store(start)
		got, err := s.ListSnapshots(ctx, me)
		if err != nil || slices.ContainsFunc(got.Items, func(r SnapshotRead) bool { return r.Snapshot.ID == published[newest].ID }) {
			t.Fatalf("list: %d items, %v", len(got.Items), err)
		}
		return got
	}
	// One more candidate remains: it is decided and shows the list truncated.
	got := list()
	if len(got.Items) != MaxSharedSnapshotsListed || !got.Truncated || got.Items[0].Snapshot.ID != published[newest-1].ID {
		t.Fatalf("with one more: %d %v", len(got.Items), got.Truncated)
	}
	// Without it the list is full and complete.
	e.exec(`UPDATE collab_snapshots SET ended_at = retain_until WHERE id = $1`, published[0].ID)
	got = list()
	if len(got.Items) != MaxSharedSnapshotsListed || got.Truncated {
		t.Fatalf("without one more: %d %v", len(got.Items), got.Truncated)
	}
}

// A stage that expires while the fence of the owner read is still reading is not
// among the live stages of the answer.
func TestPGSnapshotOwnerGetDropsStagesOverAtTheCommit(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m, snap := e.shared()
	e.stage(p, m)
	e.advance(time.Hour)
	later := e.stage(p, m)
	start := e.now.Load()
	get := func(d time.Duration) SnapshotRead {
		t.Helper()
		s := e.peer()
		var once sync.Once
		s.fenceHook = func(point string) {
			if point == fencePointBeforeCommit {
				once.Do(func() { e.advance(d) })
			}
		}
		defer e.now.Store(start)
		got, err := s.GetSnapshot(ctx, p.ID, e.owner)
		if err != nil || got.Snapshot.ID != snap.ID {
			t.Fatalf("get: %+v %v", got, err)
		}
		return got
	}
	// Exactly at its end a stage is over.
	if got := get(SnapshotStageTTL - time.Hour); len(got.Stages) != 1 || got.Stages[0].ID != later.ID {
		t.Fatalf("one over: %+v", got.Stages)
	}
	if got := get(SnapshotStageTTL); got.Stages != nil {
		t.Fatalf("both over: %+v", got.Stages)
	}
}

// The relation lookup ahead of a fence and the fence are one call with one
// budget: time spent in the first is gone for the second.
func TestPGSnapshotLookupAndFenceShareOneBudget(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m, snap := e.shared()
	staged := e.stage(p, m)
	const budget, stall = 3 * time.Second, 2 * time.Second
	// In this order: the later calls change what the earlier ones read.
	for _, name := range []string{"get", "search", "read", "preview", "stage", "publish", "discard", "unshare"} {
		t.Run(name, func(t *testing.T) {
			s := e.peer()
			s.timeout = budget
			var fenced atomic.Bool
			s.fenceHook = func(point string) {
				if point == fencePointLocked {
					fenced.Store(true)
					time.Sleep(stall)
				}
			}
			caller := m
			if name == "stage" || name == "unshare" {
				caller = e.owner
			}
			calls := projectCalls(s, snap, p.ID, caller)
			calls["preview"] = func() error { _, err := s.GetSnapshotPreviewFor(ctx, staged.ID, e.owner); return err }
			calls["publish"] = func() error {
				_, err := s.PublishSnapshot(ctx, snap.ID, e.owner, snap.ManifestDigest)
				return err
			}
			calls["discard"] = func() error { _, err := s.DiscardSnapshot(ctx, staged.ID, e.owner); return err }
			// The lookups of the calls on a project read the memberships, those of
			// the calls on a snapshot the snapshots.
			table := "collab_memberships"
			if name == "preview" || name == "publish" || name == "discard" {
				table = "collab_snapshots"
			}
			tx, err := e.s.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(context.Background()) }()
			if _, err := tx.Exec(ctx, `LOCK TABLE `+table+` IN ACCESS EXCLUSIVE MODE`); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			call := calls[name]
			go func() { done <- call() }()
			e.waitForLockWaiter()
			time.Sleep(stall)
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			err = <-done
			if !fenced.Load() || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("fenced %t, %v: the lookup and the fence each had a budget", fenced.Load(), err)
			}
		})
	}
}

// grantEnds moves the end of m's query grant to d after the clock.
func (e *snapEnv) grantEnds(p Project, m string, d time.Duration) {
	e.t.Helper()
	e.exec(`UPDATE collab_grants SET expires_at = $3 WHERE project_id = $1 AND grantee_principal = $2`,
		p.ID, m, e.clock().Add(d))
}

// takeGlobalSlots occupies every global slot of the pool of s.
func takeGlobalSlots(t *testing.T, s *Store) func() {
	t.Helper()
	var releases []func()
	for range s.globalFenceSlots() {
		release, err := s.slots.acquireGlobal(context.Background(), s.globalFenceSlots, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, release)
	}
	var once sync.Once
	free := func() {
		once.Do(func() {
			for _, r := range releases {
				r()
			}
		})
	}
	t.Cleanup(free)
	return free
}

// projectCalls are the project-addressed snapshot calls of a bounded class.
func projectCalls(s *Store, snap Snapshot, projectID, caller string) map[string]func() error {
	ctx := context.Background()
	return map[string]func() error{
		"get": func() error { _, err := s.GetSnapshot(ctx, projectID, caller); return err },
		"search": func() error {
			_, err := s.SearchSnapshot(ctx, SearchInput{ProjectID: projectID, Caller: caller, Query: "alpha"})
			return err
		},
		"read": func() error {
			_, err := s.ReadSource(ctx, ReadInput{ProjectID: projectID, Caller: caller, SnapshotID: snap.ID,
				SourceID: snap.Sources[0].SourceID})
			return err
		},
		"stage": func() error {
			in := stageInput(Project{ID: projectID, OwnerPrincipal: caller}, snap.Owner.Audience...)
			_, err := s.StageSnapshot(ctx, in)
			return err
		},
		"unshare": func() error { _, err := s.UnshareProject(ctx, projectID, caller); return err },
	}
}

// Someone with no relation to a project is told what they are told of an
// unknown id, at once, while the project's turn and row are taken; a member who
// is not the owner learns that of an owner call just as fast.
func TestPGSnapshotStrangerNeverWaitsForTheProject(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m, snap := e.shared()
	removed := e.reader(p)
	if _, err := e.s.RemoveMember(ctx, p.ID, removed, e.owner); err != nil {
		t.Fatal(err)
	}
	unknown, err := newID(projectPrefix, e.clock())
	if err != nil {
		t.Fatal(err)
	}
	// answers runs every call at once and returns what each said.
	answers := func(projectID, caller string, names ...string) map[string]error {
		t.Helper()
		calls := projectCalls(e.s, snap, projectID, caller)
		done := map[string]chan error{}
		for _, name := range names {
			ch, call := make(chan error, 1), calls[name]
			done[name] = ch
			go func() { ch <- call() }()
		}
		out := map[string]error{}
		for name, ch := range done {
			select {
			case out[name] = <-ch:
			case <-time.After(time.Second):
				t.Errorf("%s by %s waited for the project", name, caller)
			}
		}
		return out
	}
	all := []string{"get", "search", "read", "stage", "unshare"}
	check := func(what string) {
		t.Helper()
		for _, caller := range []string{e.prn(), removed} {
			for _, projectID := range []string{p.ID, unknown} {
				for name, err := range answers(projectID, caller, all...) {
					if err != ErrNotFound {
						t.Errorf("%s, %s of %s: %v", what, name, projectID, err)
					}
				}
			}
		}
		for name, err := range answers(p.ID, m, "stage", "unshare") {
			if err != ErrNotOwner {
				t.Errorf("%s, %s by a member: %v", what, name, err)
			}
		}
	}
	tx := e.lockRow(p.ID)
	check("row locked")
	// Someone related does wait for the row.
	for _, call := range []string{"get", "search", "read", "stage"} {
		caller := m
		if call == "stage" {
			caller = e.owner
		}
		wantErr(t, projectCalls(e.s, snap, p.ID, caller)[call](), ErrBusy)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	release, err := e.s.slots.acquire(ctx, p.ID, e.s.globalFenceSlots, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	check("turn taken")
}

// Whatever a bounded snapshot call reads from the pool before a fence takes a
// global slot; the de-escalations take none.
func TestPGSnapshotLookupsUseTheLimiter(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m, snap := e.shared()
	staged := e.stage(p, m)
	stranger := e.prn()
	unknown, err := newID(projectPrefix, e.clock())
	if err != nil {
		t.Fatal(err)
	}
	free := takeGlobalSlots(t, e.s)
	calls := projectCalls(e.s, snap, unknown, stranger)
	delete(calls, "unshare")
	calls["list"] = func() error { _, err := e.s.ListSnapshots(ctx, stranger); return err }
	calls["preview"] = func() error { _, err := e.s.GetSnapshotPreviewFor(ctx, staged.ID, stranger); return err }
	calls["publish"] = func() error {
		_, err := e.s.PublishSnapshot(ctx, staged.ID, stranger, staged.ManifestDigest)
		return err
	}
	calls["purge"] = func() error { _, err := e.s.PurgeSnapshotContent(ctx); return err }
	var wg sync.WaitGroup
	for name, call := range calls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := call(); !errors.Is(err, ErrBusy) {
				t.Errorf("%s read the pool without a slot: %v", name, err)
			}
		}()
	}
	wg.Wait()
	if _, err := e.s.DiscardSnapshot(ctx, staged.ID, e.owner); err != nil {
		t.Fatalf("discard: %v", err)
	}
	if _, err := e.s.UnshareProject(ctx, p.ID, e.owner); err != nil {
		t.Fatalf("unshare: %v", err)
	}
	free()
}

// With a single global slot every call still gets through: a lookup gives its
// slot back before the fence that follows asks for one.
func TestPGSnapshotCallsNeedOneSlotAtATime(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m, snap := e.shared()
	staged := e.stage(p, m)
	s := e.store(map[string]string{"search_path": e.schema, "pool_max_conns": "3"}, WithSnapshots())
	if n := s.globalFenceSlots(); n != 1 {
		t.Fatalf("global slots = %d", n)
	}
	wantReadable(t, s, snap, m)
	if _, err := s.GetSnapshotPreviewFor(ctx, staged.ID, e.owner); err != nil {
		t.Fatalf("preview: %v", err)
	}
	next, err := tryPublish(s, staged)
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	if _, err := s.StageSnapshot(ctx, stageInput(p, m)); err != nil {
		t.Fatalf("stage: %v", err)
	}
	e.advance(8 * 24 * time.Hour)
	if n, err := s.PurgeSnapshotContent(ctx); err != nil || n != 2 || !e.ended(next.ID) {
		t.Fatalf("purge: %d %v", n, err)
	}
}

// The whole list has the budget of one call, however many projects it decides:
// when it runs out the call fails.
func TestPGSnapshotListHasOneBudget(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	_, m, _ := e.shared()
	for range 3 {
		p := e.project(e.owner)
		e.join(p, m)
		e.grantFor(p, m, OperationQuery, MaxGrantTTL)
		e.publish(e.stage(p, m))
	}
	s := e.peer()
	s.timeout = 2 * time.Second
	var fences int
	s.fenceHook = func(point string) {
		if point == fencePointBeforeCommit {
			fences++
			time.Sleep(700 * time.Millisecond)
		}
	}
	list, err := s.ListSnapshots(ctx, m)
	if !errors.Is(err, context.DeadlineExceeded) || gotAnything(list) {
		t.Fatalf("after %d fences: %d items, %v", fences, len(list.Items), err)
	}
}

// More candidates than one list decides, with the answer still open, is a
// failed read and not a shorter list.
func TestPGSnapshotListCandidateBound(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	_, m, _ := e.shared()
	for range 2 {
		p := e.project(e.owner)
		e.join(p, m)
		e.grantFor(p, m, OperationQuery, MaxGrantTTL)
		e.publish(e.stage(p, m))
	}
	s := e.peer()
	s.listCandidates = 3
	if list, err := s.ListSnapshots(ctx, m); err != nil || len(list.Items) != 3 || list.Truncated {
		t.Fatalf("at the bound: %+v %v", list, err)
	}
	s.listCandidates = 2
	if c, err := s.snapshotCandidates(ctx, m); err != nil || len(c) != 3 {
		t.Fatalf("discovery is unbounded: %v %v", c, err)
	}
	s.listCandidates = 1
	if c, err := s.snapshotCandidates(ctx, m); err != nil || len(c) != 2 {
		t.Fatalf("discovery reads more than one beyond the bound: %v %v", c, err)
	}
	list, err := s.ListSnapshots(ctx, m)
	if !errors.Is(err, ErrSnapshotUnavailable) || gotAnything(list) {
		t.Fatalf("over the bound: %+v %v", list, err)
	}
}

// A grantee without a live query grant, and anyone past the retention, has no
// candidate to be fenced.
func TestPGSnapshotListCandidatesNeedALiveGrant(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	m := e.member(p)
	snap := e.publish(e.stage(p, m))
	want := func(what, caller string, projects ...string) {
		t.Helper()
		got, err := e.s.snapshotCandidates(ctx, caller)
		if err != nil || !slices.Equal(got, projects) {
			t.Fatalf("%s: candidates %v %v, want %v", what, got, err, projects)
		}
	}
	want("no grant", m)
	e.grant(p, m)
	e.exec(`UPDATE collab_grants SET operation = 'agent.question.ask' WHERE project_id = $1`, p.ID)
	want("another operation", m)
	e.exec(`DELETE FROM collab_grants WHERE project_id = $1`, p.ID)
	g, err := e.s.RequestGrant(ctx, p.ID, e.owner, m, OperationQuery, e.clock().Add(time.Hour), key())
	if err != nil {
		t.Fatal(err)
	}
	want("pending", m)
	if _, err := e.s.ConfirmGrant(ctx, g.ID, e.owner); err != nil {
		t.Fatal(err)
	}
	want("live", m, snap.ProjectID)
	e.advance(time.Hour)
	want("expired", m)
	want("owner needs none", e.owner, snap.ProjectID)
	e.advance(7 * 24 * time.Hour)
	want("past retention, owner", e.owner)
}

// An audience that cannot be read never makes a project quietly missing.
func TestPGSnapshotUnreadableAudienceIsNoOmission(t *testing.T) {
	e := newSnapEnv(t)
	_, m, snap := e.shared()
	good := e.scalar(`SELECT audience::text FROM collab_snapshots WHERE id = $1`, snap.ID)
	for _, bad := range []string{
		`{"broken":1}`, `"text"`, `null`, `[]`, `["` + m + `"]`, `[1]`,
		`[{"principal_id":"` + m + `"}]`,
		`[{"invitation_id":"x"}]`,
		`[{"principal_id":"` + m + `","invitation_id":null}]`,
		`[{"principal_id":"` + m + `","invitation_id":""}]`,
		`[{"principal_id":"","invitation_id":"x"}]`,
		`[{"principal_id":1,"invitation_id":"x"}]`,
	} {
		e.exec(`UPDATE collab_snapshots SET audience = $2::jsonb WHERE id = $1`, snap.ID, bad)
		for _, op := range readOps {
			got, err := op.call(e.s, snap, m)
			if err == nil || unreadable(err) || errors.Is(err, ErrDigestMismatch) || gotAnything(got) {
				t.Errorf("%s, %s: %+v %v", bad, op.name, got, err)
			}
		}
	}
	e.exec(`UPDATE collab_snapshots SET audience = $2::jsonb WHERE id = $1`, snap.ID, good)
	wantReadable(t, e.s, snap, m)
}

// A stored audience that cannot be read is one fixed error, from every read and
// from the page preview: no decoder text and no stored value in it.
func TestPGSnapshotStoredAudienceErrorsRepeatNoValue(t *testing.T) {
	e := newSnapEnv(t)
	_, m, snap := e.shared()
	const sentinel = "918273645546372819"
	for name, audience := range map[string]string{
		"number for a principal":   `[{"principal_id":` + sentinel + sentinel + `,"invitation_id":"x"}]`,
		"number for an invitation": `[{"principal_id":"x","invitation_id":1.` + sentinel + `}]`,
		"number for a member":      `[` + sentinel + `]`,
		"not an array":             `"` + sentinel + `"`,
		"incomplete member":        `[{"principal_id":"` + sentinel + `"}]`,
	} {
		e.exec(`UPDATE collab_snapshots SET audience = $2::jsonb WHERE id = $1`, snap.ID, audience)
		_, err := e.s.GetSnapshotPreviewFor(context.Background(), snap.ID, e.owner)
		failures := map[string]error{"preview": err}
		for _, caller := range []string{e.owner, m} {
			for _, op := range readOps {
				_, failures[op.name+" by "+caller] = op.call(e.s, snap, caller)
			}
		}
		for call, err := range failures {
			if !errors.Is(err, errStoredAudience) || strings.Contains(err.Error(), sentinel[:6]) ||
				strings.Contains(err.Error(), "unmarshal") {
				t.Errorf("%s, %s: %v", name, call, err)
			}
		}
	}
}

// Expired stages the purge has not reached are left in the database: an owner
// read decodes none of them.
func TestPGSnapshotOwnerGetLeavesExpiredStages(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m, snap := e.shared()
	old := e.stage(p, m)
	e.advance(SnapshotStageTTL) // exactly at its end a stage is over
	live := e.stage(p, m)
	e.exec(`UPDATE collab_snapshots SET audience = '{"broken":1}' WHERE id = $1`, old.ID)
	got, err := e.s.GetSnapshot(ctx, p.ID, e.owner)
	if err != nil || got.Snapshot.ID != snap.ID || len(got.Stages) != 1 || got.Stages[0].ID != live.ID {
		t.Fatalf("get: %+v %v", got, err)
	}
}

// The indexes of the reads reach a database that already has the first merged
// snapshot schema.
func TestPGSnapshotReadIndexesReachAMergedSchema(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	has := func(index string) bool {
		t.Helper()
		return e.scalar(`SELECT count(*) FROM pg_indexes WHERE schemaname = $1 AND indexname = $2`, e.schema, index) == "1"
	}
	added := []string{"collab_snapshots_live_stages", "collab_memberships_active_principal"}
	for _, index := range added {
		e.exec(`DROP INDEX IF EXISTS ` + index)
	}
	if err := ensureSchema(ctx, e.s.pool, featureDDL{featureSnapshots, schemaSnapshot}); err != nil {
		t.Fatal(err)
	}
	for _, index := range added {
		if !has(index) {
			t.Errorf("no index %s", index)
		}
	}
}

// The preview names the version it replaces only if the replaced publication
// still matches its manifest.
func TestPGSnapshotPreviewVerifiesTheReplacedPublication(t *testing.T) {
	e := newSnapEnv(t)
	ctx := context.Background()
	p, m, current := e.shared()
	next := e.stage(p, m)
	preview := func() (SnapshotPreview, error) { return e.s.GetSnapshotPreviewFor(ctx, next.ID, e.owner) }
	mismatch := func(what string) {
		t.Helper()
		got, err := preview()
		if !errors.Is(err, ErrDigestMismatch) || gotAnything(got) {
			t.Fatalf("%s: %+v %v", what, got, err)
		}
	}
	// Both numbers moved alike: they agree with each other and not with the
	// manifest.
	e.exec(`UPDATE collab_snapshots SET version = version + 4, base_version = base_version + 4 WHERE id = $1`, current.ID)
	mismatch("version and base moved")
	e.exec(`UPDATE collab_snapshots SET version = version - 4, base_version = base_version - 4 WHERE id = $1`, current.ID)
	e.exec(`UPDATE collab_snapshot_documents SET revision = 'forged' WHERE snapshot_id = $1`, current.ID)
	mismatch("source metadata")
	e.exec(`UPDATE collab_snapshot_documents SET revision = '' WHERE snapshot_id = $1`, current.ID)
	if got, err := preview(); err != nil || got.ReplacesVersion != 1 {
		t.Fatalf("preview: %+v %v", got, err)
	}
	e.exec(`ALTER TABLE collab_snapshot_documents ALTER COLUMN revision DROP NOT NULL`)
	e.exec(`UPDATE collab_snapshot_documents SET revision = NULL WHERE snapshot_id = $1`, current.ID)
	if got, err := preview(); err == nil || errors.Is(err, ErrDigestMismatch) || gotAnything(got) {
		t.Fatalf("unreadable sources: %+v %v", got, err)
	}
	// Emptied by the purge, there is nothing left to match. The purge deletes
	// by retention only what it can read.
	e.exec(`UPDATE collab_snapshot_documents SET revision = '' WHERE snapshot_id = $1`, current.ID)
	e.retainUntil(current.ID, e.clock())
	if _, err := e.s.PurgeSnapshotContent(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := preview(); err != nil || got.ReplacesVersion != 1 {
		t.Fatalf("emptied: %+v %v", got, err)
	}
}
