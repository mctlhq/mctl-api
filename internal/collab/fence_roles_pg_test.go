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
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/mctlhq/mctl-api/internal/pgshared"
)

// missError is a role that is not in memory.
type missError struct{}

func (missError) Error() string   { return "not observed" }
func (missError) NotLoaded() bool { return true }

// failedRoles holds a read that failed, which no load changes.
type failedRoles struct{ fileRoles }

func (*failedRoles) LoadedMemberRolesForPrincipal(string, string) ([][]string, error) {
	return nil, errors.New("tenant values do not parse")
}

// fileRoles is a reader whose loaded read answers only after a load, as the
// gitops reader does when it has no snapshot. It counts the calls that may
// read files, and onLoad stands for that reading.
type fileRoles struct {
	loaded      atomic.Bool
	broken      atomic.Bool // a load no longer makes anything readable
	loads, live atomic.Int32
	onLoad      func()
	answer      [][]string // nil is the owner
}

func (r *fileRoles) MemberRolesForPrincipal(string, string) ([][]string, error) {
	r.live.Add(1)
	return [][]string{{"owner"}}, nil
}

func (r *fileRoles) LoadPrincipalMembership() {
	r.loads.Add(1)
	if r.onLoad != nil {
		r.onLoad()
	}
	r.loaded.Store(!r.broken.Load())
}

func (r *fileRoles) LoadedMemberRolesForPrincipal(string, string) ([][]string, error) {
	if !r.loaded.Load() {
		return nil, missError{}
	}
	if r.answer != nil {
		return r.answer, nil
	}
	return [][]string{{"owner"}}, nil
}

// slotsInUse counts the fence slots held or waited for.
func slotsInUse(s *Store) int {
	s.slots.mu.Lock()
	defer s.slots.mu.Unlock()
	return len(s.slots.global) + len(s.slots.projects)
}

// A bounded fence that finds no owner role loaded reads it from files while it
// holds no slot, connection or project lock, and decides again under the lock
// from memory.
func TestPGFenceLoadsTheOwnerRoleBeforeItHoldsAnything(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	b := e.member(p)
	e.grant(p, b)
	s := e.store(map[string]string{"pool_max_conns": "4"})
	roles := &fileRoles{}
	s.roles = roles
	roles.onLoad = func() {
		if conns, slots := s.pool.Stat().AcquiredConns(), slotsInUse(s); conns != 0 || slots != 0 {
			t.Errorf("owner role loaded holding %d connections and %d slots", conns, slots)
		}
	}
	owner := func(_ context.Context, _ pgx.Tx, p *Project, _ time.Time) error {
		return s.requireOwnerInTx(p, p.OwnerPrincipal, true)
	}
	for _, c := range []struct {
		name string
		run  func() error
	}{
		{"grantee", func() error { _, err := grantFence(ctx, s, p.ID, b); return err }},
		{"owner", func() error { return s.withFence(ctx, p.ID, fenceBounded, owner) }},
		{"ask", func() error { return s.withAskFence(ctx, p.ID, b, owner) }},
	} {
		roles.loaded.Store(false)
		before := roles.loads.Load()
		if err := c.run(); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if n := roles.loads.Load() - before; n != 1 || roles.live.Load() != 0 {
			t.Errorf("%s: %d loads, %d reads that may touch files", c.name, n, roles.live.Load())
		}
		// With the role in memory nothing is read.
		before = roles.loads.Load()
		if err := c.run(); err != nil || roles.loads.Load() != before {
			t.Errorf("%s, loaded: %v, %d loads", c.name, err, roles.loads.Load()-before)
		}
	}

	// A bounded fence that needs no role reads none, loaded or not, and
	// neither does one whose caller has gone.
	roles.loaded.Store(false)
	idle := roles.loads.Load()
	if err := s.withFence(ctx, p.ID, fenceBounded, noop); err != nil || roles.loads.Load() != idle {
		t.Errorf("role-free fence: %v, %d loads", err, roles.loads.Load()-idle)
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.withFence(gone, p.ID, fenceBounded, owner); !errors.Is(err, context.Canceled) || roles.loads.Load() != idle {
		t.Errorf("canceled call: %v, %d loads", err, roles.loads.Load()-idle)
	}

	// A de-escalation needs no role and must not wait for the file system.
	before := roles.loads.Load()
	if err := s.withFence(ctx, p.ID, fenceDeescalate, noop); err != nil || roles.loads.Load() != before {
		t.Errorf("de-escalation: %v, %d loads", err, roles.loads.Load()-before)
	}

	// What the load did not make readable is unavailable, never a fallback to
	// the reading call.
	// A de-escalation loads nothing, so it shows the unloaded state.
	roles.loaded.Store(false)
	if err := s.withFence(ctx, p.ID, fenceDeescalate, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
		_, err := s.requireGrantInTx(ctx, tx, p, b, OperationQuery, now)
		wantErr(t, err, ErrOwnerRoleUnavailable)
		wantErr(t, s.requireOwnerInTx(p, p.OwnerPrincipal, true), ErrOwnerRoleUnavailable)
		return nil
	}); err != nil || roles.live.Load() != 0 {
		t.Fatalf("unloaded role: %v, %d reads that may touch files", err, roles.live.Load())
	}

	// Access keeps the reading call and loads nothing.
	before = roles.loads.Load()
	if d, err := s.Access(ctx, p.ID, b, OperationQuery, e.clock()); err != nil || !d.Allowed ||
		roles.live.Load() != 1 || roles.loads.Load() != before {
		t.Fatalf("Access: %+v %v, live=%d", d, err, roles.live.Load())
	}
}

// A role that one load does not bring into memory, as when a refresh replaces
// the snapshot with one it cannot keep, fails the call after one more run.
func TestPGFenceLoadsTheOwnerRoleOnce(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	b := e.member(p)
	e.grant(p, b)
	s := e.store(nil)
	roles := &fileRoles{}
	s.roles = roles
	roles.onLoad = func() { roles.broken.Store(true) }
	runs := 0
	err := s.withFence(ctx, p.ID, fenceBounded, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
		runs++
		_, err := s.requireGrantInTx(ctx, tx, p, b, OperationQuery, now)
		return err
	})
	if !errors.Is(err, ErrOwnerRoleUnavailable) || runs != 2 || roles.loads.Load() != 1 {
		t.Fatalf("%v after %d runs and %d loads", err, runs, roles.loads.Load())
	}
	if n := slotsInUse(s); n != 0 {
		t.Fatalf("%d slots kept", n)
	}
}

// A refused run whose rollback fails may leave the project lock held on the
// server, so nothing is loaded or run again after it.
func TestPGFenceDoesNotRetryAfterAFailedRollback(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	s := e.store(nil)
	other := e.store(nil)
	roles := &fileRoles{}
	s.roles = roles
	runs := 0
	err := s.withFence(ctx, p.ID, fenceBounded, func(ctx context.Context, tx pgx.Tx, p *Project, _ time.Time) error {
		runs++
		var pid int
		if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			return err
		}
		if _, err := other.pool.Exec(ctx, `SELECT pg_terminate_backend($1, 5000)`, pid); err != nil {
			t.Fatal(err)
		}
		return s.requireOwnerInTx(p, p.OwnerPrincipal, true)
	})
	if !errors.Is(err, ErrOwnerRoleUnavailable) || runs != 1 || roles.loads.Load() != 0 {
		t.Fatalf("%v after %d runs and %d loads", err, runs, roles.loads.Load())
	}
}

// A role read that failed is reported as such: nothing is loaded and nothing
// runs twice.
func TestPGFenceDoesNotRetryAFailedRoleRead(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	s := e.store(nil)
	roles := &failedRoles{}
	s.roles = roles
	runs := 0
	err := s.withFence(ctx, p.ID, fenceBounded, func(_ context.Context, _ pgx.Tx, p *Project, _ time.Time) error {
		runs++
		return s.requireOwnerInTx(p, p.OwnerPrincipal, true)
	})
	if !errors.Is(err, ErrOwnerRoleUnavailable) || runs != 1 || roles.loads.Load() != 0 {
		t.Fatalf("%v after %d runs and %d loads", err, runs, roles.loads.Load())
	}
}

// The slot wait is one bound for the whole call, so the run after a load gets
// only what the first one left.
func TestPGFenceSlotWaitSpansTheRetry(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	s := e.store(map[string]string{"pool_max_conns": "4"})
	taken, _ := s.slots.ref(p.ID, s.globalFenceSlots)
	taken.ch <- struct{}{}
	time.AfterFunc(1500*time.Millisecond, func() { <-taken.ch })
	// The load takes the slot again and keeps it.
	s.roles = &fileRoles{onLoad: func() { taken.ch <- struct{}{} }}
	start := time.Now()
	err := s.withFence(ctx, p.ID, fenceBounded, func(_ context.Context, _ pgx.Tx, p *Project, _ time.Time) error {
		return s.requireOwnerInTx(p, p.OwnerPrincipal, true)
	})
	if elapsed := time.Since(start); !errors.Is(err, ErrBusy) || elapsed > 3*time.Second {
		t.Fatalf("%v after %s, want busy after 2s in total", err, elapsed)
	}
}

// A load stalled on the file system holds up its own call only: a revoke and
// other fences on the project go ahead, and the stalled call, once its caller
// has gone, runs nothing.
func TestPGStalledRoleLoadHoldsNothing(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	b := e.member(p)
	g := e.grant(p, b)
	s := e.store(map[string]string{"pool_max_conns": "3"}) // one global slot
	stalled, unstall := make(chan struct{}), make(chan struct{})
	var once, open sync.Once
	release := func() { open.Do(func() { close(unstall) }) }
	t.Cleanup(release)
	s.roles = &fileRoles{onLoad: func() {
		first := false
		once.Do(func() { first = true })
		if first {
			close(stalled)
			<-unstall
		}
	}}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var runs atomic.Int32
	done := make(chan error, 1)
	go func() {
		done <- s.withFence(cctx, p.ID, fenceBounded, func(_ context.Context, _ pgx.Tx, p *Project, _ time.Time) error {
			runs.Add(1)
			return s.requireOwnerInTx(p, p.OwnerPrincipal, true)
		})
	}()
	select {
	case <-stalled:
	case err := <-done:
		t.Fatalf("the fence loaded nothing: %v", err)
	}
	if _, err := grantFence(ctx, s, p.ID, b); err != nil {
		t.Fatalf("fence beside a stalled load: %v", err)
	}
	rctx, rcancel := context.WithTimeout(ctx, 3*time.Second)
	defer rcancel()
	if _, _, err := s.RevokeGrant(rctx, g.ID, e.owner, false); err != nil {
		t.Fatalf("revoke beside a stalled load: %v", err)
	}
	cancel()
	release()
	if err := recv(t, done); !errors.Is(err, context.Canceled) || runs.Load() != 1 {
		t.Fatalf("abandoned fence: %v after %d runs", err, runs.Load())
	}
}

// Stores that share a pool share its fence limiter, so together they still
// leave the reserved connections free. Sharing is a process-wide switch that
// cannot be turned off, so the body runs in its own process.
func TestPGStoresOnOnePoolShareFenceSlots(t *testing.T) {
	const child = "COLLAB_TEST_SHARED_POOL"
	if os.Getenv(child) != "1" {
		// Skips or fails without a database.
		newEnv(t)

		cmd := exec.Command(os.Args[0], "-test.run=^TestPGStoresOnOnePoolShareFenceSlots$", "-test.v", "-test.timeout=60s") //nolint:gosec // G204: this test binary, fixed arguments
		cmd.Env = append(os.Environ(), child+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestPGStoresOnOnePoolShareFenceSlots") {
			t.Fatalf("shared pool process: %v\n%s", err, out)
		}
		return
	}
	pgshared.EnableSharing()
	e := newEnv(t)
	ctx := context.Background()
	params := map[string]string{"pool_max_conns": "4"} // two global slots
	a, b := e.store(params), e.store(params)
	if a.pool != b.pool {
		t.Fatal("the stores do not share a pool")
	}
	p1, p2, p3 := e.project(e.owner), e.project(e.owner), e.project(e.owner)
	h1, h2 := hold(t, a, p1.ID, fenceBounded), hold(t, a, p2.ID, fenceBounded)
	wantErr(t, b.withFence(ctx, p3.ID, fenceBounded, noop), ErrBusy) // the global slots
	// A store that comes and goes leaves the limiter to the others.
	e.store(params).Close()
	c := e.store(params)
	wantErr(t, c.withFence(ctx, p3.ID, fenceBounded, noop), ErrBusy)
	// So does the last of them: its fences still hold connections of a pool
	// that another service keeps open.
	other, err := pgshared.Open(ctx, a.pool.Config().ConnString())
	if err != nil || other != a.pool {
		t.Fatalf("second holder of the pool: %v", err)
	}
	defer pgshared.Release(other)
	for _, s := range []*Store{a, b, c} {
		s.Close()
	}
	b = e.store(params)
	if b.pool != other {
		t.Fatal("the reopened store does not share the pool")
	}
	wantErr(t, b.withFence(ctx, p3.ID, fenceBounded, noop), ErrBusy)
	h2.finish(t)
	wantErr(t, b.withFence(ctx, p1.ID, fenceBounded, noop), ErrBusy) // the project slot
	h1.finish(t)
	if err := b.withFence(ctx, p3.ID, fenceBounded, noop); err != nil {
		t.Fatalf("after release: %v", err)
	}
}
