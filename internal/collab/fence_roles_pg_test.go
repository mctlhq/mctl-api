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

// fileRoles is a reader whose loaded read answers only after a load, as the
// gitops reader does when it has no snapshot. It counts the calls that may
// read files, and onLoad stands for that reading.
type fileRoles struct {
	loaded      atomic.Bool
	loads, live atomic.Int32
	onLoad      func()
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
	r.loaded.Store(true)
}

func (r *fileRoles) LoadedMemberRolesForPrincipal(string, string) ([][]string, error) {
	if !r.loaded.Load() {
		return nil, errors.New("not observed")
	}
	return [][]string{{"owner"}}, nil
}

// slotsInUse counts the fence slots held or waited for.
func slotsInUse(s *Store) int {
	s.slots.mu.Lock()
	defer s.slots.mu.Unlock()
	return len(s.slots.global) + len(s.slots.projects)
}

// A bounded fence reads whatever the owner role needs from files before it
// holds a slot, a connection or the project lock, and decides under the lock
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
	var ran atomic.Bool
	done := make(chan error, 1)
	go func() {
		done <- s.withFence(cctx, p.ID, fenceBounded, func(context.Context, pgx.Tx, *Project, time.Time) error {
			ran.Store(true)
			return nil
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
	if err := recv(t, done); !errors.Is(err, context.Canceled) || ran.Load() {
		t.Fatalf("abandoned fence: %v, ran=%v", err, ran.Load())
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
	h2.finish(t)
	wantErr(t, b.withFence(ctx, p1.ID, fenceBounded, noop), ErrBusy) // the project slot
	h1.finish(t)
	if err := b.withFence(ctx, p3.ID, fenceBounded, noop); err != nil {
		t.Fatalf("after release: %v", err)
	}
}
