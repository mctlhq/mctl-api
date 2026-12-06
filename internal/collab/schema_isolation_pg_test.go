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
	"maps"
	"testing"
	"time"
)

// An inbox schema step that hangs on its table leaves the rest of the schema
// applied and the store usable within the budget of the boot.
func TestPGHangingInboxSchemaStepLeavesTheStore(t *testing.T) {
	base := newEnv(t)
	name, params := base.freshSchema()
	e := &testEnv{t: t, roles: &fakeRoles{roles: [][]string{{"owner"}}}, owner: base.prn()}
	e.now.Store(base.now.Load())
	first := e.store(params, WithInbox())
	if err := first.InboxSchemaError(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tx, err := first.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if _, err := tx.Exec(ctx, `LOCK TABLE collab_requests IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	budget, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	s, err := NewStore(budget, testConn(t, params), WithSnapshots(), WithInbox())
	if err != nil {
		t.Fatalf("the store of %s: %v", name, err)
	}
	defer s.Close()
	if s.InboxSchemaError() == nil || budget.Err() != nil {
		t.Fatalf("inbox schema error %v, budget %v", s.InboxSchemaError(), budget.Err())
	}
}

// A lock on the inbox table that is released within the budget costs nothing:
// the step waits or is retried, and the inbox is there.
func TestPGInboxSchemaStepOutlastsATransientFailure(t *testing.T) {
	for name, c := range map[string]struct {
		conn  map[string]string
		after time.Duration
	}{
		// Past half of the budget, which the step once had.
		"a long lock wait": {after: 3500 * time.Millisecond},
		// Each attempt fails at once.
		"errors that return": {conn: map[string]string{"lock_timeout": "100ms"}, after: 700 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			base := newEnv(t)
			_, params := base.freshSchema()
			e := &testEnv{t: t, roles: &fakeRoles{roles: [][]string{{"owner"}}}, owner: base.prn()}
			e.now.Store(base.now.Load())
			first := e.store(params, WithInbox())
			ctx := context.Background()
			tx, err := first.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx) //nolint:errcheck
			if _, err := tx.Exec(ctx, `LOCK TABLE collab_requests IN ACCESS EXCLUSIVE MODE`); err != nil {
				t.Fatal(err)
			}
			released := make(chan error, 1)
			time.AfterFunc(c.after, func() { released <- tx.Rollback(ctx) })
			all := maps.Clone(params)
			maps.Copy(all, c.conn)
			budget, cancel := context.WithTimeout(ctx, 6*time.Second)
			defer cancel()
			s, err := NewStore(budget, testConn(t, all), WithSnapshots(), WithInbox())
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if err := s.InboxSchemaError(); err != nil {
				t.Fatalf("inbox schema: %v", err)
			}
			if err := <-released; err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A replica whose inbox step waits for its table does not hold up the boot of
// another one.
func TestPGBlockedInboxSchemaStepDoesNotHoldUpAnotherBoot(t *testing.T) {
	base := newEnv(t)
	_, params := base.freshSchema()
	e := &testEnv{t: t, roles: &fakeRoles{roles: [][]string{{"owner"}}}, owner: base.prn()}
	e.now.Store(base.now.Load())
	first := e.store(params, WithInbox())
	ctx := context.Background()
	tx, err := first.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if _, err := tx.Exec(ctx, `LOCK TABLE collab_requests IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	waiting := make(chan error, 1)
	go func() {
		budget, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		s, err := NewStore(budget, testConn(t, params), WithSnapshots(), WithInbox())
		if err == nil {
			err = s.InboxSchemaError()
			s.Close()
		}
		waiting <- err
	}()
	for start := time.Now(); ; time.Sleep(20 * time.Millisecond) {
		var blocked bool
		if err := first.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks
			WHERE NOT granted AND relation = to_regclass('collab_requests'))`).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		if time.Since(start) > 10*time.Second {
			t.Fatal("the first boot never waited for the table")
		}
	}
	// The core step of this image, and of an earlier one, which is the same.
	budget, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	s, err := NewStore(budget, testConn(t, params), WithSnapshots(), WithInbox())
	if err != nil {
		t.Errorf("the second boot: %v", err)
	} else {
		s.Close()
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-waiting; err != nil {
		t.Fatalf("the first boot: %v", err)
	}
}

// The inbox step, which does not take the lock of the other, runs beside the
// schema step of an earlier image while it creates its table.
func TestPGInboxSchemaStepBesideTheCoreStep(t *testing.T) {
	base := newEnv(t)
	_, params := base.freshSchema()
	e := &testEnv{t: t, roles: &fakeRoles{roles: [][]string{{"owner"}}}, owner: base.prn()}
	e.now.Store(base.now.Load())
	s := e.store(params, WithSnapshots())
	ctx := context.Background()
	snapshots := featureDDL{featureSnapshots, schemaSnapshot}
	for range 20 {
		if _, err := s.pool.Exec(ctx, `DROP TABLE IF EXISTS collab_requests`); err != nil {
			t.Fatal(err)
		}
		core := make(chan error, 1)
		go func() { core <- ensureSchema(ctx, s.pool, snapshots) }()
		if err := applySchema(ctx, s.pool, inboxSchemaLock, "", featureDDL{featureInbox, schemaInbox}); err != nil {
			t.Fatalf("the inbox step: %v", err)
		}
		if err := <-core; err != nil {
			t.Fatalf("the core step: %v", err)
		}
	}
}
