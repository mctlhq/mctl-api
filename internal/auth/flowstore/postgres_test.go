// Copyright 2025 MCTL Authors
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

package flowstore

import (
	"bytes"
	"context"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestStore(t *testing.T) *PostgresStore {
	t.Helper()
	connStr := os.Getenv("TEST_DB_URL")
	if connStr == "" {
		t.Skip("TEST_DB_URL not set; skipping Postgres tests")
	}
	s, err := NewPostgresStore(context.Background(), connStr)
	if err != nil {
		t.Fatalf("NewPostgresStore: %v", err)
	}
	t.Cleanup(func() {
		_, _ = s.pool.Exec(context.Background(), "DELETE FROM oauth_flow_entries")
		s.pool.Close()
	})
	return s
}

func TestPutTakeOnce(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	key := t.Name()
	if err := s.Put(ctx, KindCode, key, []byte(`{"a":1}`), time.Minute); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, found, err := s.Take(ctx, KindCode, key)
	if err != nil || !found || !bytes.Equal(got, []byte(`{"a":1}`)) {
		t.Fatalf("Take = %q, %v, %v; want payload, true, nil", got, found, err)
	}
	if _, found, err := s.Take(ctx, KindCode, key); err != nil || found {
		t.Fatalf("second Take = %v, %v; want not found, nil", found, err)
	}
}

func TestTakeIsScopedByKind(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	key := t.Name()
	if err := s.Put(ctx, KindPending, key, []byte("p"), time.Minute); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if _, found, err := s.Take(ctx, KindCode, key); err != nil || found {
		t.Fatalf("Take with the other kind = %v, %v; want not found", found, err)
	}
	if _, found, err := s.Take(ctx, KindPending, key); err != nil || !found {
		t.Fatalf("Take with own kind = %v, %v; want found", found, err)
	}
}

func TestTakeExpiredIsNotFoundAndRemoved(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	key := t.Name()
	if err := s.Put(ctx, KindCode, key, []byte("x"), -time.Second); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if _, found, err := s.Take(ctx, KindCode, key); err != nil || found {
		t.Fatalf("Take expired = %v, %v; want not found", found, err)
	}
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM oauth_flow_entries`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rows left = %d, %v; want 0", n, err)
	}
}

func TestPutRefusesReusedKey(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	key := t.Name()
	exp := time.Minute
	if err := s.Put(ctx, KindCode, key, []byte("first"), exp); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := s.Put(ctx, KindCode, key, []byte("second"), exp); err == nil {
		t.Fatal("second Put with the same key succeeded; want an error")
	}
	got, _, _ := s.Take(ctx, KindCode, key)
	if string(got) != "first" {
		t.Fatalf("payload = %q, want the first one kept", got)
	}
}

// Two replicas redeeming the same code at once: exactly one gets it.
func TestConcurrentTakeReturnsOnce(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	key := t.Name()
	if err := s.Put(ctx, KindCode, key, []byte("x"), time.Minute); err != nil {
		t.Fatalf("Put: %v", err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, found, err := s.Take(ctx, KindCode, key); err == nil && found {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("winners = %d, want 1", wins.Load())
	}
}

func TestGCDeletesOnlyExpired(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.Put(ctx, KindCode, "old", []byte("x"), -time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, KindCode, "live", []byte("y"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := s.GC(ctx); err != nil {
		t.Fatalf("GC: %v", err)
	}
	if _, found, _ := s.Take(ctx, KindCode, "live"); !found {
		t.Fatal("GC removed a live entry")
	}
	var n int
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM oauth_flow_entries`).Scan(&n)
	if n != 0 {
		t.Fatalf("rows left = %d, want 0", n)
	}
}

// A closed pool is a failed read, never "not found".
func TestTakeOnFailedReadIsAnError(t *testing.T) {
	s := newTestStore(t)
	s.pool.Close()
	if _, found, err := s.Take(context.Background(), KindCode, "k"); err == nil || found {
		t.Fatalf("Take on closed pool = %v, %v; want an error", found, err)
	}
}

func TestPutOnceRefusesALiveKeyAndReusesAnExpiredOne(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	key := t.Name()
	if fresh, err := s.PutOnce(ctx, KindJTI, key, []byte(`{}`), time.Minute); err != nil || !fresh {
		t.Fatalf("first PutOnce = %v, %v; want true, nil", fresh, err)
	}
	if fresh, err := s.PutOnce(ctx, KindJTI, key, []byte(`{}`), time.Minute); err != nil || fresh {
		t.Fatalf("second PutOnce = %v, %v; want false, nil", fresh, err)
	}
	// Same key, other kind: independent.
	if fresh, err := s.PutOnce(ctx, KindCode, key, []byte(`{}`), time.Minute); err != nil || !fresh {
		t.Fatalf("other kind = %v, %v; want true, nil", fresh, err)
	}
	// An expired row not yet collected counts as absent.
	exp := key + "-expired"
	if fresh, err := s.PutOnce(ctx, KindJTI, exp, []byte(`{}`), time.Millisecond); err != nil || !fresh {
		t.Fatalf("short PutOnce = %v, %v", fresh, err)
	}
	time.Sleep(20 * time.Millisecond)
	if fresh, err := s.PutOnce(ctx, KindJTI, exp, []byte(`{}`), time.Minute); err != nil || !fresh {
		t.Fatalf("after expiry = %v, %v; want true, nil", fresh, err)
	}
}

func TestPutOnceConcurrentHasOneWinner(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fresh, err := s.PutOnce(ctx, KindJTI, t.Name(), []byte(`{}`), time.Minute)
			if err != nil {
				t.Error(err)
			}
			if fresh {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("winners = %d, want 1", wins.Load())
	}
}

func TestTakeIfLeavesRefusedEntry(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	key := t.Name()
	if err := s.Put(ctx, KindCode, key, []byte(`{"a":1}`), time.Minute); err != nil {
		t.Fatalf("Put: %v", err)
	}
	refused := errors.New("refused")
	if _, found, err := s.TakeIf(ctx, KindCode, key, func(p []byte) error {
		if !bytes.Equal(p, []byte(`{"a":1}`)) {
			t.Errorf("keep saw %q", p)
		}
		return refused
	}); !errors.Is(err, refused) || found {
		t.Fatalf("refused TakeIf = %v, %v; want the keep error", found, err)
	}
	got, found, err := s.TakeIf(ctx, KindCode, key, func([]byte) error { return nil })
	if err != nil || !found || !bytes.Equal(got, []byte(`{"a":1}`)) {
		t.Fatalf("TakeIf = %q, %v, %v; want payload, true, nil", got, found, err)
	}
	if _, found, err := s.Take(ctx, KindCode, key); err != nil || found {
		t.Fatalf("Take after TakeIf = %v, %v; want not found", found, err)
	}
	if _, found, err := s.TakeIf(ctx, KindCode, "absent", func([]byte) error { return refused }); err != nil || found {
		t.Fatalf("TakeIf on an absent key = %v, %v; want not found, nil", found, err)
	}
}

func TestTakeIfExpiredIsDeletedWithoutKeep(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	key := t.Name()
	if err := s.Put(ctx, KindCode, key, []byte(`x`), time.Microsecond); err != nil {
		t.Fatalf("Put: %v", err)
	}
	time.Sleep(5 * time.Millisecond)
	if _, found, err := s.TakeIf(ctx, KindCode, key, func([]byte) error {
		t.Error("keep called on an expired entry")
		return nil
	}); err != nil || found {
		t.Fatalf("TakeIf on an expired entry = %v, %v; want not found", found, err)
	}
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM oauth_flow_entries WHERE kind = $1 AND key_hash = $2`, KindCode, keyHash(key)).Scan(&n); err != nil || n != 0 {
		t.Fatalf("expired row left: %d, %v", n, err)
	}
}

func TestTakeIfRacesTakeOnce(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	key := t.Name()
	if err := s.Put(ctx, KindCode, key, []byte(`x`), time.Minute); err != nil {
		t.Fatalf("Put: %v", err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var found bool
			var err error
			if i%2 == 0 {
				_, found, err = s.TakeIf(ctx, KindCode, key, func([]byte) error { return nil })
			} else {
				_, found, err = s.Take(ctx, KindCode, key)
			}
			if err != nil {
				t.Errorf("take: %v", err)
			}
			if found {
				wins.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("entry taken %d times; want once", wins.Load())
	}
}

// TakeIf reads expiry after it holds the row lock: a code that expires
// while TakeIf waits on another transaction's lock is not redeemed.
func TestTakeIfExpiryIsReadAfterTheLock(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	key := t.Name()
	if err := s.Put(ctx, KindCode, key, []byte(`x`), 300*time.Millisecond); err != nil {
		t.Fatalf("Put: %v", err)
	}
	holder, err := s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := holder.Exec(ctx, `SELECT 1 FROM oauth_flow_entries WHERE kind = $1 AND key_hash = $2 FOR UPDATE`, KindCode, keyHash(key)); err != nil {
		t.Fatal(err)
	}
	type result struct {
		found bool
		err   error
	}
	done := make(chan result, 1)
	go func() {
		_, found, err := s.TakeIf(ctx, KindCode, key, func([]byte) error { return nil })
		done <- result{found, err}
	}()
	time.Sleep(600 * time.Millisecond) // TakeIf's transaction started before expiry
	if err := holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if r := <-done; r.err != nil || r.found {
		t.Fatalf("TakeIf after expiry under lock = %v, %v; want not found", r.found, r.err)
	}
}
