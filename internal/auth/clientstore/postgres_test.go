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

// Internal test so we can wipe the table and rewind timestamps via the
// unexported pool.
package clientstore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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
	wipe := func() { _, _ = s.pool.Exec(context.Background(), "DELETE FROM oauth_registered_clients") }
	wipe()
	t.Cleanup(func() {
		wipe()
		s.Close()
	})
	return s
}

// rewind moves a row's last_seen_at into the past.
func rewind(t *testing.T, s *PostgresStore, clientID string, by time.Duration) {
	t.Helper()
	if _, err := s.pool.Exec(context.Background(),
		`UPDATE oauth_registered_clients SET last_seen_at = last_seen_at - make_interval(secs => $2) WHERE client_id = $1`,
		clientID, by.Seconds()); err != nil {
		t.Fatalf("rewind: %v", err)
	}
}

func TestRegisterAndGet(t *testing.T) {
	s := newTestStore(t)
	uris := []string{"https://a.test/cb", "https://b.test/cb"}
	got, err := s.Register(context.Background(), Client{ClientID: "dcr_1", ClientName: "portal", RedirectURIs: uris}, 10, nil)
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if got.ClientID != "dcr_1" || got.ClientName != "portal" || !slices.Equal(got.RedirectURIs, uris) {
		t.Fatalf("Register returned %+v", got)
	}
	if got.CreatedAt.IsZero() || got.LastSeenAt.IsZero() {
		t.Fatalf("timestamps not set: %+v", got)
	}
	read, err := s.Get(context.Background(), "dcr_1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !slices.Equal(read.RedirectURIs, uris) || read.ClientName != "portal" {
		t.Fatalf("Get returned %+v", read)
	}
	if _, err := s.Get(context.Background(), "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get(missing) err = %v, want ErrNotFound", err)
	}
}

// A second process over the same database -- the rollout case -- resolves a
// client the first one registered.
func TestRegistrationVisibleToAnotherPool(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.Register(context.Background(), Client{ClientID: "dcr_restart", RedirectURIs: []string{"https://a.test/cb"}}, 10, nil); err != nil {
		t.Fatal(err)
	}
	other, err := NewPostgresStore(context.Background(), os.Getenv("TEST_DB_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.Get(context.Background(), "dcr_restart"); err != nil {
		t.Fatalf("second store instance cannot resolve the client: %v", err)
	}
}

// A repeated registration returns the first record and only refreshes
// last_seen_at: a racing or replayed registration cannot rewrite the name or
// the callbacks of an existing id.
func TestRegisterIsIdempotent(t *testing.T) {
	s := newTestStore(t)
	first, err := s.Register(context.Background(), Client{ClientID: "dcr_i", ClientName: "portal", RedirectURIs: []string{"https://a.test/cb"}}, 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	rewind(t, s, "dcr_i", time.Hour)
	again, err := s.Register(context.Background(), Client{ClientID: "dcr_i", ClientName: "rewritten", RedirectURIs: []string{"https://evil.test/cb"}}, 10, nil)
	if err != nil {
		t.Fatal(err)
	}
	if again.ClientName != "portal" || !slices.Equal(again.RedirectURIs, []string{"https://a.test/cb"}) {
		t.Errorf("repeat registration rewrote the record: %+v", again)
	}
	if !again.CreatedAt.Equal(first.CreatedAt) {
		t.Errorf("created_at moved from %v to %v", first.CreatedAt, again.CreatedAt)
	}
	if time.Since(again.LastSeenAt) > time.Minute {
		t.Errorf("last_seen_at not refreshed: %v", again.LastSeenAt)
	}
	var n int
	if err := s.pool.QueryRow(context.Background(), `SELECT count(*) FROM oauth_registered_clients`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("rows = %d, want 1", n)
	}
}

// The cap evicts the least recently seen never-used rows, never the one just
// written, and never a row that has been used for a grant -- however old its
// last_seen_at -- so unauthenticated registrations cannot push out a client
// that completed a sign-in.
func TestRegisterTrimsLeastRecentlySeenUnused(t *testing.T) {
	s := newTestStore(t)
	for i := range 3 {
		id := fmt.Sprintf("dcr_%d", i)
		if _, err := s.Register(context.Background(), Client{ClientID: id, RedirectURIs: []string{"https://a.test/cb"}}, 10, nil); err != nil {
			t.Fatal(err)
		}
	}
	// dcr_0 is used, then made the oldest row by far.
	if err := s.Touch("dcr_0"); err != nil {
		t.Fatal(err)
	}
	rewind(t, s, "dcr_0", 72*time.Hour)
	rewind(t, s, "dcr_1", 2*time.Hour) // oldest unused
	rewind(t, s, "dcr_2", time.Hour)
	// Cap of 2 unused rows: dcr_1, dcr_2 and dcr_new are 3, so dcr_1 goes.
	if _, err := s.Register(context.Background(), Client{ClientID: "dcr_new", RedirectURIs: []string{"https://a.test/cb"}}, 2, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(context.Background(), "dcr_1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("least recently seen unused client survived the cap: err = %v", err)
	}
	for _, id := range []string{"dcr_0", "dcr_2", "dcr_new"} {
		if _, err := s.Get(context.Background(), id); err != nil {
			t.Errorf("client %s evicted: %v", id, err)
		}
	}
	// Flood with fresh registrations at cap 1: the used row still stays.
	for i := range 5 {
		if _, err := s.Register(context.Background(), Client{ClientID: fmt.Sprintf("dcr_flood%d", i), RedirectURIs: []string{"https://a.test/cb"}}, 1, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Get(context.Background(), "dcr_0"); err != nil {
		t.Errorf("used client evicted by registration churn: %v", err)
	}
}

// The first Touch always records use; later ones are throttled: a fresh row
// is left alone, a stale one moves.
func TestTouchIsThrottled(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.Register(context.Background(), Client{ClientID: "dcr_t", RedirectURIs: []string{"https://a.test/cb"}}, 10, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Touch("dcr_t"); err != nil {
		t.Fatal(err)
	}
	used, _ := s.Get(context.Background(), "dcr_t")
	if used.UsedAt.IsZero() {
		t.Fatal("first touch did not record use")
	}
	if err := s.Touch("dcr_t"); err != nil {
		t.Fatal(err)
	}
	fresh, _ := s.Get(context.Background(), "dcr_t")
	if !fresh.LastSeenAt.Equal(used.LastSeenAt) || !fresh.UsedAt.Equal(used.UsedAt) {
		t.Errorf("touch inside the throttle window rewrote the row")
	}
	rewind(t, s, "dcr_t", 2*touchInterval)
	if err := s.Touch("dcr_t"); err != nil {
		t.Fatal(err)
	}
	moved, _ := s.Get(context.Background(), "dcr_t")
	if time.Since(moved.LastSeenAt) > time.Minute {
		t.Errorf("touch past the throttle window did not refresh last_seen_at: %v", moved.LastSeenAt)
	}
	if !moved.UsedAt.Equal(used.UsedAt) {
		t.Errorf("used_at moved on a later touch")
	}
	if err := s.Touch("missing"); err != nil {
		t.Errorf("touch of an unknown id: %v", err)
	}
}

// Replicas starting together must not fail schema creation on the
// concurrent-DDL race (pg_type_typname_nsp_index).
func TestConcurrentSchemaCreation(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.pool.Exec(context.Background(), `DROP TABLE oauth_registered_clients`); err != nil {
		t.Fatal(err)
	}
	errs := make(chan error, 8)
	for range 8 {
		go func() {
			st, err := NewPostgresStore(context.Background(), os.Getenv("TEST_DB_URL"))
			if err == nil {
				st.Close()
			}
			errs <- err
		}()
	}
	for range 8 {
		if err := <-errs; err != nil {
			t.Errorf("concurrent init: %v", err)
		}
	}
}

func TestGCDeletesOnlyStale(t *testing.T) {
	s := newTestStore(t)
	for _, id := range []string{"dcr_old", "dcr_live"} {
		if _, err := s.Register(context.Background(), Client{ClientID: id, RedirectURIs: []string{"https://a.test/cb"}}, 10, nil); err != nil {
			t.Fatal(err)
		}
	}
	rewind(t, s, "dcr_old", 48*time.Hour)
	if err := s.GC(time.Now().Add(-24*time.Hour), time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(context.Background(), "dcr_old"); !errors.Is(err, ErrNotFound) {
		t.Errorf("stale client survived GC: %v", err)
	}
	if _, err := s.Get(context.Background(), "dcr_live"); err != nil {
		t.Errorf("live client deleted by GC: %v", err)
	}
}

// A never-used row goes at the shorter cutoff; a used one of the same age
// stays until the longer one, and a zero cutoff deletes nothing.
func TestGCDropsUnusedEarlier(t *testing.T) {
	s := newTestStore(t)
	for _, id := range []string{"dcr_unused", "dcr_used", "dcr_fresh"} {
		if _, err := s.Register(context.Background(), Client{ClientID: id, RedirectURIs: []string{"https://a.test/cb"}}, 10, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Touch("dcr_used"); err != nil {
		t.Fatal(err)
	}
	rewind(t, s, "dcr_unused", 48*time.Hour)
	rewind(t, s, "dcr_used", 48*time.Hour)

	if err := s.GC(time.Time{}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(context.Background(), "dcr_unused"); err != nil {
		t.Fatalf("zero cutoffs deleted a row: %v", err)
	}

	now := time.Now()
	if err := s.GC(now.Add(-90*24*time.Hour), now.Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(context.Background(), "dcr_unused"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unused client survived the shorter cutoff: %v", err)
	}
	for _, id := range []string{"dcr_used", "dcr_fresh"} {
		if _, err := s.Get(context.Background(), id); err != nil {
			t.Errorf("client %s deleted: %v", id, err)
		}
	}
}

// admit is asked only for a registration that creates the row: once for
// concurrent registrations of one id, never for a repeat. A refusal stores and
// trims nothing.
func TestRegisterAdmitsOnlyCreations(t *testing.T) {
	s := newTestStore(t)
	client := func(id string) Client {
		return Client{ClientID: id, RedirectURIs: []string{"https://a.test/cb"}}
	}
	var asked atomic.Int32
	admit := func() bool { asked.Add(1); return true }
	errs := make(chan error, 8)
	for range 8 {
		go func() {
			_, err := s.Register(context.Background(), client("dcr_same"), 10, admit)
			errs <- err
		}()
	}
	for range 8 {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent registration: %v", err)
		}
	}
	if _, err := s.Register(context.Background(), client("dcr_same"), 10, admit); err != nil {
		t.Fatalf("repeat: %v", err)
	}
	if n := asked.Load(); n != 1 {
		t.Errorf("admit asked %d times, want 1", n)
	}

	refuse := func() bool { return false }
	if _, err := s.Register(context.Background(), client("dcr_refused"), 1, refuse); !errors.Is(err, ErrNotAdmitted) {
		t.Fatalf("refused registration: err = %v, want ErrNotAdmitted", err)
	}
	if _, err := s.Get(context.Background(), "dcr_refused"); !errors.Is(err, ErrNotFound) {
		t.Errorf("refused client stored: %v", err)
	}
	if _, err := s.Get(context.Background(), "dcr_same"); err != nil {
		t.Errorf("refused registration trimmed a row: %v", err)
	}
	if _, err := s.Register(context.Background(), client("dcr_same"), 10, refuse); err != nil {
		t.Errorf("repeat of a stored client was put to admit: %v", err)
	}
}

// A row being deleted while it is registered again is created anew, so it is
// put to admit: the decision is made by the write, not by an earlier read.
func TestRegisterDuringDeleteIsACreation(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	c := Client{ClientID: "dcr_gc", RedirectURIs: []string{"https://a.test/cb"}}
	if _, err := s.Register(context.Background(), c, 10, nil); err != nil {
		t.Fatal(err)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `DELETE FROM oauth_registered_clients WHERE client_id = $1`, c.ClientID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := s.Register(context.Background(), c, 10, func() bool { return false })
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("registration did not wait for the delete: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrNotAdmitted) {
		t.Errorf("err = %v, want ErrNotAdmitted", err)
	}
}

// admit is asked before the cap trim: at that point the row the trim would
// delete is not locked yet.
func TestRegisterAdmitsBeforeTrim(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if _, err := s.Register(context.Background(), Client{ClientID: "dcr_old", RedirectURIs: []string{"https://a.test/cb"}}, 1, nil); err != nil {
		t.Fatal(err)
	}
	var locked error
	admit := func() bool {
		_, locked = s.pool.Exec(ctx, `SELECT 1 FROM oauth_registered_clients WHERE client_id = 'dcr_old' FOR UPDATE NOWAIT`)
		return false
	}
	_, err := s.Register(context.Background(), Client{ClientID: "dcr_new", RedirectURIs: []string{"https://a.test/cb"}}, 1, admit)
	if !errors.Is(err, ErrNotAdmitted) {
		t.Fatalf("err = %v, want ErrNotAdmitted", err)
	}
	if locked != nil {
		t.Errorf("trim ran before admit: %v", locked)
	}
}

// A commit the server rolled back is marked as not stored. A commit that got
// no answer is not: it may have succeeded.
func TestCommitError(t *testing.T) {
	for _, tc := range []struct {
		name      string
		err       error
		notStored bool
	}{
		{"server error", &pgconn.PgError{Severity: "ERROR", Code: "40001"}, true},
		{"rolled back", pgx.ErrTxCommitRollback, true},
		{"session ended", &pgconn.PgError{Severity: "FATAL", Code: "57P01"}, false},
		{"resolution unknown", &pgconn.PgError{Severity: "ERROR", Code: "08007"}, false},
		{"completion unknown", &pgconn.PgError{Severity: "ERROR", Code: "40003"}, false},
		{"connection lost", io.ErrUnexpectedEOF, false},
		{"deadline", context.DeadlineExceeded, false},
	} {
		got := commitError(tc.err)
		if errors.Is(got, ErrNotStored) != tc.notStored || !errors.Is(got, tc.err) {
			t.Errorf("%s: commitError = %v, not stored want %v", tc.name, got, tc.notStored)
		}
	}
}

// Failures after admission against a real server: a rejected commit and a
// failed trim are both marked as not stored.
func TestRegisterFailureAfterAdmitIsNotStored(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	exec := func(sql string) {
		t.Helper()
		if _, err := s.pool.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	const drop = `DROP TRIGGER IF EXISTS reject_write ON oauth_registered_clients;
		DROP FUNCTION IF EXISTS reject_write()`
	exec(drop)
	t.Cleanup(func() { exec(drop) })
	if _, err := s.Register(context.Background(), Client{ClientID: "dcr_old", RedirectURIs: []string{"https://a.test/cb"}}, 1, nil); err != nil {
		t.Fatal(err)
	}
	exec(`CREATE FUNCTION reject_write() RETURNS trigger LANGUAGE plpgsql
		AS $$ BEGIN RAISE EXCEPTION 'rejected'; END $$`)

	for name, trigger := range map[string]string{
		"trim": `CREATE TRIGGER reject_write BEFORE DELETE ON oauth_registered_clients
			FOR EACH ROW EXECUTE FUNCTION reject_write()`,
		"commit": `CREATE CONSTRAINT TRIGGER reject_write AFTER INSERT ON oauth_registered_clients
			DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION reject_write()`,
	} {
		exec(trigger)
		asked := false
		_, err := s.Register(context.Background(), Client{ClientID: "dcr_" + name, RedirectURIs: []string{"https://a.test/cb"}}, 1,
			func() bool { asked = true; return true })
		if !asked || !errors.Is(err, ErrNotStored) {
			t.Errorf("%s: asked = %v, err = %v, want ErrNotStored after admission", name, asked, err)
		}
		exec(`DROP TRIGGER reject_write ON oauth_registered_clients`)
	}
}

// The caller's context bounds the write: cancelling it releases a registration
// that is waiting, and nothing is stored.
func TestRegisterStopsWhenCallerIsGone(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `LOCK TABLE oauth_registered_clients IN EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	caller, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := s.Register(caller, Client{ClientID: "dcr_gone", RedirectURIs: []string{"https://a.test/cb"}}, 10, nil)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v, want context.DeadlineExceeded", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("registration outlived its caller")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, "dcr_gone"); !errors.Is(err, ErrNotFound) {
		t.Errorf("client of a gone caller stored: %v", err)
	}
}
