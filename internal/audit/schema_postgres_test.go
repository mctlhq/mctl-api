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

package audit

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// waitFor polls a boolean query until it holds.
func waitFor(t *testing.T, p *PostgresLogger, what, query string) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		var ok bool
		if err := p.pool.QueryRow(context.Background(), query).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		if ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for " + what)
		}
	}
}

func countRows(t *testing.T, p *PostgresLogger) (n int) {
	t.Helper()
	if err := p.pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_events`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A second boot while the feed indexes of an existing table are being built
// takes no lock on the table: it neither waits for the build nor makes the
// writes of the running logger wait.
func TestPostgresLogger_BootDuringFeedIndexBuild(t *testing.T) {
	connStr := feedSchema(t)
	setup := feedLogger(t, connStr)
	ctx := context.Background()
	for _, idx := range feedIndexes() {
		feedExec(t, setup, `DROP INDEX `+idx.name)
	}
	// A transaction on nothing of this table, older than the build.
	old, err := setup.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = old.Rollback(ctx) })
	if _, err := old.Exec(ctx, `SELECT count(*) FROM pg_class`); err != nil {
		t.Fatal(err)
	}
	boot := func() *PostgresLogger {
		t.Helper()
		bootCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		start := time.Now()
		p, err := NewPostgresLogger(bootCtx, connStr)
		if err != nil {
			t.Fatalf("boot after %v: %v", time.Since(start), err)
		}
		t.Cleanup(p.pool.Close)
		// Runs before the Close above, which waits for the build.
		t.Cleanup(func() { _ = old.Rollback(ctx) })
		if took := time.Since(start); took > 3*time.Second {
			t.Errorf("boot took %v", took)
		}
		return p
	}
	first := boot()
	waitFor(t, setup, "the build to wait for the old transaction", `SELECT EXISTS (
		SELECT 1 FROM pg_stat_progress_create_index
		 WHERE relid = to_regclass('audit_events') AND phase = 'waiting for old snapshots')`)

	booted := make(chan struct{})
	written := make(chan time.Duration, 1)
	go func() {
		// While the second boot runs, or after it: a lock request it left
		// waiting would hold this write back.
		select {
		case <-booted:
		case <-time.After(500 * time.Millisecond):
		}
		start := time.Now()
		first.Log(Entry{Operation: "deploy-service", Status: "succeeded"})
		written <- time.Since(start)
	}()
	second := boot()
	close(booted)
	if took := <-written; took > 2*time.Second {
		t.Errorf("a write during the second boot took %v", took)
	}
	if n := countRows(t, setup); n != 1 {
		t.Errorf("rows = %d, want 1", n)
	}
	select {
	case <-first.feedIndexed:
		t.Fatal("the build was over before the second boot was")
	default:
	}
	if err := old.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	<-first.feedIndexed
	<-second.feedIndexed
	var valid int
	if err := setup.pool.QueryRow(ctx, `SELECT count(*) FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
		WHERE i.indrelid = to_regclass('audit_events') AND i.indisvalid AND c.relname LIKE 'audit_events_feed%'`).Scan(&valid); err != nil {
		t.Fatal(err)
	}
	if valid != len(feedIndexes()) {
		t.Errorf("valid feed indexes = %d", valid)
	}
}

// A boot that has to change the table never leaves a lock request in the way of
// writers for long, and still makes the change once the lock is free.
func TestPostgresLogger_SchemaChangeDoesNotQueueWriters(t *testing.T) {
	connStr := feedSchema(t)
	p := feedLogger(t, connStr)
	ctx := context.Background()
	feedExec(t, p, `ALTER TABLE audit_events DROP COLUMN refusal_code`)
	feedExec(t, p, `DROP INDEX audit_events_timestamp`)
	feedExec(t, p, `DROP INDEX audit_events_workflow`)

	// A lock that writes pass and a change of the table does not.
	holder, err := p.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = holder.Rollback(ctx) })
	if _, err := holder.Exec(ctx, `LOCK TABLE audit_events IN SHARE UPDATE EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	const waiting = `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE relation = to_regclass('audit_events') AND NOT granted)`

	short, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	if got, err := NewPostgresLogger(short, connStr); err == nil {
		got.pool.Close()
		t.Fatal("booted although the table could not be changed")
	}

	type result struct {
		p   *PostgresLogger
		err error
	}
	done := make(chan result, 1)
	go func() {
		bootCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		got, err := NewPostgresLogger(bootCtx, connStr)
		done <- result{got, err}
	}()
	waitFor(t, p, "the boot to ask for the lock", waiting)
	writeCtx, cancelWrite := context.WithTimeout(ctx, 3*time.Second)
	defer cancelWrite()
	if _, err := p.pool.Exec(writeCtx, `INSERT INTO audit_events (id, timestamp, user_id, operation, status)
		VALUES ('during', now(), 'u', 'deploy-service', 'ok')`); err != nil {
		t.Errorf("a write behind the waiting schema change: %v", err)
	}
	if err := holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.err != nil {
		t.Fatalf("boot once the lock was free: %v", r.err)
	}
	t.Cleanup(r.p.pool.Close)
	<-r.p.feedIndexed
	var restored bool
	if err := p.pool.QueryRow(ctx, `SELECT to_regclass('audit_events_timestamp') IS NOT NULL
		AND to_regclass('audit_events_workflow') IS NOT NULL
		AND EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass('audit_events')
		             AND attname = 'refusal_code' AND NOT attisdropped)`).Scan(&restored); err != nil {
		t.Fatal(err)
	}
	if !restored {
		t.Error("the missing column and indexes were not made")
	}
}
