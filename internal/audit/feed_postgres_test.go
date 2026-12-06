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
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// feedSchema makes a schema of its own, so that a test sees only its rows, and
// returns the connection string that selects it.
func feedSchema(t *testing.T) string {
	t.Helper()
	connStr := os.Getenv("TEST_DATABASE_URL")
	if connStr == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping Postgres-backed audit test")
	}
	ctx := context.Background()
	admin, err := NewPostgresLogger(ctx, connStr)
	if err != nil {
		t.Fatal(err)
	}
	name := "feed_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.pool.Exec(ctx, `CREATE SCHEMA `+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.pool.Exec(ctx, `DROP SCHEMA `+name+` CASCADE`)
		admin.pool.Close()
	})
	u, err := url.Parse(connStr)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", name)
	u.RawQuery = q.Encode()
	return u.String()
}

func feedLogger(t *testing.T, connStr string) *PostgresLogger {
	t.Helper()
	p, err := NewPostgresLogger(context.Background(), connStr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.pool.Close)
	return p
}

func feedExec(t *testing.T, p *PostgresLogger, sql string, args ...any) {
	t.Helper()
	if _, err := p.pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

func feedIDs(t *testing.T, l Log, limit int, c CollabReader) []string {
	t.Helper()
	es, err := l.ListFeed(context.Background(), limit, c)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for i := range es {
		out = append(out, es[i].ID)
	}
	return out
}

// PostgreSQL and the in-memory log hide the same collaboration rows, also the
// ones whose stored parameters cannot be read, and before the limit.
func TestPostgresLogger_ListFeedParityOnMalformedParams(t *testing.T) {
	p := feedLogger(t, feedSchema(t))
	rows := []struct{ id, operation, params string }{
		{"readable", "collab.snapshot.read", `{"owner_principal":"prn_me"}`},
		{"null-value", "collab.snapshot.read", `{"owner_principal":"prn_me","x":null}`},
		{"other-surface", "deploy-service", `{"items":5}`},
		{"number", "collab.snapshot.read", `{"owner_principal":"prn_me","items":5}`},
		{"bool", "collab.snapshot.read", `{"caller_principal":"prn_me","x":true}`},
		{"object", "collab.snapshot.read", `{"recipient_principal":"prn_me","x":{"a":"b"}}`},
		{"list", "collab.snapshot.read", `{"owner_principal":"prn_me","x":["a"]}`},
		{"array", "collab.snapshot.read", `["prn_me"]`},
		{"scalar", "collab.snapshot.read", `"prn_me"`},
		{"json-null", "collab.snapshot.read", `null`},
	}
	for i, r := range rows {
		feedExec(t, p, `INSERT INTO audit_events (id, timestamp, user_id, operation, params, status)
			VALUES ($1, now() - interval '1 hour' + $2::int * interval '1 second', 'u', $3, $4::jsonb, 'ok')`, r.id, i, r.operation, r.params)
	}
	// The in-memory log holds the rows as PostgreSQL decodes them.
	all, err := p.ListFeed(context.Background(), 100, CollabReader{All: true})
	if err != nil || len(all) != len(rows) {
		t.Fatalf("all = %d %v", len(all), err)
	}
	mem := NewLogger()
	for i := len(all) - 1; i >= 0; i-- {
		mem.Log(all[i])
	}
	for _, c := range []CollabReader{{}, {Principal: "prn_me"}, {All: true}} {
		for _, limit := range []int{2, 3, 100} {
			if got, want := feedIDs(t, p, limit, c), feedIDs(t, mem, limit, c); !slices.Equal(got, want) {
				t.Errorf("%+v limit %d: postgres %v, memory %v", c, limit, got, want)
			}
		}
	}
	if got, want := feedIDs(t, p, 3, CollabReader{Principal: "prn_me"}), []string{"other-surface", "null-value", "readable"}; !slices.Equal(got, want) {
		t.Errorf("participant = %v, want %v", got, want)
	}
}

// The rows of one batch are one write under one bound: a stalled table costs the
// bound once, not once for every row. A caller that is gone does not undo it.
func TestPostgresLogger_LogBatchHasOneBound(t *testing.T) {
	p := feedLogger(t, feedSchema(t))
	budget := auditWriteBudget
	t.Cleanup(func() { auditWriteBudget = budget })
	auditWriteBudget = 500 * time.Millisecond
	ctx := context.Background()
	entries := make([]Entry, 50)
	for i := range entries {
		entries[i] = Entry{Operation: "collab.snapshot.list", Status: "succeeded", Parameters: map[string]string{"items": "1"}}
	}
	count := func() (n int) {
		t.Helper()
		if err := p.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE audit_events IN EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	failures := WriteFailures.WithLabelValues("other")
	before, start := testutil.ToFloat64(failures), time.Now()
	p.LogBatch(ctx, entries)
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("the batch took %v", took)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if got := testutil.ToFloat64(failures) - before; got != 50 {
		t.Errorf("failures counted = %v, want one for every row", got)
	}
	if n := count(); n != 0 {
		t.Errorf("rows after a failed batch = %d", n)
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	auditWriteBudget = budget
	p.LogBatch(gone, entries)
	if n := count(); n != 50 {
		t.Errorf("rows = %d, want 50", n)
	}
	if entries[0].ID != "" {
		t.Error("the caller's entries were changed")
	}
}
