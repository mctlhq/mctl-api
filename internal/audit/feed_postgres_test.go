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
	"encoding/json"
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
	<-admin.feedIndexed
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
	<-p.feedIndexed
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

// planVisited sums the rows the scans of a plan looked at: those they returned
// and those they rejected.
func planVisited(node map[string]any) float64 {
	num := func(k string) float64 { v, _ := node[k].(float64); return v }
	total := 0.0
	if _, scan := node["Relation Name"]; scan {
		total = (num("Actual Rows") + num("Rows Removed by Filter") + num("Rows Removed by Index Recheck")) * num("Actual Loops")
	}
	children, _ := node["Plans"].([]any)
	for _, c := range children {
		m, _ := c.(map[string]any)
		total += planVisited(m)
	}
	return total
}

// The rows a feed reads are bounded by its size, however long the run of rows
// its reader may not see.
func TestPostgresLogger_ListFeedDoesNotWalkHiddenRows(t *testing.T) {
	p := feedLogger(t, feedSchema(t))
	ctx := context.Background()
	feedExec(t, p, `INSERT INTO audit_events (id, timestamp, user_id, operation, params, status)
		VALUES ('old-deploy', now() - interval '2 days', 'u', 'deploy-service', '{}', 'ok'),
		       ('old-mine', now() - interval '3 days', 'u', 'collab.snapshot.read', '{"owner_principal":"prn_me"}', 'ok')`)
	feedExec(t, p, `INSERT INTO audit_events (id, timestamp, user_id, operation, params, status)
		SELECT 'h' || i, now() - i * interval '1 millisecond', 'u', 'collab.snapshot.search',
		       jsonb_build_object('caller_principal', 'prn_' || (i % 50), 'owner_principal', 'prn_o' || (i % 50)), 'ok'
		  FROM generate_series(1, 20000) i`)
	feedExec(t, p, `ANALYZE audit_events`)
	for name, c := range map[string]struct {
		reader CollabReader
		want   []string
	}{
		"no collaboration rows": {CollabReader{}, []string{"old-deploy"}},
		"participant":           {CollabReader{Principal: "prn_me"}, []string{"old-deploy", "old-mine"}},
	} {
		if got := feedIDs(t, p, 50, c.reader); !slices.Equal(got, c.want) {
			t.Fatalf("%s = %v, want %v", name, got, c.want)
		}
		query, args := feedQuery(50, c.reader)
		var raw []byte
		if err := p.pool.QueryRow(ctx, `EXPLAIN (ANALYZE, FORMAT JSON) `+query, args...).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var plans []struct{ Plan map[string]any }
		if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
			t.Fatalf("plan: %v %s", err, raw)
		}
		if n := planVisited(plans[0].Plan); n > 200 {
			t.Errorf("%s: the query visited %.0f rows: %s", name, n, raw)
		}
	}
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

// An index a cut-off build left invalid is built again, but never while another
// process holds the build.
func TestPostgresLogger_FeedIndexesAreRebuiltWhenInvalid(t *testing.T) {
	connStr := feedSchema(t)
	p := feedLogger(t, connStr)
	ctx := context.Background()
	valid := func() string {
		t.Helper()
		var out string
		if err := p.pool.QueryRow(ctx, `SELECT string_agg(c.relname || '=' || i.indisvalid, ' ' ORDER BY c.relname)
			FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = current_schema() AND c.relname LIKE 'audit_events_feed%'`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	const all = "audit_events_feed=true audit_events_feed_caller=true audit_events_feed_owner=true audit_events_feed_recipient=true"
	if got := valid(); got != all {
		t.Fatalf("indexes = %q", got)
	}
	// Needs a superuser, which the test databases have.
	feedExec(t, p, `UPDATE pg_index SET indisvalid = false WHERE indexrelid = to_regclass('audit_events_feed_owner')`)
	holder, err := p.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := holder.Exec(ctx, `SELECT pg_advisory_lock(hashtextextended('audit_feed_indexes', 0))`); err != nil {
		t.Fatal(err)
	}
	feedLogger(t, connStr)
	if got := valid(); !strings.Contains(got, "audit_events_feed_owner=false") {
		t.Errorf("rebuilt while another process held the build: %q", got)
	}
	if _, err := holder.Exec(ctx, `SELECT pg_advisory_unlock(hashtextextended('audit_feed_indexes', 0))`); err != nil {
		t.Fatal(err)
	}
	holder.Release()
	feedLogger(t, connStr)
	if got := valid(); got != all {
		t.Errorf("indexes after a restart = %q", got)
	}
}

// The rows of one batch are one write under one bound: a stalled table costs the
// bound once, not once for every row. A caller that is gone does not undo it.
func TestPostgresLogger_LogBatchHasOneBound(t *testing.T) {
	p := feedLogger(t, feedSchema(t))
	p.writeBudget = 500 * time.Millisecond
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
	p.writeBudget = auditWriteBudget
	p.LogBatch(gone, entries)
	if n := count(); n != 50 {
		t.Errorf("rows = %d, want 50", n)
	}
	if entries[0].ID != "" {
		t.Error("the caller's entries were changed")
	}
}
