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

package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mctlhq/mctl-api/internal/pgshared"
)

const createTable = `
CREATE TABLE IF NOT EXISTS audit_events (
  id           TEXT PRIMARY KEY,
  timestamp    TIMESTAMPTZ NOT NULL,
  user_id      TEXT NOT NULL,
  operation    TEXT NOT NULL,
  params       JSONB,
  workflow     TEXT,
  status       TEXT NOT NULL,
  risk_level   TEXT,
  message      TEXT,
  client_ip    TEXT,
  user_agent   TEXT,
  request_id   TEXT
)`

// addedColumns are the columns added after the table was first made.
var addedColumns = []struct{ name, definition string }{
	{"client_ip", "TEXT"},
	{"user_agent", "TEXT"},
	{"request_id", "TEXT"},
	// Canonical principal ids (mctl-api#373), dual-written next to user_id.
	{"user_principal_id", "TEXT NOT NULL DEFAULT ''"},
	{"via_principal_id", "TEXT NOT NULL DEFAULT ''"},
	// The execution an agent run token is bound to (mctl-api#376), dual-written
	// next to via_principal_id on an agent-authenticated request. Support rows
	// (mctl-api#813) are read back by it.
	{"via_execution_id", "TEXT NOT NULL DEFAULT ''"},
	// The tenant a support-scope request was bound to (mctl-api#813).
	{"tenant", "TEXT NOT NULL DEFAULT ''"},
	// The typed code a refused request was answered with, kept out of params so
	// it cannot collide with a submitted parameter. '' on every other row and on
	// every row written before this column existed.
	{"refusal_code", "TEXT NOT NULL DEFAULT ''"},
}

const timestampIndex = "audit_events_timestamp"

// lockNotAvailable is the SQLSTATE of a lock request that timed out.
const lockNotAvailable = "55P03"

// workflowIndexes are built with CONCURRENTLY, which cannot run inside a
// transaction, and are partial because most denied/failed rows have no
// workflow.
var workflowIndexes = []struct{ name, definition string }{
	{"audit_events_workflow", `(workflow) WHERE workflow <> ''`},
	// The reconciler's queue query: oldest rows in one status. Without the
	// composite index this walks the timestamp index discarding every
	// already-terminal row, which is nearly all of them as the table grows.
	{"audit_events_queue", `(status, timestamp ASC) WHERE workflow <> ''`},
	{"audit_events_support_tenant", `(tenant, timestamp DESC) WHERE tenant <> ''`},
	{"audit_events_via_execution", `(via_execution_id, timestamp DESC) WHERE via_execution_id <> ''`},
}

// schemaLockTimeout is how long a change of the table waits for its lock before
// it gives way to the writes queued behind the request; schemaRetryPause is the
// time they then have before it asks again.
const (
	schemaLockTimeout = time.Second
	schemaRetryPause  = 250 * time.Millisecond
)

// auditCatalog is the columns and indexes audit_events has; both are empty if
// the table does not exist.
type auditCatalog struct{ columns, indexes map[string]bool }

// readCatalog reads the system catalogs only and takes no lock on the table.
func readCatalog(ctx context.Context, pool *pgxpool.Pool) (auditCatalog, error) {
	names := func(query string) (map[string]bool, error) {
		rows, err := pool.Query(ctx, query)
		if err != nil {
			return nil, err
		}
		list, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, err
		}
		out := make(map[string]bool, len(list))
		for _, n := range list {
			out[n] = true
		}
		return out, nil
	}
	var c auditCatalog
	var err error
	if c.columns, err = names(`SELECT attname::text FROM pg_attribute
		WHERE attrelid = to_regclass('audit_events') AND attnum > 0 AND NOT attisdropped`); err != nil {
		return c, fmt.Errorf("read columns: %w", err)
	}
	if c.indexes, err = names(`SELECT c.relname::text FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
		WHERE i.indrelid = to_regclass('audit_events')`); err != nil {
		return c, fmt.Errorf("read indexes: %w", err)
	}
	return c, nil
}

// changes are the statements that must run in a transaction to complete the
// table; none for a table that is complete. The columns come first: they need
// the strongest lock.
func (c auditCatalog) changes() []string {
	var out []string
	if len(c.columns) == 0 {
		out = append(out, createTable)
	}
	for _, col := range addedColumns {
		if !c.columns[col.name] {
			out = append(out, `ALTER TABLE audit_events ADD COLUMN IF NOT EXISTS `+col.name+` `+col.definition)
		}
	}
	if !c.indexes[timestampIndex] {
		out = append(out, `CREATE INDEX IF NOT EXISTS `+timestampIndex+` ON audit_events (timestamp DESC)`)
	}
	return out
}

// applyChanges runs statements in one transaction. A request for a table lock
// that waits holds back every later write, so it is withdrawn after
// schemaLockTimeout and made again until ctx ends.
func applyChanges(ctx context.Context, pool *pgxpool.Pool, statements []string) error {
	for {
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT set_config('lock_timeout', $1, true)`,
				strconv.FormatInt(schemaLockTimeout.Milliseconds(), 10)); err != nil {
				return err
			}
			for _, stmt := range statements {
				if _, err := tx.Exec(ctx, stmt); err != nil {
					return err
				}
			}
			return nil
		})
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != lockNotAvailable {
			return err
		}
		select {
		case <-ctx.Done():
			return errors.Join(err, ctx.Err())
		case <-time.After(schemaRetryPause):
		}
	}
}

// ensureSchema completes the table and its indexes, other than those of the
// feed. It runs no statement for what is already there: even with IF NOT EXISTS
// a change of the table first asks for its lock, which waits for a concurrent
// index build and holds back every write queued behind it.
func ensureSchema(ctx context.Context, pool *pgxpool.Pool) error {
	have, err := readCatalog(ctx, pool)
	if err != nil {
		return err
	}
	if changes := have.changes(); len(changes) > 0 {
		if err := applyChanges(ctx, pool, changes); err != nil {
			return err
		}
	}
	// A failure here costs an index, not a startup — LookupByWorkflow,
	// UpdateStatus and the reconciler all still work, just with a sequential
	// scan.
	for _, idx := range workflowIndexes {
		if have.indexes[idx.name] {
			continue
		}
		if _, err := pool.Exec(ctx, `CREATE INDEX CONCURRENTLY IF NOT EXISTS `+idx.name+` ON audit_events `+idx.definition); err != nil {
			slog.Warn("audit postgres: could not create index", "index", idx.name, "error", err)
		}
	}
	return nil
}

// PostgresLogger persists audit entries to PostgreSQL via pgx.
type PostgresLogger struct {
	pool *pgxpool.Pool
	// writeBudget is auditWriteBudget; tests shorten it.
	writeBudget time.Duration
	// feedIndexed is closed once the background build of the feed indexes is
	// over, whatever its outcome.
	feedIndexed chan struct{}
}

// NewPostgresLogger creates a PostgreSQL-backed audit logger.
// It auto-creates the schema on startup.
func NewPostgresLogger(ctx context.Context, connStr string) (*PostgresLogger, error) {
	pool, err := pgshared.Open(ctx, connStr)
	if err != nil {
		return nil, fmt.Errorf("audit postgres: connect: %w", err)
	}
	if err := ensureSchema(ctx, pool); err != nil {
		pgshared.Release(pool)
		return nil, fmt.Errorf("audit postgres: create schema: %w", err)
	}
	p := &PostgresLogger{pool: pool, writeBudget: auditWriteBudget, feedIndexed: make(chan struct{})}
	// In the background, on a budget of their own: on a table that already
	// holds rows a build can outlast the budget of store initialisation, which
	// every store shares, and a cancelled build leaves an invalid index. Until
	// the indexes are there ListFeed answers the same rows, only slower.
	go func() {
		defer close(p.feedIndexed)
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), feedIndexBudget)
		defer cancel()
		if err := p.buildFeedIndexes(ctx); err != nil {
			slog.Warn("audit postgres: could not build the feed indexes", "error", err)
		}
	}()
	slog.Info("audit postgres logger initialized")
	return p, nil
}

// Ping reports whether the audit database is reachable.
func (p *PostgresLogger) Ping(ctx context.Context) error {
	return p.pool.Ping(ctx)
}

// auditWriteBudget bounds one write of audit rows, however many it holds.
const auditWriteBudget = 5 * time.Second

// auditColumns is the number of columns of an inserted row.
const auditColumns = 17

// Log inserts an audit entry into PostgreSQL.
func (p *PostgresLogger) Log(entry Entry) {
	p.LogBatch(context.Background(), []Entry{entry})
}

// LogBatch inserts entries with one statement under one budget, so that all of
// them are written or none, and so that the time spent does not grow with their
// number times the budget. Cancelling ctx does not cancel the write: what the
// rows record has happened even if the caller is gone. A failed write is
// counted and logged for every entry, and, as for Log, is not reported to the
// caller.
func (p *PostgresLogger) LogBatch(ctx context.Context, entries []Entry) {
	if len(entries) == 0 {
		return
	}
	entries = slices.Clone(entries)
	now := time.Now().UTC()
	args := make([]any, 0, len(entries)*auditColumns)
	var values strings.Builder
	for i := range entries {
		entry := &entries[i]
		if entry.ID == "" {
			entry.ID = uuid.NewString()
		}
		entry.Timestamp = now

		params, merr := json.Marshal(entry.Parameters)
		if merr != nil {
			recordWriteFailure(*entry, merr)
			params = nil
		}
		if i > 0 {
			values.WriteString(", ")
		}
		values.WriteByte('(')
		for c := range auditColumns {
			if c > 0 {
				values.WriteByte(',')
			}
			values.WriteString("$" + strconv.Itoa(i*auditColumns+c+1))
		}
		values.WriteByte(')')
		args = append(args, entry.ID, entry.Timestamp, entry.UserID, entry.Operation,
			params, entry.WorkflowName, entry.Status, entry.RiskLevel, entry.Message,
			entry.ClientIP, entry.UserAgent, entry.RequestID,
			entry.PrincipalID, entry.ViaPrincipalID, entry.ViaExecutionID, entry.Tenant,
			entry.RefusalCode)
	}

	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.writeBudget)
	defer cancel()

	_, err := p.pool.Exec(ctx,
		`INSERT INTO audit_events (id, timestamp, user_id, operation, params, workflow, status, risk_level, message, client_ip, user_agent, request_id,
		                           user_principal_id, via_principal_id, via_execution_id, tenant, refusal_code)
		 VALUES `+values.String()+`
		 ON CONFLICT (id) DO NOTHING`, args...)

	for i := range entries {
		entry := &entries[i]
		if err != nil {
			recordWriteFailure(*entry, err)
		}
		slog.Info("audit",
			"user", entry.UserID,
			"principal", entry.PrincipalID,
			"operation", entry.Operation,
			"workflow", entry.WorkflowName,
			"status", entry.Status,
			"riskLevel", entry.RiskLevel,
			"clientIp", entry.ClientIP,
			"requestId", entry.RequestID,
		)
	}
}

// List returns the most recent audit entries from PostgreSQL.
func (p *PostgresLogger) List(limit int) []Entry {
	if limit <= 0 {
		limit = 50
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rows, err := p.pool.Query(ctx,
		`SELECT id, timestamp, user_id, operation, params, workflow, status, risk_level, message, client_ip, user_agent, request_id, refusal_code
		 FROM audit_events WHERE operation <> $2 ORDER BY timestamp DESC LIMIT $1`, limit, OperationSupportRequest)
	if err != nil {
		slog.Error("audit postgres: list failed", "error", err)
		return nil
	}
	defer rows.Close()

	var entries []Entry
	for rows.Next() {
		e, err := scanAuditEntry(rows.Scan)
		if err != nil {
			slog.Error("audit postgres: scan failed", "error", err)
			continue
		}
		entries = append(entries, e)
	}
	return entries
}

// ListFeed returns the most recent entries that collab sees, newest first. A
// failed query, row or iteration is an error, never a shorter feed.
func (p *PostgresLogger) ListFeed(ctx context.Context, limit int, collab CollabReader) ([]Entry, error) {
	if limit <= 0 {
		limit = 50
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	query, args := feedQuery(limit, collab)
	rows, err := p.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("audit postgres: list feed: %w", err)
	}
	defer rows.Close()

	var entries []Entry
	for rows.Next() {
		e, err := scanAuditEntry(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("audit postgres: list feed: scan: %w", err)
		}
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit postgres: list feed: iterate: %w", err)
	}
	return entries, nil
}

// LookupByWorkflow returns the newest entry for workflowName. Only
// pgx.ErrNoRows means "no record" ((nil, nil)); every other failure, including
// the caller's context ending and the 5 s bound below, is an error.
func (p *PostgresLogger) LookupByWorkflow(ctx context.Context, workflowName string) (*Entry, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	row := p.pool.QueryRow(ctx,
		`SELECT id, timestamp, user_id, operation, params, workflow, status, risk_level, message, client_ip, user_agent, request_id, refusal_code
		 FROM audit_events WHERE workflow = $1 ORDER BY timestamp DESC LIMIT 1`, workflowName)

	e, err := scanAuditEntry(row.Scan)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("audit postgres: lookup by workflow %q: %w", workflowName, err)
	}
	return &e, nil
}

func scanAuditEntry(scan func(dest ...any) error) (Entry, error) {
	var e Entry
	var params []byte
	var workflow, riskLevel, message, clientIP, userAgent, requestID, refusalCode *string
	if err := scan(&e.ID, &e.Timestamp, &e.UserID, &e.Operation,
		&params, &workflow, &e.Status, &riskLevel, &message, &clientIP, &userAgent, &requestID, &refusalCode); err != nil {
		return Entry{}, err
	}
	if workflow != nil {
		e.WorkflowName = *workflow
	}
	if riskLevel != nil {
		e.RiskLevel = *riskLevel
	}
	if message != nil {
		e.Message = *message
	}
	if clientIP != nil {
		e.ClientIP = *clientIP
	}
	if userAgent != nil {
		e.UserAgent = *userAgent
	}
	if requestID != nil {
		e.RequestID = *requestID
	}
	if refusalCode != nil {
		e.RefusalCode = *refusalCode
	}
	if len(params) > 0 {
		if err := json.Unmarshal(params, &e.Parameters); err != nil {
			// Not "submitted without parameters": mark it so callers that
			// authorize or route on Parameters refuse instead of guessing.
			// Warn, not Error: a corrupt row is permanent and the reconciler
			// re-reads it every pass, so this line repeats for as long as the
			// row stays submitted. The callers that refuse it log at Error,
			// with request context.
			e.Parameters = nil
			e.ParametersUnreadable = true
			slog.Warn("audit postgres: params decode failed", "id", e.ID, "error", err)
		}
	}
	return e, nil
}

// UpdateStatus closes out a non-terminal audit row for workflowName.
//
// This is an UPDATE in place rather than a second "completion" row on purpose:
// LookupByWorkflow reads ORDER BY timestamp DESC LIMIT 1, so a completion row —
// which carries no params — would become the newest match and break the tenant
// lookup that authorizes GET /workflows/{name}/logs for non-admins. Updating
// in place also keeps the original submission timestamp, so ordering in
// ListWorkflows and ListAudit stays "by time submitted".
//
// The status guard makes redelivery a no-op: a webhook that arrives twice, or
// races the reconciler, updates zero rows the second time.
func (p *PostgresLogger) UpdateStatus(workflowName, status, message string) bool {
	if workflowName == "" || status == "" {
		return false
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Scoped to the newest matching row via the subquery, so this matches the
	// in-memory implementation. Argo names carry a generated suffix so reuse is
	// unlikely, but "close every historical run that shares this name" is not a
	// behaviour worth leaving to chance in an audit table.
	//
	// The terminal guard is repeated at the top level on purpose, and is not
	// redundant with the copy inside the subquery. That subquery is
	// uncorrelated, so Postgres evaluates it once as an InitPlan and caches the
	// id. When the webhook and the reconciler race the same row, both can
	// select it while it is still submitted; the loser wakes from the lock wait
	// and EvalPlanQual re-checks only the top-level predicate. With the guard
	// living solely in the subquery, `id IN (<cached id>)` still matches and
	// the loser overwrites a row the winner already closed — a stale `failed`
	// landing on top of `succeeded`. The top-level copy is what is re-evaluated,
	// so it is what actually makes the update idempotent.
	//
	// The terminal set is built from TerminalStatuses rather than written out,
	// so the SQL guard cannot drift from what IsTerminal believes. A drift here
	// would let redelivery reopen a row the Go layer already considers closed.
	tag, err := p.pool.Exec(ctx,
		`UPDATE audit_events
		    SET status = $2,
		        message = CASE WHEN $3 = '' THEN message ELSE $3 END
		  WHERE id IN (
		        SELECT id FROM audit_events
		         WHERE workflow = $1 AND NOT (status = ANY($4))
		         ORDER BY timestamp DESC
		         LIMIT 1
		  )
		    AND NOT (status = ANY($4))`,
		workflowName, status, message, TerminalStatuses)
	if err != nil {
		slog.Error("audit postgres: update status failed", "workflow", workflowName, "error", err)
		return false
	}
	return tag.RowsAffected() > 0
}

// ListByStatus returns audit entries in the given status, oldest first — see
// the interface doc for why the reconciler must drain from the old end.
func (p *PostgresLogger) ListByStatus(status string, maxAge time.Duration, limit int, after time.Time) ([]Entry, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	rows, err := p.pool.Query(ctx,
		`SELECT id, timestamp, user_id, operation, params, workflow, status, risk_level, message, client_ip, user_agent, request_id, refusal_code
		   FROM audit_events
		  WHERE status = $1 AND workflow <> '' AND timestamp > $2 AND timestamp > $4
		  ORDER BY timestamp ASC
		  LIMIT $3`,
		status, time.Now().UTC().Add(-maxAge), limit, after)
	if err != nil {
		return nil, fmt.Errorf("audit postgres: list by status %q: %w", status, err)
	}
	defer rows.Close()

	var entries []Entry
	for rows.Next() {
		e, err := scanAuditEntry(rows.Scan)
		if err != nil {
			// One bad row must not starve the queue: skip it, keep going.
			slog.Error("audit postgres: scan failed", "error", err)
			continue
		}
		entries = append(entries, e)
	}
	// An iteration failure is a failed read, not a shorter queue.
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit postgres: list by status %q: iterate: %w", status, err)
	}
	return entries, nil
}

// ListSupport returns support rows, newest first. A failed query or iteration
// is an error, never an empty page.
func (p *PostgresLogger) ListSupport(ctx context.Context, f SupportFilter) ([]Entry, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	q := `SELECT id, timestamp, user_id, operation, params, workflow, status, risk_level, message, client_ip, user_agent, request_id, refusal_code,
	             user_principal_id, via_principal_id, via_execution_id, tenant
	        FROM audit_events
	       WHERE (operation = $1 OR (operation = $2 AND tenant <> ''))
	         AND ($3 = '' OR tenant = $3)
	         AND ($4 = '' OR via_execution_id = $4)
	         AND ($5::timestamptz IS NULL OR timestamp < $5)
	       ORDER BY timestamp DESC
	       LIMIT $6`
	var before *time.Time
	if !f.Before.IsZero() {
		before = &f.Before
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	rows, err := p.pool.Query(ctx, q, OperationSupportRequest, OperationAgentScopeDenied, f.Tenant, f.ExecutionID, before, limit)
	if err != nil {
		return nil, fmt.Errorf("audit postgres: list support: %w", err)
	}
	defer rows.Close()

	var entries []Entry
	for rows.Next() {
		var pid, vpid, vexec, tenant string
		e, err := scanAuditEntry(func(dest ...any) error {
			return rows.Scan(append(dest, &pid, &vpid, &vexec, &tenant)...)
		})
		if err != nil {
			// A row that cannot be read is a failed read, not a shorter page:
			// an admin answering "who read my data" must not get a silent gap.
			return nil, fmt.Errorf("audit postgres: list support: scan: %w", err)
		}
		e.PrincipalID, e.ViaPrincipalID, e.ViaExecutionID, e.Tenant = pid, vpid, vexec, tenant
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit postgres: list support: iterate: %w", err)
	}
	return entries, nil
}
