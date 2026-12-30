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

package alerts

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mctlhq/mctl-api/internal/pgshared"
)

// ErrIDConflict is returned by Create when the alert's id collides with an
// existing row owned by a different tenant. Callers must not surface which
// tenant actually owns the id — that would reopen the same leak.
var ErrIDConflict = errors.New("alerts store: id already exists")

// ErrNotFound is returned when no incident matches the requested id or prefix.
var ErrNotFound = errors.New("alerts store: incident not found")

// ErrPrefixTooShort is returned by GetByPrefix when there is no exact id match
// and the prefix is shorter than MinPrefixLen.
var ErrPrefixTooShort = errors.New("alerts store: id prefix too short")

// ErrAmbiguousPrefix is returned by GetByPrefix when a prefix matches more
// than one incident. It deliberately carries no ids or tenant names.
var ErrAmbiguousPrefix = errors.New("alerts store: id prefix matches more than one incident")

// MinPrefixLen is the minimum length of an id prefix accepted by GetByPrefix
// when there is no exact match.
const MinPrefixLen = 8

const alertSchema = `
CREATE TABLE IF NOT EXISTS alerts (
    id              TEXT PRIMARY KEY,
    source          TEXT NOT NULL,
    type            TEXT NOT NULL,
    tenant          TEXT NOT NULL,
    service         TEXT NOT NULL,
    summary         TEXT NOT NULL,
    severity        TEXT NOT NULL,
    status          TEXT NOT NULL,
    analysis        TEXT NOT NULL DEFAULT '',
    proposed_fix    TEXT NOT NULL DEFAULT '',
    pr_url          TEXT NOT NULL DEFAULT '',
    pr_number       INTEGER NOT NULL DEFAULT 0,
    confidence      TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL,
    resolved_at     TIMESTAMPTZ,
    acknowledged_by TEXT NOT NULL DEFAULT '',
    acknowledged_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS alerts_status ON alerts (status);
CREATE INDEX IF NOT EXISTS alerts_tenant ON alerts (tenant);
CREATE INDEX IF NOT EXISTS alerts_created_at ON alerts (created_at DESC);

ALTER TABLE alerts ADD COLUMN IF NOT EXISTS fingerprint      TEXT NOT NULL DEFAULT '';
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS occurrence_count INTEGER NOT NULL DEFAULT 1;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS last_seen_at     TIMESTAMPTZ;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS trace_id         TEXT NOT NULL DEFAULT '';
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS workflow_name    TEXT NOT NULL DEFAULT '';
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS resolved_by      TEXT NOT NULL DEFAULT '';

ALTER TABLE alerts ADD COLUMN IF NOT EXISTS metadata_revision BIGINT NOT NULL DEFAULT 1;
CREATE OR REPLACE FUNCTION alerts_bump_revision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    -- A count-only fingerprint hit must not invalidate an in-flight edit.
    IF ROW(NEW.status, NEW.analysis, NEW.proposed_fix, NEW.pr_url, NEW.pr_number,
           NEW.confidence, NEW.resolved_at, NEW.resolved_by, NEW.acknowledged_at,
           NEW.acknowledged_by, NEW.trace_id, NEW.workflow_name)
       IS DISTINCT FROM
       ROW(OLD.status, OLD.analysis, OLD.proposed_fix, OLD.pr_url, OLD.pr_number,
           OLD.confidence, OLD.resolved_at, OLD.resolved_by, OLD.acknowledged_at,
           OLD.acknowledged_by, OLD.trace_id, OLD.workflow_name) THEN
        NEW.metadata_revision := OLD.metadata_revision + 1;
    ELSE
        NEW.metadata_revision := OLD.metadata_revision;
    END IF;
    RETURN NEW;
END $$;
-- Preserve existing triggers. The readiness check rejects incompatible
-- definitions before the migration transaction can commit.
DO $migration$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_trigger WHERE tgrelid='alerts'::regclass AND tgname='alerts_revision') THEN
        CREATE TRIGGER alerts_revision BEFORE UPDATE ON alerts
        FOR EACH ROW EXECUTE FUNCTION alerts_bump_revision();
    END IF;
END
$migration$;

DROP INDEX IF EXISTS alerts_fingerprint_open;
CREATE UNIQUE INDEX IF NOT EXISTS alerts_tenant_fingerprint_open
  ON alerts (tenant, fingerprint)
  WHERE fingerprint <> '' AND status NOT IN ('resolved', 'suppressed');

CREATE TABLE IF NOT EXISTS alert_evidence (
    id           SERIAL PRIMARY KEY,
    alert_id     TEXT NOT NULL REFERENCES alerts(id),
    type         TEXT NOT NULL,
    content      TEXT NOT NULL,
    collected_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS alert_evidence_alert_id ON alert_evidence (alert_id);
`

// alertColumns is the single SELECT/RETURNING column list; scanAlert is its
// matching Scan target list. Keep them in lockstep.
const alertColumns = `id, source, type, tenant, service, summary, severity, status,
		 analysis, proposed_fix, pr_url, pr_number, confidence,
		 created_at, updated_at, resolved_at, acknowledged_by, acknowledged_at,
		 fingerprint, occurrence_count, last_seen_at, trace_id, workflow_name, resolved_by, metadata_revision`

func scanAlert(row pgx.Row, a *Alert) error {
	if err := row.Scan(
		&a.ID, &a.Source, &a.Type, &a.Tenant, &a.Service, &a.Summary, &a.Severity, &a.Status,
		&a.Analysis, &a.ProposedFix, &a.PRURL, &a.PRNumber, &a.Confidence,
		&a.CreatedAt, &a.UpdatedAt, &a.ResolvedAt, &a.AcknowledgedBy, &a.AcknowledgedAt,
		&a.Fingerprint, &a.OccurrenceCount, &a.LastSeenAt, &a.TraceID, &a.WorkflowName, &a.ResolvedBy, &a.Revision,
	); err != nil {
		return err
	}
	return nil
}

// Store is a PostgreSQL-backed alert store.
type Store struct {
	pool *pgxpool.Pool
	// The pool is shared (pgshared): a second Close must not drop
	// another holder's reference.
	releaseOnce sync.Once
}

// NewStore creates an alert store after a separate owner migration.
func NewStore(ctx context.Context, connStr string) (*Store, error) {
	pool, err := pgshared.Open(ctx, connStr)
	if err != nil {
		return nil, fmt.Errorf("alerts store: connect: %w", err)
	}
	if err := ready(ctx, pool); err != nil {
		pgshared.Release(pool)
		return nil, fmt.Errorf("alerts store: run alerts-migrate before startup: %w", err)
	}
	slog.Info("alert store initialized")
	return &Store{pool: pool}, nil
}

// Create inserts a new alert with its evidence, or — when a.Fingerprint is
// non-empty and matches an existing open alert — merges into that alert
// instead (bumping occurrence_count and last_seen_at). The returned Alert is
// the actual stored/matched row, so on a dedup hit its ID is the ORIGINAL
// incident's ID, not a.ID.
func (s *Store) Create(ctx context.Context, a *Alert) (*Alert, error) {
	now := time.Now().UTC()
	if a.CreatedAt.IsZero() {
		a.CreatedAt = now
	}
	a.UpdatedAt = now
	if a.OccurrenceCount == 0 {
		a.OccurrenceCount = 1
	}

	// The alert row and its evidence are written in one transaction: evidence
	// that failed to insert used to be logged and dropped while the caller
	// was told the incident was stored with it.
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("alerts store: create: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	stored := &Alert{}
	row := tx.QueryRow(ctx,
		`INSERT INTO alerts (id, source, type, tenant, service, summary, severity, status,
		 analysis, proposed_fix, pr_url, pr_number, confidence, created_at, updated_at, resolved_at,
		 acknowledged_by, acknowledged_at, fingerprint, occurrence_count, last_seen_at,
		 trace_id, workflow_name)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23)
		 ON CONFLICT (tenant, fingerprint) WHERE fingerprint <> '' AND status NOT IN ('resolved','suppressed')
		 DO UPDATE SET occurrence_count = alerts.occurrence_count + 1,
		               last_seen_at = EXCLUDED.updated_at,
		               updated_at = EXCLUDED.updated_at,
		               trace_id = CASE WHEN EXCLUDED.trace_id <> '' THEN EXCLUDED.trace_id ELSE alerts.trace_id END,
		               -- trace_id and workflow_name describe one run and move
		               -- together: a trace reported without a name clears the
		               -- stale name rather than pairing it with the new trace.
		               workflow_name = CASE
		                   WHEN EXCLUDED.trace_id <> '' THEN EXCLUDED.workflow_name
		                   WHEN alerts.trace_id = '' AND EXCLUDED.workflow_name <> '' THEN EXCLUDED.workflow_name
		                   ELSE alerts.workflow_name END
		 RETURNING `+alertColumns,
		a.ID, a.Source, a.Type, a.Tenant, a.Service, a.Summary, a.Severity, a.Status,
		a.Analysis, a.ProposedFix, a.PRURL, a.PRNumber, a.Confidence,
		a.CreatedAt, a.UpdatedAt, a.ResolvedAt, a.AcknowledgedBy, a.AcknowledgedAt,
		a.Fingerprint, a.OccurrenceCount, a.LastSeenAt, a.TraceID, a.WorkflowName,
	)
	err = scanAlert(row, stored)
	if err != nil {
		// The failed INSERT aborted the transaction; read the existing row
		// outside it.
		_ = tx.Rollback(ctx)
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "alerts_pkey" {
			// Same-id retry (e.g. a network retry of the same POST): treat as
			// an idempotent no-op and return the row already on disk, matching
			// the old ON CONFLICT (id) DO NOTHING behavior. But the id is
			// caller-supplied, so a cross-tenant caller could guess/enumerate
			// another tenant's id and use this path to read their alert. Only
			// treat it as an idempotent no-op when the existing row belongs to
			// the same tenant; otherwise report a conflict without revealing
			// the row.
			existing, getErr := s.Get(ctx, a.ID)
			if getErr != nil {
				return nil, fmt.Errorf("alerts store: create: id %q already exists: %w", a.ID, getErr)
			}
			if existing.Tenant != a.Tenant {
				return nil, ErrIDConflict
			}
			return existing, nil
		}
		return nil, fmt.Errorf("alerts store: create: %w", err)
	}

	if err := insertEvidence(ctx, tx, stored.ID, a.Evidence); err != nil {
		return nil, fmt.Errorf("alerts store: create: %w", err)
	}

	if stored.ID == a.ID {
		stored.Evidence = a.Evidence
	} else {
		// Dedup hit: stored.ID is the original alert's ID, so a.Evidence (just
		// the newly submitted evidence) would be an incomplete picture. Return
		// the full accumulated evidence list instead.
		if stored.Evidence, err = s.getEvidence(ctx, tx, stored.ID); err != nil {
			return nil, fmt.Errorf("alerts store: create: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("alerts store: create: commit: %w", err)
	}
	return stored, nil
}

// insertEvidence writes evidence rows for alertID. Any failure is returned:
// the caller runs it inside the alert's transaction so a failed evidence row
// rolls the whole write back instead of leaving it silently incomplete.
func insertEvidence(ctx context.Context, tx pgx.Tx, alertID string, evidence []Evidence) error {
	for _, ev := range evidence {
		if _, err := tx.Exec(ctx,
			`INSERT INTO alert_evidence (alert_id, type, content, collected_at)
			 VALUES ($1, $2, $3, $4)`,
			alertID, ev.Type, ev.Content, ev.CollectedAt,
		); err != nil {
			return fmt.Errorf("insert evidence: %w", err)
		}
	}
	return nil
}

// Update supports combined writes only with fresh evidence. HTTP edits use UpdateMetadata.
func (s *Store) Update(ctx context.Context, a *Alert) error {
	for _, ev := range a.Evidence {
		if ev.ID != 0 || ev.AlertID != "" {
			return errors.New("alerts store: update refuses hydrated evidence")
		}
	}
	a.UpdatedAt = time.Now().UTC()

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("alerts store: update: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	_, err = tx.Exec(ctx,
		`UPDATE alerts SET status=$2, analysis=$3, proposed_fix=$4, pr_url=$5, pr_number=$6,
		 confidence=$7, updated_at=$8, resolved_at=$9, acknowledged_by=$10, acknowledged_at=$11,
		 trace_id=CASE WHEN $12::text <> '' THEN $12::text ELSE trace_id END,
		 resolved_by=$13
		 WHERE id=$1`,
		a.ID, a.Status, a.Analysis, a.ProposedFix, a.PRURL, a.PRNumber,
		a.Confidence, a.UpdatedAt, a.ResolvedAt, a.AcknowledgedBy, a.AcknowledgedAt,
		a.TraceID, a.ResolvedBy,
	)
	if err != nil {
		return fmt.Errorf("alerts store: update: %w", err)
	}

	if err := insertEvidence(ctx, tx, a.ID, a.Evidence); err != nil {
		return fmt.Errorf("alerts store: update: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("alerts store: update: commit: %w", err)
	}
	return nil
}

// Close releases the store's connection pool.
func (s *Store) Close() {
	s.releaseOnce.Do(func() { pgshared.Release(s.pool) })
}

// Get returns a single alert with evidence.
func (s *Store) Get(ctx context.Context, id string) (*Alert, error) {
	a := &Alert{}
	err := scanAlert(s.pool.QueryRow(ctx,
		`SELECT `+alertColumns+` FROM alerts WHERE id=$1`, id), a)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("alerts store: get: %w", ErrNotFound)
		}
		return nil, fmt.Errorf("alerts store: get: %w", err)
	}

	if a.Evidence, err = s.getEvidence(ctx, s.pool, a.ID); err != nil {
		return nil, fmt.Errorf("alerts store: get: %w", err)
	}
	return a, nil
}

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// escapeLike escapes LIKE metacharacters so the input is matched literally.
func escapeLike(s string) string { return likeEscaper.Replace(s) }

// GetByPrefix resolves an incident by id. An exact id match always wins, at
// any length. Otherwise the prefix must be at least MinPrefixLen characters,
// is matched literally (LIKE wildcards are escaped), and must match exactly
// one incident. It returns ErrPrefixTooShort, ErrNotFound or
// ErrAmbiguousPrefix accordingly; it never picks one of several matches.
func (s *Store) GetByPrefix(ctx context.Context, prefix string) (*Alert, error) {
	a, err := s.Get(ctx, prefix)
	if err == nil {
		return a, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, err
	}

	if len(prefix) < MinPrefixLen {
		return nil, ErrPrefixTooShort
	}

	rows, err := s.pool.Query(ctx,
		`SELECT `+alertColumns+` FROM alerts WHERE id LIKE $1 ESCAPE '\' ORDER BY id LIMIT 2`,
		escapeLike(prefix)+"%")
	if err != nil {
		return nil, fmt.Errorf("alerts store: get by prefix: %w", err)
	}
	defer rows.Close()

	var found []*Alert
	for rows.Next() {
		m := &Alert{}
		if err := scanAlert(rows, m); err != nil {
			return nil, fmt.Errorf("alerts store: get by prefix: %w", err)
		}
		found = append(found, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("alerts store: get by prefix: %w", err)
	}
	rows.Close()

	switch len(found) {
	case 0:
		return nil, ErrNotFound
	case 1:
		if found[0].Evidence, err = s.getEvidence(ctx, s.pool, found[0].ID); err != nil {
			return nil, fmt.Errorf("alerts store: get by prefix: %w", err)
		}
		return found[0], nil
	default:
		return nil, ErrAmbiguousPrefix
	}
}

// ResolveByFingerprint resolves the open alert matching tenant+fingerprint,
// if one exists, recording resolvedBy as its resolver. It returns the ids it
// resolved; none (no matching open alert) is expected and not an error, it
// just means nothing needed resolving. The partial unique index keeps that
// to at most one id today, but the caller audits whatever comes back.
func (s *Store) ResolveByFingerprint(ctx context.Context, tenant, fingerprint, resolvedBy string) ([]string, error) {
	rows, err := s.pool.Query(ctx,
		`UPDATE alerts SET status='resolved', resolved_at=now(), updated_at=now(), resolved_by=$3
		 WHERE tenant=$1 AND fingerprint=$2 AND status NOT IN ('resolved','suppressed')
		 RETURNING id`,
		tenant, fingerprint, resolvedBy,
	)
	if err != nil {
		return nil, fmt.Errorf("alerts store: resolve by fingerprint: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("alerts store: resolve by fingerprint: %w", err)
	}
	return ids, nil
}

// evidenceQuerier is the part of a pool or transaction getEvidence needs.
type evidenceQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// getEvidence reads every evidence row of alertID. A row that fails to scan,
// or a stream that ends in error, fails the whole read: a partial evidence
// list is reported as an error, never as the complete list.
func (s *Store) getEvidence(ctx context.Context, q evidenceQuerier, alertID string) ([]Evidence, error) {
	rows, err := q.Query(ctx,
		`SELECT id, alert_id, type, content, collected_at FROM alert_evidence
		 WHERE alert_id=$1 ORDER BY collected_at`, alertID)
	if err != nil {
		return nil, fmt.Errorf("get evidence: %w", err)
	}
	return collectEvidence(rows)
}

// collectEvidence drains rows into evidence, failing on the first scan error
// and on a stream error reported after the last row.
func collectEvidence(rows pgx.Rows) ([]Evidence, error) {
	defer rows.Close()
	var evidence []Evidence
	for rows.Next() {
		var ev Evidence
		if err := rows.Scan(&ev.ID, &ev.AlertID, &ev.Type, &ev.Content, &ev.CollectedAt); err != nil {
			return nil, fmt.Errorf("get evidence: scan: %w", err)
		}
		evidence = append(evidence, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("get evidence: %w", err)
	}
	return evidence, nil
}

// List returns alerts matching the filter.
func (s *Store) List(ctx context.Context, f ListFilter) ([]Alert, error) {
	var conditions []string
	var args []interface{}
	argIdx := 1

	// "active" is a virtual status meaning "any non-terminal" — i.e. anything
	// the operator might still need to react to. Mirrors the implicit filter
	// used by Summary() so list and summary stay consistent.
	if f.Status == StatusActive {
		conditions = append(conditions,
			fmt.Sprintf("status NOT IN ('%s', '%s')", StatusResolved, StatusSuppressed))
	} else if f.Status != "" {
		conditions = append(conditions, fmt.Sprintf("status=$%d", argIdx))
		args = append(args, f.Status)
		argIdx++
	}
	if f.Tenant != "" {
		conditions = append(conditions, fmt.Sprintf("tenant=$%d", argIdx))
		args = append(args, f.Tenant)
		argIdx++
	}
	if f.Service != "" {
		conditions = append(conditions, fmt.Sprintf("service=$%d", argIdx))
		args = append(args, f.Service)
		argIdx++
	}
	if f.Type != "" {
		conditions = append(conditions, fmt.Sprintf("type=$%d", argIdx))
		args = append(args, f.Type)
		argIdx++
	}
	if f.Severity != "" {
		conditions = append(conditions, fmt.Sprintf("severity=$%d", argIdx))
		args = append(args, f.Severity)
		argIdx++
	}
	if !f.Since.IsZero() {
		conditions = append(conditions, fmt.Sprintf("created_at >= $%d", argIdx))
		args = append(args, f.Since)
		argIdx++
	}
	if f.Tenants != nil {
		conditions = append(conditions, fmt.Sprintf("tenant = ANY($%d::text[])", argIdx))
		args = append(args, f.Tenants)
		argIdx++
	}

	query := `SELECT ` + alertColumns + ` FROM alerts`
	if len(conditions) > 0 {
		query += " WHERE " + strings.Join(conditions, " AND ")
	}
	query += " ORDER BY created_at DESC"

	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	query += fmt.Sprintf(" LIMIT $%d", argIdx)
	args = append(args, limit)

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("alerts store: list: %w", err)
	}
	defer rows.Close()

	// A row that fails to scan or a broken stream is a failed read, not a
	// shorter list.
	var alerts []Alert
	for rows.Next() {
		var a Alert
		if err := scanAlert(rows, &a); err != nil {
			return nil, fmt.Errorf("alerts store: list: scan: %w", err)
		}
		alerts = append(alerts, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("alerts store: list: %w", err)
	}
	return alerts, nil
}

// Summary returns aggregate counts of active incidents by status, severity,
// and type. tenants follows ListFilter.Tenants: nil counts every tenant, a
// non-nil slice counts only those, and an empty one counts nothing.
func (s *Store) Summary(ctx context.Context, tenants []string) (*Summary, error) {
	sum := &Summary{
		ByStatus:   make(map[string]int),
		BySeverity: make(map[string]int),
		ByType:     make(map[string]int),
	}

	query := `SELECT status, severity, type, count(*) FROM alerts WHERE status NOT IN ('resolved', 'suppressed')`
	var args []interface{}
	if tenants != nil {
		query += ` AND tenant = ANY($1::text[])`
		args = append(args, tenants)
	}
	query += ` GROUP BY status, severity, type`

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("alerts store: summary: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var status, severity, alertType string
		var n int
		if err := rows.Scan(&status, &severity, &alertType, &n); err != nil {
			return nil, fmt.Errorf("alerts store: summary: scan: %w", err)
		}
		sum.ByStatus[status] += n
		sum.BySeverity[severity] += n
		sum.ByType[alertType] += n
		sum.Total += n
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("alerts store: summary: %w", err)
	}
	return sum, nil
}

// SupportAggregate is one group of open support incidents sharing a
// fingerprint and type, across tenants.
type SupportAggregate struct {
	Fingerprint     string   `json:"fingerprint"`
	Type            string   `json:"type"`
	AffectedTenants []string `json:"affected_tenants"`
	Count           int      `json:"count"`
}

// SupportAggregation groups open source=support incidents by
// (fingerprint, type), ordered by count descending then fingerprint. It
// returns an empty non-nil slice when there are none.
func (s *Store) SupportAggregation(ctx context.Context) ([]SupportAggregate, error) {
	rows, err := s.pool.Query(ctx, `SELECT fingerprint, type, array_agg(DISTINCT tenant ORDER BY tenant), count(*)
FROM alerts
WHERE source = 'support' AND fingerprint <> '' AND status NOT IN ('resolved', 'suppressed')
GROUP BY fingerprint, type
ORDER BY count(*) DESC, fingerprint`)
	if err != nil {
		return nil, fmt.Errorf("alerts store: support aggregation: %w", err)
	}
	defer rows.Close()

	out := []SupportAggregate{}
	for rows.Next() {
		var a SupportAggregate
		var n int64
		if err := rows.Scan(&a.Fingerprint, &a.Type, &a.AffectedTenants, &n); err != nil {
			return nil, fmt.Errorf("alerts store: support aggregation scan: %w", err)
		}
		a.Count = int(n)
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("alerts store: support aggregation: %w", err)
	}
	return out, nil
}
