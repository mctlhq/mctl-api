package workitems

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mctlhq/mctl-api/internal/pgshared"
)

// openPhasesSQL is the SQL list of the non-terminal execution phases: the
// complement of IsTerminalPhase among the valid phases, which
// TestOpenPhasesSQLMatchesIsTerminalPhase holds it to. The one-open-per-item
// index and OpenExecutionsOfEngineRun both use it, so "open" means the same
// thing in SQL as in Go.
const openPhasesSQL = `('Pending', 'Running')`

const schema = `
CREATE TABLE IF NOT EXISTS work_items (
    id                     TEXT PRIMARY KEY,
    tenant                 TEXT NOT NULL,
    owner_principal        TEXT NOT NULL,
    visibility             TEXT NOT NULL,
    origin_surface         TEXT NOT NULL,
    title                  TEXT NOT NULL,
    external_key           TEXT NOT NULL DEFAULT '',
    state                  TEXT NOT NULL,
    waiting_reason         TEXT NOT NULL DEFAULT '',
    superseded_by          TEXT NOT NULL DEFAULT '',
    state_version          BIGINT NOT NULL,
    created_by             TEXT NOT NULL,
    created_at             TIMESTAMPTZ NOT NULL,
    updated_at             TIMESTAMPTZ NOT NULL,
    completed_at           TIMESTAMPTZ,
    schema_version         TEXT NOT NULL
);
-- Open-work dedupe: one non-terminal item per (tenant, external_key), the
-- same shape as alerts_tenant_fingerprint_open.
CREATE UNIQUE INDEX IF NOT EXISTS work_items_tenant_external_key_open
    ON work_items (tenant, external_key)
    WHERE external_key <> '' AND state IN ('active', 'waiting');
CREATE INDEX IF NOT EXISTS work_items_tenant_state
    ON work_items (tenant, state, updated_at DESC);

CREATE TABLE IF NOT EXISTS work_item_events (
    work_item_id    TEXT NOT NULL REFERENCES work_items (id) ON DELETE CASCADE,
    seq             BIGINT NOT NULL,
    kind            TEXT NOT NULL,
    from_state      TEXT NOT NULL DEFAULT '',
    to_state        TEXT NOT NULL DEFAULT '',
    actor_principal TEXT NOT NULL,
    acting_principal TEXT NOT NULL DEFAULT '',
    surface         TEXT NOT NULL DEFAULT '',
    request_id      TEXT NOT NULL DEFAULT '',
    detail          JSONB,
    created_at      TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (work_item_id, seq)
);

-- text is nullable so a retention sweep can drop it and keep the row.
CREATE TABLE IF NOT EXISTS work_item_intents (
    id              BIGSERIAL PRIMARY KEY,
    work_item_id    TEXT NOT NULL REFERENCES work_items (id) ON DELETE CASCADE,
    actor_principal TEXT NOT NULL,
    surface         TEXT NOT NULL DEFAULT '',
    text            TEXT,
    params          JSONB,
    created_at      TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS work_item_intents_item ON work_item_intents (work_item_id, id);

CREATE TABLE IF NOT EXISTS work_item_executions (
    id                        TEXT PRIMARY KEY,
    work_item_id              TEXT NOT NULL REFERENCES work_items (id) ON DELETE CASCADE,
    engine                    TEXT NOT NULL,
    engine_ref                TEXT NOT NULL,
    attempt                   INTEGER NOT NULL,
    resumed_from_execution_id TEXT NOT NULL DEFAULT '',
    phase                     TEXT NOT NULL,
    started_at                TIMESTAMPTZ NOT NULL,
    ended_at                  TIMESTAMPTZ,
    UNIQUE (work_item_id, engine, engine_ref),
    UNIQUE (work_item_id, attempt)
);
-- At most one non-terminal execution per work item.
CREATE UNIQUE INDEX IF NOT EXISTS work_item_executions_one_open
    ON work_item_executions (work_item_id)
    WHERE phase IN ` + openPhasesSQL + `;
-- Engine-run lookup across work items (OpenExecutionsOfEngineRun,
-- mctl-api#571).
CREATE INDEX IF NOT EXISTS work_item_executions_engine_ref
    ON work_item_executions (engine, engine_ref);

CREATE TABLE IF NOT EXISTS work_item_surface_refs (
    work_item_id      TEXT NOT NULL REFERENCES work_items (id) ON DELETE CASCADE,
    surface           TEXT NOT NULL,
    external_id       TEXT NOT NULL,
    actor_external_id TEXT NOT NULL DEFAULT '',
    first_seen_at     TIMESTAMPTZ NOT NULL,
    last_seen_at      TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (work_item_id, surface, external_id)
);

-- Create idempotency per (tenant, key). Kept apart from work_items so a key
-- that deduped onto an existing item (external_key) is recorded too.
CREATE TABLE IF NOT EXISTS work_item_create_requests (
    tenant          TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash    TEXT NOT NULL,
    actor           TEXT NOT NULL,
    work_item_id    TEXT NOT NULL REFERENCES work_items (id) ON DELETE CASCADE,
    created_at      TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant, idempotency_key)
);

-- Per-item idempotency for every mutation other than create.
CREATE TABLE IF NOT EXISTS work_item_requests (
    work_item_id    TEXT NOT NULL REFERENCES work_items (id) ON DELETE CASCADE,
    idempotency_key TEXT NOT NULL,
    operation       TEXT NOT NULL,
    request_hash    TEXT NOT NULL,
    actor           TEXT NOT NULL,
    result_id       TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (work_item_id, idempotency_key)
);
-- Additive columns for databases created by an earlier revision.
ALTER TABLE work_item_create_requests ADD COLUMN IF NOT EXISTS actor TEXT NOT NULL DEFAULT '';
ALTER TABLE work_item_requests ADD COLUMN IF NOT EXISTS actor TEXT NOT NULL DEFAULT '';
ALTER TABLE work_item_events ADD COLUMN IF NOT EXISTS acting_principal TEXT NOT NULL DEFAULT '';
-- Canonical principal ids (mctl-api#373), dual-written next to the strings.
ALTER TABLE work_items ADD COLUMN IF NOT EXISTS owner_principal_id TEXT NOT NULL DEFAULT '';
ALTER TABLE work_item_events ADD COLUMN IF NOT EXISTS actor_principal_id TEXT NOT NULL DEFAULT '';
ALTER TABLE work_item_events ADD COLUMN IF NOT EXISTS via_principal_id TEXT NOT NULL DEFAULT '';
-- The execution an agent run token is bound to (mctl-api#376), dual-written
-- next to via_principal_id on an agent-authenticated request. Write-only
-- like the principal id columns above: nothing reads it back yet.
ALTER TABLE work_item_events ADD COLUMN IF NOT EXISTS via_execution_id TEXT NOT NULL DEFAULT '';
ALTER TABLE work_item_intents ADD COLUMN IF NOT EXISTS actor_principal_id TEXT NOT NULL DEFAULT '';
ALTER TABLE work_item_intents ADD COLUMN IF NOT EXISTS actor_client_id TEXT NOT NULL DEFAULT '';
ALTER TABLE work_items ADD COLUMN IF NOT EXISTS origin_client_id TEXT NOT NULL DEFAULT '';
ALTER TABLE work_item_events ADD COLUMN IF NOT EXISTS actor_client_id TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS work_item_create_requests_item ON work_item_create_requests (work_item_id);

-- Authoritative attempt and lineage of an execution (mctl-api#896,
-- execution_attempt_v1). Written by insertExecution in the execution's own
-- transaction, never updated.
CREATE TABLE IF NOT EXISTS execution_provenance (
    execution_id          TEXT PRIMARY KEY REFERENCES work_item_executions (id) ON DELETE CASCADE,
    contract_version      TEXT NOT NULL,
    attempt_id            TEXT NOT NULL,
    lineage_root          TEXT NOT NULL,
    engine                TEXT NOT NULL,
    engine_run            TEXT NOT NULL,
    parent_execution_id   TEXT NOT NULL DEFAULT '',
    root_execution_id     TEXT NOT NULL,
    attached_by           TEXT NOT NULL,
    attached_by_principal TEXT NOT NULL DEFAULT '',
    recorded_at           TIMESTAMPTZ NOT NULL
);
ALTER TABLE execution_provenance ADD COLUMN IF NOT EXISTS attach_path TEXT NOT NULL DEFAULT '';
ALTER TABLE execution_provenance ADD COLUMN IF NOT EXISTS attached_direct_service BOOLEAN NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS execution_provenance_lineage ON execution_provenance (lineage_root, attempt_id);
CREATE OR REPLACE FUNCTION execution_provenance_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'execution_provenance rows are immutable';
END;
$$ LANGUAGE plpgsql;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'execution_provenance_no_update') THEN
        CREATE TRIGGER execution_provenance_no_update
            BEFORE UPDATE ON execution_provenance
            FOR EACH ROW EXECUTE FUNCTION execution_provenance_immutable();
    END IF;
END;
$$;
`

const itemColumns = `id, tenant, owner_principal, visibility, origin_surface, title, external_key,
	state, waiting_reason, superseded_by, state_version, created_by, created_at, updated_at,
	completed_at, schema_version, owner_principal_id, origin_client_id`

const executionColumns = `id, work_item_id, engine, engine_ref, attempt, resumed_from_execution_id,
	phase, started_at, ended_at`

// Operations recorded in work_item_requests.
const (
	opTransition = "transition"
	opResume     = "resume"
	opIntent     = "intent"
	opExecution  = "execution"
)

// Store is the Postgres-backed work-item store. Every mutation of one item
// runs in one transaction under pg_advisory_xact_lock(hashtext('workitem:' ||
// id)), the agentregistry.promote pattern, so two surfaces racing on the same
// item resolve to one effect and one idempotent replay or 409.
type Store struct {
	requireSourceSchema bool
	pool                *pgxpool.Pool
	// The pool is shared (pgshared): a second Close must not drop
	// another holder's reference.
	releaseOnce sync.Once
	now         func() time.Time
	// queueWhileActive: see queue_switch.go.
	queueWhileActive bool
	// glovoOrders is the #988 collaborator CreateGlovoApprovalTx binds the
	// order's approval_ref through. Nil makes every Glovo approval write
	// answer not_ready.
	glovoOrders GlovoOrders
}

// StoreOption configures a Store.
type StoreOption func(*Store)

// WithClock sets the store's clock, so the store and the API handlers can
// share one time source for an approval's lifecycle (mctl-api#721).
func WithClock(now func() time.Time) StoreOption {
	return func(s *Store) {
		if now != nil {
			s.now = now
		}
	}
}

// NewStore connects and creates the schema if needed.
func NewStore(ctx context.Context, connStr string, opts ...StoreOption) (*Store, error) {
	pool, err := pgshared.Open(ctx, connStr)
	if err != nil {
		return nil, fmt.Errorf("workitems: connect: %w", err)
	}
	owns, err := ownsTables(ctx, pool)
	if err != nil {
		pgshared.Release(pool)
		return nil, fmt.Errorf("workitems: probe table ownership: %w", err)
	}
	if owns {
		// Owner mode (every deployment before mctl-api#989, and a database
		// no migration role has set up): this store creates its schema.
		for _, b := range genericSchemaBlocks {
			if _, err := pool.Exec(ctx, b.sql); err != nil {
				pgshared.Release(pool)
				return nil, fmt.Errorf("workitems: create %s: %w", b.name, err)
			}
		}
	} else if err := verifySchemaVersion(ctx, pool); err != nil {
		// The tables belong to a migration role (ApplySchema): send no DDL.
		pgshared.Release(pool)
		return nil, err
	}
	slog.Info("work-items store initialized")
	st := &Store{pool: pool, now: func() time.Time { return time.Now().UTC() }}
	for _, o := range opts {
		o(st)
	}
	return st, nil
}

// Close releases the pool.
func (s *Store) Close() { s.releaseOnce.Do(func() { pgshared.Release(s.pool) }) }

func (s *Store) withTx(ctx context.Context, lockKey string, fn func(pgx.Tx) error) error {
	return s.withFinalCheck(ctx, lockKey, nil, fn)
}

func (s *Store) withFinalCheck(ctx context.Context, lockKey string, final, fn func(pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("workitems: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op once Commit has succeeded
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, lockKey); err != nil {
		return fmt.Errorf("workitems: acquire lock: %w", err)
	}
	result := fn(tx)
	if err := checkSourcePolicy(ctx); err != nil {
		return err
	}
	// Policy reload may block. Time-sensitive results must remain valid
	// after it completes, even when the result confirms version absence.
	if final != nil && (result == nil || result == ErrVersionAbsent || result == ErrSourceConflict) {
		if err := final(tx); err != nil {
			return err
		}
	}
	if result != nil {
		return result
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("workitems: commit: %w", err)
	}
	return nil
}

func scanItem(row pgx.Row) (*WorkItem, error) {
	var w WorkItem
	if err := row.Scan(&w.ID, &w.Tenant, &w.OwnerPrincipal, &w.Visibility, &w.OriginSurface, &w.Title,
		&w.ExternalKey, &w.State, &w.WaitingReason, &w.SupersededBy, &w.StateVersion, &w.CreatedBy,
		&w.CreatedAt, &w.UpdatedAt, &w.CompletedAt, &w.SchemaVersion, &w.OwnerPrincipalID, &w.OriginClientID); err != nil {
		return nil, err
	}
	w.CreatedAt = w.CreatedAt.UTC()
	w.UpdatedAt = w.UpdatedAt.UTC()
	if w.CompletedAt != nil {
		t := w.CompletedAt.UTC()
		w.CompletedAt = &t
	}
	return &w, nil
}

func scanExecution(row pgx.Row) (*Execution, error) {
	var e Execution
	if err := row.Scan(&e.ID, &e.WorkItemID, &e.Engine, &e.EngineRef, &e.Attempt,
		&e.ResumedFromExecutionID, &e.Phase, &e.StartedAt, &e.EndedAt); err != nil {
		return nil, err
	}
	e.StartedAt = e.StartedAt.UTC()
	if e.EndedAt != nil {
		t := e.EndedAt.UTC()
		e.EndedAt = &t
	}
	return &e, nil
}

type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func getItem(ctx context.Context, q querier, id string) (*WorkItem, error) {
	w, err := scanItem(q.QueryRow(ctx, `SELECT `+itemColumns+` FROM work_items WHERE id=$1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("workitems: get: %w", err)
	}
	return w, nil
}

// Get returns one work item or ErrNotFound. It applies no authorization: the
// caller checks tenant and visibility, as List does through Tenants and
// Viewer.
func (s *Store) Get(ctx context.Context, id string) (*WorkItem, error) {
	return getItem(ctx, s.pool, id)
}

// Create opens a work item, or returns the one this request already opened
// (same tenant and idempotency key) or the open one already carrying its
// external_key. created is false on either replay.
func (s *Store) Create(ctx context.Context, in CreateInput) (*WorkItem, bool, error) {
	if err := in.validate(); err != nil {
		return nil, false, err
	}
	var out *WorkItem
	created := false
	// One lock per tenant: the key lookup, the external_key lookup and the
	// insert (plus recording the key) must be one decision. The partial
	// unique index backs the dedupe, but ON CONFLICT alone could not also
	// record the idempotency key against the item it resolved to.
	err := s.withTx(ctx, "workitem-create:"+in.Tenant, func(tx pgx.Tx) error {
		now := s.now()
		if in.IdempotencyKey != "" {
			var id, hash, actor string
			err := tx.QueryRow(ctx, `SELECT work_item_id, request_hash, actor FROM work_item_create_requests
				WHERE tenant=$1 AND idempotency_key=$2`, in.Tenant, in.IdempotencyKey).Scan(&id, &hash, &actor)
			if err == nil {
				// A key names one principal's request: another principal
				// sending the same key (and body) is not a retry, and must
				// not be told the first principal's write was theirs.
				if hash != in.RequestHash || actor != in.Actor {
					return ErrIdempotencyKeyReuse
				}
				w, err := getItem(ctx, tx, id)
				out = w
				return err
			}
			if !errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("workitems: create: idempotency lookup: %w", err)
			}
		}
		if in.ExternalKey != "" {
			w, err := scanItem(tx.QueryRow(ctx, `SELECT `+itemColumns+` FROM work_items
				WHERE tenant=$1 AND external_key=$2 AND state IN ('active','waiting') FOR UPDATE`, in.Tenant, in.ExternalKey))
			if err == nil {
				// Dedupe only onto an item this caller could open itself: the
				// same visibility, and not someone else's private item. An
				// external_key is guessable (an issue URL), so anything else
				// would read another principal's private work, or silently
				// hand a private request a tenant-visible item.
				if w.Visibility != in.Visibility || (w.Visibility == VisibilityPrivate && w.OwnerPrincipal != in.Actor) {
					return ErrExternalKeyInUse
				}
				out = w
				// The key now names this item, so a retry keeps returning it
				// even after it goes terminal.
				return rememberCreate(ctx, tx, in, w.ID, now)
			}
			if !errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("workitems: create: external key lookup: %w", err)
			}
		}

		w, err := scanItem(tx.QueryRow(ctx, `INSERT INTO work_items (`+itemColumns+`)
			VALUES ($1,$2,$3,$4,$5,$6,$7,'`+StateActive+`','','',1,$3,$8,$8,NULL,$9,$10,$11)
			RETURNING `+itemColumns,
			WorkItemIDPrefix+uuid.NewString(), in.Tenant, in.Actor, in.Visibility, in.OriginSurface,
			in.Title, in.ExternalKey, now, SchemaVersion, in.ActorPrincipalID, in.ActorClientID))
		if err != nil {
			return fmt.Errorf("workitems: create: %w", err)
		}
		if err := appendEvent(ctx, tx, w.ID, EventCreated, "", StateActive, in.Mutation, nil, now); err != nil {
			return err
		}
		out, created = w, true
		return rememberCreate(ctx, tx, in, w.ID, now)
	})
	if err != nil {
		return nil, false, err
	}
	return out, created, nil
}

func rememberCreate(ctx context.Context, tx pgx.Tx, in CreateInput, id string, at time.Time) error {
	if in.IdempotencyKey == "" {
		return nil
	}
	_, err := tx.Exec(ctx, `INSERT INTO work_item_create_requests
		(tenant, idempotency_key, request_hash, actor, work_item_id, created_at) VALUES ($1,$2,$3,$4,$5,$6)`,
		in.Tenant, in.IdempotencyKey, in.RequestHash, in.Actor, id, at)
	if err != nil {
		return fmt.Errorf("workitems: create: record idempotency key: %w", err)
	}
	return nil
}

func appendEvent(ctx context.Context, tx pgx.Tx, id, kind, from, to string, m Mutation, detail any, at time.Time) error {
	var raw []byte
	if detail != nil {
		b, err := json.Marshal(detail)
		if err != nil {
			return fmt.Errorf("workitems: event detail: %w", err)
		}
		raw = b
	}
	_, err := tx.Exec(ctx, `INSERT INTO work_item_events
		(work_item_id, seq, kind, from_state, to_state, actor_principal, acting_principal, surface, request_id, detail, created_at,
		 actor_principal_id, via_principal_id, via_execution_id, actor_client_id)
		VALUES ($1, (SELECT COALESCE(MAX(seq), 0) + 1 FROM work_item_events WHERE work_item_id=$1),
		        $2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		id, kind, from, to, m.Actor, m.ActingPrincipal, m.Surface, m.RequestID, raw, at, m.ActorPrincipalID, m.ViaPrincipalID, m.ViaExecutionID, m.ActorClientID)
	if err != nil {
		return fmt.Errorf("workitems: append event: %w", err)
	}
	return nil
}

// replayed looks up a per-item idempotency key. It returns the recorded
// result id and true on a replay of the same request, ErrIdempotencyKeyReuse
// when the key was used for something else, and false when the key is new.
func replayed(ctx context.Context, tx pgx.Tx, id, op string, m Mutation) (string, bool, error) {
	if m.IdempotencyKey == "" {
		return "", false, nil
	}
	var gotOp, hash, actor, result string
	err := tx.QueryRow(ctx, `SELECT operation, request_hash, actor, result_id FROM work_item_requests
		WHERE work_item_id=$1 AND idempotency_key=$2`, id, m.IdempotencyKey).Scan(&gotOp, &hash, &actor, &result)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("workitems: idempotency lookup: %w", err)
	}
	if gotOp != op || hash != m.RequestHash || actor != m.Actor {
		return "", false, ErrIdempotencyKeyReuse
	}
	return result, true, nil
}

func remember(ctx context.Context, tx pgx.Tx, id, op, result string, m Mutation, at time.Time) error {
	if m.IdempotencyKey == "" {
		return nil
	}
	_, err := tx.Exec(ctx, `INSERT INTO work_item_requests
		(work_item_id, idempotency_key, operation, request_hash, actor, result_id, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`, id, m.IdempotencyKey, op, m.RequestHash, m.Actor, result, at)
	if err != nil {
		return fmt.Errorf("workitems: record idempotency key: %w", err)
	}
	return nil
}

// Transition applies one lifecycle action. A replay of the same request
// returns the item as it is now.
func (s *Store) Transition(ctx context.Context, in TransitionInput) (*WorkItem, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	var out *WorkItem
	err := s.withTx(ctx, "workitem:"+in.WorkItemID, func(tx pgx.Tx) error {
		cur, err := getItem(ctx, tx, in.WorkItemID)
		if err != nil {
			return err
		}
		if _, ok, err := replayed(ctx, tx, cur.ID, opTransition, in.Mutation); err != nil || ok {
			out = cur
			return err
		}
		if cur.StateVersion != in.ExpectedStateVersion {
			return &ConflictError{Err: ErrVersionConflict, Current: cur}
		}
		to, err := Next(cur.State, in.Action)
		if err != nil {
			return &ConflictError{Err: err, Current: cur}
		}
		if in.Action == ActionSupersede {
			// The successor must exist in the same tenant; it may itself be
			// terminal. The contract only records the pointer, and a chain of
			// superseded items is a legitimate history.
			next, err := getItem(ctx, tx, in.SupersededBy)
			if errors.Is(err, ErrNotFound) || (err == nil && next.Tenant != cur.Tenant) {
				return invalid("superseded_by %s is not a work item in tenant %s", in.SupersededBy, cur.Tenant)
			}
			if err != nil {
				return err
			}
		}
		now := s.now()
		var completedAt *time.Time
		if IsTerminal(to) {
			completedAt = &now
		}
		// The version guard repeats the check above in SQL: it holds even
		// if a caller ever reaches this without the advisory lock.
		w, err := scanItem(tx.QueryRow(ctx, `UPDATE work_items SET state=$2, waiting_reason=$3,
				superseded_by=$4, state_version=state_version+1, updated_at=$5, completed_at=$6
			WHERE id=$1 AND state_version=$7 RETURNING `+itemColumns,
			cur.ID, to, in.WaitingReason, in.SupersededBy, now, completedAt, cur.StateVersion))
		if errors.Is(err, pgx.ErrNoRows) {
			return &ConflictError{Err: ErrVersionConflict, Current: cur}
		}
		if err != nil {
			return fmt.Errorf("workitems: transition: %w", err)
		}
		detail := map[string]string{"action": in.Action}
		if in.WaitingReason != "" {
			detail["waiting_reason"] = in.WaitingReason
		}
		if in.SupersededBy != "" {
			detail["superseded_by"] = in.SupersededBy
		}
		if err := appendEvent(ctx, tx, cur.ID, EventStateChanged, cur.State, to, in.Mutation, detail, now); err != nil {
			return err
		}
		if err := remember(ctx, tx, cur.ID, opTransition, "", in.Mutation, now); err != nil {
			return err
		}
		out = w
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Resume starts a new execution continuing a prior one. It refuses while an
// execution is still Pending or Running, and on a terminal item. A replay
// returns the execution the first request started.
func (s *Store) Resume(ctx context.Context, in ResumeInput) (*WorkItem, *Execution, bool, error) {
	if err := in.validate(); err != nil {
		return nil, nil, false, err
	}
	var item *WorkItem
	var exec *Execution
	created := false
	err := s.withTx(ctx, "workitem:"+in.WorkItemID, func(tx pgx.Tx) error {
		cur, err := getItem(ctx, tx, in.WorkItemID)
		if err != nil {
			return err
		}
		if result, ok, err := replayed(ctx, tx, cur.ID, opResume, in.Mutation); err != nil {
			return err
		} else if ok {
			item = cur
			exec, err = getExecution(ctx, tx, cur.ID, result)
			return err
		}
		now := s.now()
		if item, exec, err = s.resumeTx(ctx, tx, cur, in, AttachPathResume, now); err != nil {
			return err
		}
		if err := remember(ctx, tx, cur.ID, opResume, exec.ID, in.Mutation, now); err != nil {
			return err
		}
		created = true
		return nil
	})
	if err != nil {
		return nil, nil, false, err
	}
	return item, exec, created, nil
}

// resumeTx is Resume's decision and write, for a caller that holds the
// item's lock and has already handled idempotency: Resume itself, and the
// fulfilment of a resume execution request.
func (s *Store) resumeTx(ctx context.Context, tx pgx.Tx, cur *WorkItem, in ResumeInput, attachPath string, now time.Time) (*WorkItem, *Execution, error) {
	if cur.StateVersion != in.ExpectedStateVersion {
		return nil, nil, &ConflictError{Err: ErrVersionConflict, Current: cur}
	}
	if IsTerminal(cur.State) {
		return nil, nil, &ConflictError{Err: fmt.Errorf("%w: resume from %s", ErrInvalidTransition, cur.State), Current: cur}
	}
	execs, err := listExecutions(ctx, tx, cur.ID)
	if err != nil {
		return nil, nil, err
	}
	from := in.ResumedFromExecutionID
	for i := range execs {
		if !IsTerminalPhase(execs[i].Phase) {
			return nil, nil, &ConflictError{Err: ErrExecutionActive, Current: cur}
		}
	}
	if from == "" && len(execs) > 0 {
		from = execs[len(execs)-1].ID
	}
	// An active item starts its first run with AttachExecution; only a
	// waiting one may resume with nothing before it, since Resume is
	// the sole way out of waiting.
	if len(execs) == 0 && cur.State == StateActive {
		return nil, nil, invalid("%s has no execution to resume; attach the first one", cur.ID)
	}
	if from != "" && !containsExecution(execs, from) {
		return nil, nil, invalid("resumed_from_execution_id %s is not an execution of %s", from, cur.ID)
	}
	for i := range execs {
		if execs[i].Engine == in.Engine && execs[i].EngineRef == in.EngineRef {
			return nil, nil, invalid("%s %s is already execution %s of %s; a resume starts a new run",
				in.Engine, in.EngineRef, execs[i].ID, cur.ID)
		}
	}
	exec, err := s.insertExecution(ctx, tx, in.Mutation, cur.ID, in.Engine, in.EngineRef, PhasePending, from, len(execs)+1, attachPath, now)
	if err != nil {
		return nil, nil, err
	}
	to := cur.State
	if cur.State == StateWaiting {
		if to, err = Next(cur.State, ActionResume); err != nil {
			return nil, nil, &ConflictError{Err: err, Current: cur}
		}
	}
	item, err := scanItem(tx.QueryRow(ctx, `UPDATE work_items SET state=$2, waiting_reason='',
			state_version=state_version+1, updated_at=$3
		WHERE id=$1 AND state_version=$4 RETURNING `+itemColumns, cur.ID, to, now, cur.StateVersion))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, &ConflictError{Err: ErrVersionConflict, Current: cur}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("workitems: resume: %w", err)
	}
	detail := map[string]string{"execution_id": exec.ID}
	if from != "" {
		detail["resumed_from_execution_id"] = from
	}
	if err := appendEvent(ctx, tx, cur.ID, EventResumed, cur.State, to, in.Mutation, detail, now); err != nil {
		return nil, nil, err
	}
	return item, exec, nil
}

func containsExecution(execs []Execution, id string) bool {
	for i := range execs {
		if execs[i].ID == id {
			return true
		}
	}
	return false
}

func (s *Store) insertExecution(ctx context.Context, tx pgx.Tx, m Mutation, itemID, engine, ref, phase, from string, attempt int, attachPath string, now time.Time) (*Execution, error) {
	if engine == EngineTemporal {
		if err := s.guardSourceAttachment(ctx, tx, itemID, ref); err != nil {
			return nil, err
		}
	}
	var ended *time.Time
	if IsTerminalPhase(phase) {
		ended = &now
	}
	e, err := scanExecution(tx.QueryRow(ctx, `INSERT INTO work_item_executions (`+executionColumns+`)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING `+executionColumns,
		ExecutionIDPrefix+uuid.NewString(), itemID, engine, ref, attempt, from, phase, now, ended))
	if err != nil {
		return nil, fmt.Errorf("workitems: insert execution: %w", err)
	}
	// Same transaction: a failure here rolls the execution back too.
	if err := insertProvenance(ctx, tx, e, from, m, attachPath, now); err != nil {
		return nil, err
	}
	return e, nil
}

func getExecution(ctx context.Context, q querier, itemID, id string) (*Execution, error) {
	e, err := scanExecution(q.QueryRow(ctx, `SELECT `+executionColumns+` FROM work_item_executions
		WHERE work_item_id=$1 AND id=$2`, itemID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("workitems: execution %s of %s: %w", id, itemID, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("workitems: get execution: %w", err)
	}
	return e, nil
}

type rowsQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func listExecutions(ctx context.Context, q rowsQuerier, itemID string) ([]Execution, error) {
	rows, err := q.Query(ctx, `SELECT wie.id, wie.work_item_id, wie.engine, wie.engine_ref, wie.attempt,
			wie.resumed_from_execution_id, wie.phase, wie.started_at, wie.ended_at,
			COALESCE(xr.surface, ''), COALESCE(xr.requested_by, ''), COALESCE(xr.acting_principal, '')
		FROM work_item_executions wie
		LEFT JOIN work_item_execution_requests xr
			ON xr.work_item_id = wie.work_item_id AND xr.execution_id = wie.id AND xr.state = 'fulfilled'
		WHERE wie.work_item_id=$1 ORDER BY wie.attempt`, itemID)
	if err != nil {
		return nil, fmt.Errorf("workitems: list executions: %w", err)
	}
	defer rows.Close()
	out := []Execution{}
	for rows.Next() {
		var e Execution
		if err := rows.Scan(&e.ID, &e.WorkItemID, &e.Engine, &e.EngineRef, &e.Attempt,
			&e.ResumedFromExecutionID, &e.Phase, &e.StartedAt, &e.EndedAt,
			&e.Surface, &e.RequestedBy, &e.ActingPrincipal); err != nil {
			return nil, fmt.Errorf("workitems: list executions: %w", err)
		}
		e.StartedAt = e.StartedAt.UTC()
		if e.EndedAt != nil {
			t := e.EndedAt.UTC()
			e.EndedAt = &t
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Executions lists a work item's executions, oldest attempt first. No
// authorization: the caller checks tenant and visibility. An unknown id
// answers an empty list, not ErrNotFound, so the caller Gets the item first.
func (s *Store) Executions(ctx context.Context, itemID string) ([]Execution, error) {
	return listExecutions(ctx, s.pool, itemID)
}

// ExecutionCorrelation is a best-effort, read-only join of one execution's
// engine reference to its work item's tenant and external key, for a
// consumer outside this package that needs those facts without holding a
// foreign key to them (mctl-api#409, the evidence store's derived
// projection). It is correlation, never identity: docs/work-context-contract.md
// ("ID scheme") is explicit that cross-store relationships are joinable by
// value, never by a database FK, because the stores may live in different
// databases.
type ExecutionCorrelation struct {
	WorkItemID  string
	Engine      string
	EngineRef   string
	Tenant      string
	ExternalKey string
}

// ResolveExecution looks up an execution by its globally-unique id
// (work_item_executions.id is a primary key, so no work-item id is needed
// first) and joins it to its work item's tenant and external_key. Returns
// nil, nil when no such execution exists — an unresolvable reference is not
// an error at this layer, it is an honest absence a caller may store as
// such (design.md section 5 of mctl-api#409).
func (s *Store) ResolveExecution(ctx context.Context, executionID string) (*ExecutionCorrelation, error) {
	var c ExecutionCorrelation
	err := s.pool.QueryRow(ctx, `
		SELECT wie.work_item_id, wie.engine, wie.engine_ref, wi.tenant, wi.external_key
		FROM work_item_executions wie
		JOIN work_items wi ON wi.id = wie.work_item_id
		WHERE wie.id = $1`, executionID).Scan(&c.WorkItemID, &c.Engine, &c.EngineRef, &c.Tenant, &c.ExternalKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("workitems: resolve execution %s: %w", executionID, err)
	}
	return &c, nil
}

// ExecutionByID loads one execution by its globally-unique id, or
// ErrNotFound. No authorization: the caller checks who may use it.
func (s *Store) ExecutionByID(ctx context.Context, executionID string) (*Execution, error) {
	e, err := scanExecution(s.pool.QueryRow(ctx, `SELECT `+executionColumns+` FROM work_item_executions
		WHERE id=$1`, executionID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("workitems: execution %s: %w", executionID, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("workitems: get execution: %w", err)
	}
	return e, nil
}

// OpenExecutionsOfEngineRun lists the non-terminal executions of one engine
// run, across work items, oldest first: those whose engine_ref is run, or
// starts with run+"#" (the form mctl-agents gives a run dispatched from an
// execution request, "<workflow_id>#<request_id>"). The pair is unique only
// per work item, so a caller that needs exactly one must treat more than one
// as ambiguous rather than pick. An empty list is the store's "none open";
// any failed read is an error.
func (s *Store) OpenExecutionsOfEngineRun(ctx context.Context, engine, run string) ([]Execution, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+executionColumns+` FROM work_item_executions
		WHERE engine=$1 AND (engine_ref=$2 OR left(engine_ref, length($2) + 1) = $2 || '#')
		  AND phase IN `+openPhasesSQL+`
		ORDER BY started_at, id`, engine, run)
	if err != nil {
		return nil, fmt.Errorf("workitems: open executions of engine run: %w", err)
	}
	defer rows.Close()
	out := []Execution{}
	for rows.Next() {
		e, err := scanExecution(rows)
		if err != nil {
			return nil, fmt.Errorf("workitems: open executions of engine run: %w", err)
		}
		out = append(out, *e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("workitems: open executions of engine run: %w", err)
	}
	return out, nil
}

// AttachExecution correlates an engine run with a non-terminal work item,
// or records a later phase of one already attached under the same
// (engine, engine_ref). A finished execution's phase never changes.
func (s *Store) AttachExecution(ctx context.Context, in ExecutionInput) (*Execution, bool, error) {
	if err := in.validate(); err != nil {
		return nil, false, err
	}
	var out *Execution
	created := false
	err := s.withTx(ctx, "workitem:"+in.WorkItemID, func(tx pgx.Tx) error {
		cur, err := getItem(ctx, tx, in.WorkItemID)
		if err != nil {
			return err
		}
		if result, ok, err := replayed(ctx, tx, cur.ID, opExecution, in.Mutation); err != nil {
			return err
		} else if ok {
			out, err = getExecution(ctx, tx, cur.ID, result)
			return err
		}
		now := s.now()
		existing, err := scanExecution(tx.QueryRow(ctx, `SELECT `+executionColumns+` FROM work_item_executions
			WHERE work_item_id=$1 AND engine=$2 AND engine_ref=$3`, cur.ID, in.Engine, in.EngineRef))
		switch {
		case err == nil:
			if existing.Phase != in.Phase {
				if IsTerminalPhase(existing.Phase) {
					return &ConflictError{
						Err:     fmt.Errorf("%w: execution %s already ended %s", ErrInvalidTransition, existing.ID, existing.Phase),
						Current: cur,
					}
				}
				var ended *time.Time
				if IsTerminalPhase(in.Phase) {
					ended = &now
				}
				existing, err = scanExecution(tx.QueryRow(ctx, `UPDATE work_item_executions SET phase=$2, ended_at=$3
					WHERE id=$1 RETURNING `+executionColumns, existing.ID, in.Phase, ended))
				if err != nil {
					return fmt.Errorf("workitems: update execution: %w", err)
				}
			}
			out = existing
		case errors.Is(err, pgx.ErrNoRows):
			if out, err = s.attachNewTx(ctx, tx, cur, in, AttachPathAttach, now); err != nil {
				return err
			}
			created = true
		default:
			return fmt.Errorf("workitems: find execution: %w", err)
		}
		return remember(ctx, tx, cur.ID, opExecution, out.ID, in.Mutation, now)
	})
	if err != nil {
		return nil, false, err
	}
	return out, created, nil
}

// attachNewTx attaches an engine run not yet correlated with cur, for a
// caller that holds the item's lock: AttachExecution, and the fulfilment of
// a start execution request.
func (s *Store) attachNewTx(ctx context.Context, tx pgx.Tx, cur *WorkItem, in ExecutionInput, attachPath string, now time.Time) (*Execution, error) {
	if IsTerminal(cur.State) {
		return nil, &ConflictError{Err: fmt.Errorf("%w: attach to %s", ErrInvalidTransition, cur.State), Current: cur}
	}
	execs, err := listExecutions(ctx, tx, cur.ID)
	if err != nil {
		return nil, err
	}
	if !IsTerminalPhase(in.Phase) {
		for i := range execs {
			if !IsTerminalPhase(execs[i].Phase) {
				return nil, &ConflictError{Err: ErrExecutionActive, Current: cur}
			}
		}
	}
	out, err := s.insertExecution(ctx, tx, in.Mutation, cur.ID, in.Engine, in.EngineRef, in.Phase, "", len(execs)+1, attachPath, now)
	if err != nil {
		return nil, err
	}
	detail := map[string]string{"execution_id": out.ID, "engine": in.Engine, "engine_ref": in.EngineRef}
	if err := appendEvent(ctx, tx, cur.ID, EventExecutionAttached, "", "", in.Mutation, detail, now); err != nil {
		return nil, err
	}
	return out, nil
}

// AppendIntent records a bounded intent on a non-terminal work item.
func (s *Store) AppendIntent(ctx context.Context, in IntentInput) (*Intent, bool, error) {
	if err := in.validate(); err != nil {
		return nil, false, err
	}
	var out *Intent
	created := false
	err := s.withTx(ctx, "workitem:"+in.WorkItemID, func(tx pgx.Tx) error {
		cur, err := getItem(ctx, tx, in.WorkItemID)
		if err != nil {
			return err
		}
		if result, ok, err := replayed(ctx, tx, cur.ID, opIntent, in.Mutation); err != nil {
			return err
		} else if ok {
			out, err = getIntent(ctx, tx, cur.ID, result)
			return err
		}
		if IsTerminal(cur.State) {
			return &ConflictError{Err: fmt.Errorf("%w: intent on %s", ErrInvalidTransition, cur.State), Current: cur}
		}
		now := s.now()
		var params []byte
		if len(in.Params) > 0 {
			params = in.Params
		}
		var intent Intent
		var text *string
		err = tx.QueryRow(ctx, `INSERT INTO work_item_intents
			(work_item_id, actor_principal, surface, text, params, created_at, actor_principal_id, actor_client_id)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
			RETURNING id, work_item_id, actor_principal, surface, text, params, created_at, actor_client_id`,
			cur.ID, in.Actor, in.Surface, in.Text, params, now, in.ActorPrincipalID, in.ActorClientID).Scan(
			&intent.ID, &intent.WorkItemID, &intent.ActorPrincipal, &intent.Surface, &text, &intent.Params, &intent.CreatedAt, &intent.ActorClientID)
		if err != nil {
			return fmt.Errorf("workitems: append intent: %w", err)
		}
		if text != nil {
			intent.Text = *text
		}
		intent.CreatedAt = intent.CreatedAt.UTC()
		// The event names the intent; it never copies the text.
		if err := appendEvent(ctx, tx, cur.ID, EventIntentAppended, "", "", in.Mutation,
			map[string]int64{"intent_id": intent.ID}, now); err != nil {
			return err
		}
		if err := remember(ctx, tx, cur.ID, opIntent, fmt.Sprint(intent.ID), in.Mutation, now); err != nil {
			return err
		}
		out, created = &intent, true
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return out, created, nil
}

func getIntent(ctx context.Context, q querier, itemID, id string) (*Intent, error) {
	var intent Intent
	var text *string
	err := q.QueryRow(ctx, `SELECT id, work_item_id, actor_principal, surface, text, params, created_at, actor_client_id
		FROM work_item_intents WHERE work_item_id=$1 AND id::text=$2`, itemID, id).Scan(
		&intent.ID, &intent.WorkItemID, &intent.ActorPrincipal, &intent.Surface, &text, &intent.Params, &intent.CreatedAt, &intent.ActorClientID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("workitems: intent %s of %s: %w", id, itemID, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("workitems: get intent: %w", err)
	}
	if text != nil {
		intent.Text = *text
	}
	intent.CreatedAt = intent.CreatedAt.UTC()
	return &intent, nil
}

// IntentPage is a bounded page of intents, oldest first. Truncated is part
// of the answer: a clipped page must never read as a complete one.
type IntentPage struct {
	Intents   []Intent `json:"intents"`
	Truncated bool     `json:"truncated"`
	Limit     int      `json:"limit"`
}

// Intents returns a page of the item's intents with id > afterID, ascending.
// No authorization: the caller checks visibility, as Events does. An
// unknown item id answers an empty page, not ErrNotFound, so the caller
// Gets the item first.
func (s *Store) Intents(ctx context.Context, itemID string, afterID int64, limit int) (*IntentPage, error) {
	if limit <= 0 {
		limit = DefaultIntentPageLimit
	}
	if limit > MaxIntentPageLimit {
		limit = MaxIntentPageLimit
	}
	rows, err := s.pool.Query(ctx, `SELECT id, work_item_id, actor_principal, surface, text, params, created_at, actor_client_id
		FROM work_item_intents WHERE work_item_id=$1 AND id > $2 ORDER BY id LIMIT $3`, itemID, afterID, limit+1)
	if err != nil {
		return nil, fmt.Errorf("workitems: intents: %w", err)
	}
	defer rows.Close()
	out := []Intent{}
	for rows.Next() {
		var intent Intent
		var text *string
		if err := rows.Scan(&intent.ID, &intent.WorkItemID, &intent.ActorPrincipal, &intent.Surface,
			&text, &intent.Params, &intent.CreatedAt, &intent.ActorClientID); err != nil {
			return nil, fmt.Errorf("workitems: intents: %w", err)
		}
		if text != nil {
			intent.Text = *text
		} else {
			intent.TextRedacted = true
		}
		intent.CreatedAt = intent.CreatedAt.UTC()
		out = append(out, intent)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("workitems: intents: %w", err)
	}
	page := &IntentPage{Intents: out, Limit: limit}
	if len(page.Intents) > limit {
		page.Intents = page.Intents[:limit]
		page.Truncated = true
	}
	return page, nil
}

// Intent returns one intent of itemID. An id of another item, or no id at
// all, is ErrIntentNotFound -- never ErrNotFound, which means the work item.
func (s *Store) Intent(ctx context.Context, itemID, id string) (*Intent, error) {
	var intent Intent
	var text *string
	err := s.pool.QueryRow(ctx, `SELECT id, work_item_id, actor_principal, surface, text, params, created_at, actor_client_id
		FROM work_item_intents WHERE work_item_id=$1 AND id::text=$2`, itemID, id).Scan(
		&intent.ID, &intent.WorkItemID, &intent.ActorPrincipal, &intent.Surface, &text, &intent.Params, &intent.CreatedAt, &intent.ActorClientID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("workitems: intent %s of %s: %w", id, itemID, ErrIntentNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("workitems: get intent: %w", err)
	}
	if text != nil {
		intent.Text = *text
	} else {
		intent.TextRedacted = true
	}
	intent.CreatedAt = intent.CreatedAt.UTC()
	return &intent, nil
}

// LinkSurface correlates a surface-native conversation with a work item, or
// refreshes last_seen_at on an existing correlation. The upsert on
// (item, surface, external_id) is its idempotency: an Idempotency-Key adds
// nothing here and is not recorded.
func (s *Store) LinkSurface(ctx context.Context, in SurfaceRefInput) (*SurfaceRef, bool, error) {
	if err := in.validate(); err != nil {
		return nil, false, err
	}
	var out SurfaceRef
	created := false
	err := s.withTx(ctx, "workitem:"+in.WorkItemID, func(tx pgx.Tx) error {
		cur, err := getItem(ctx, tx, in.WorkItemID)
		if err != nil {
			return err
		}
		now := s.now()
		var inserted bool
		err = tx.QueryRow(ctx, `INSERT INTO work_item_surface_refs
			(work_item_id, surface, external_id, actor_external_id, first_seen_at, last_seen_at)
			VALUES ($1,$2,$3,$4,$5,$5)
			ON CONFLICT (work_item_id, surface, external_id) DO UPDATE SET
			    last_seen_at=EXCLUDED.last_seen_at,
			    actor_external_id=CASE WHEN EXCLUDED.actor_external_id <> '' THEN EXCLUDED.actor_external_id
			                           ELSE work_item_surface_refs.actor_external_id END
			RETURNING work_item_id, surface, external_id, actor_external_id, first_seen_at, last_seen_at, (xmax = 0)`,
			cur.ID, in.Surface, in.ExternalID, in.ActorExternalID, now).Scan(
			&out.WorkItemID, &out.Surface, &out.ExternalID, &out.ActorExternalID, &out.FirstSeenAt, &out.LastSeenAt, &inserted)
		if err != nil {
			return fmt.Errorf("workitems: link surface: %w", err)
		}
		out.FirstSeenAt, out.LastSeenAt = out.FirstSeenAt.UTC(), out.LastSeenAt.UTC()
		if inserted {
			// Correlation metadata only: the event names the surface, never
			// the external ids (contract "Retention and privacy").
			if err := appendEvent(ctx, tx, cur.ID, EventSurfaceLinked, "", "", in.Mutation, nil, now); err != nil {
				return err
			}
			created = true
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return &out, created, nil
}

// Events returns a work item's lifecycle history in order. No
// authorization: the caller checks tenant and visibility. An unknown id
// answers an empty list, not ErrNotFound, so the caller Gets the item first.
func (s *Store) Events(ctx context.Context, itemID string) ([]Event, error) {
	rows, err := s.pool.Query(ctx, `SELECT work_item_id, seq, kind, from_state, to_state, actor_principal,
			acting_principal, surface, request_id, detail, created_at, actor_client_id
		FROM work_item_events WHERE work_item_id=$1 ORDER BY seq`, itemID)
	if err != nil {
		return nil, fmt.Errorf("workitems: events: %w", err)
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var e Event
		if err := rows.Scan(&e.WorkItemID, &e.Seq, &e.Kind, &e.FromState, &e.ToState, &e.ActorPrincipal,
			&e.ActingPrincipal, &e.Surface, &e.RequestID, &e.Detail, &e.CreatedAt, &e.ActorClientID); err != nil {
			return nil, fmt.Errorf("workitems: events: %w", err)
		}
		e.CreatedAt = e.CreatedAt.UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

// List returns work items matching f, most recently updated first.
func (s *Store) List(ctx context.Context, f ListFilter) ([]WorkItem, error) {
	state := f.State
	if state == "" {
		state = FilterOpen
	}
	if state != FilterOpen && !validState(state) {
		return nil, invalid("unknown state filter %q", state)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = defaultListLimit
	}
	if limit > maxListLimit {
		limit = maxListLimit
	}
	query := `SELECT ` + itemColumns + ` FROM work_items WHERE TRUE`
	args := []any{}
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	// Fail closed: a filter that names no tenant and does not ask for all
	// of them matches nothing. AllTenants only lifts that requirement; named
	// Tenants still narrow.
	if len(f.Tenants) > 0 {
		query += ` AND tenant = ANY(` + arg(f.Tenants) + `)`
	} else if !f.AllTenants {
		return []WorkItem{}, nil
	}
	if state == FilterOpen {
		query += ` AND state IN ('active','waiting')`
	} else {
		query += ` AND state = ` + arg(state)
	}
	if f.Owner != "" {
		query += ` AND owner_principal = ` + arg(f.Owner)
	}
	if f.Viewer != "" {
		query += ` AND (visibility = 'tenant' OR owner_principal = ` + arg(f.Viewer) + `)`
	}
	query += ` ORDER BY updated_at DESC, id LIMIT ` + arg(limit)
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("workitems: list: %w", err)
	}
	defer rows.Close()
	out := []WorkItem{}
	for rows.Next() {
		w, err := scanItem(rows)
		if err != nil {
			return nil, fmt.Errorf("workitems: list: %w", err)
		}
		out = append(out, *w)
	}
	return out, rows.Err()
}
