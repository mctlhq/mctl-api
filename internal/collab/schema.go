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
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const schema = `
CREATE TABLE IF NOT EXISTS collab_projects (
  id TEXT PRIMARY KEY,
  owner_principal TEXT NOT NULL,
  owner_tenant TEXT NOT NULL,
  title TEXT NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
  authority_revision BIGINT NOT NULL DEFAULT 1 CHECK (authority_revision >= 1),
  created_at TIMESTAMPTZ NOT NULL,
  archived_at TIMESTAMPTZ);
CREATE INDEX IF NOT EXISTS collab_projects_owner ON collab_projects (owner_principal) WHERE archived_at IS NULL;

CREATE TABLE IF NOT EXISTS collab_invitations (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES collab_projects(id),
  inviter_principal TEXT NOT NULL,
  recipient_principal TEXT NOT NULL CHECK (recipient_principal <> inviter_principal),
  state TEXT NOT NULL CHECK (state IN ('pending_owner','pending_recipient','accepted','declined','revoked')),
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  decided_at TIMESTAMPTZ, accepted_at TIMESTAMPTZ,
  idempotency_key TEXT NOT NULL,
  UNIQUE (inviter_principal, idempotency_key));
CREATE INDEX IF NOT EXISTS collab_invitations_project_pending ON collab_invitations (project_id)
  WHERE state IN ('pending_owner','pending_recipient');

CREATE TABLE IF NOT EXISTS collab_memberships (
  project_id TEXT NOT NULL REFERENCES collab_projects(id),
  principal_id TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('active','removed')),
  invitation_id TEXT NOT NULL REFERENCES collab_invitations(id),
  created_at TIMESTAMPTZ NOT NULL, removed_at TIMESTAMPTZ,
  PRIMARY KEY (project_id, principal_id));

CREATE TABLE IF NOT EXISTS collab_grants (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES collab_projects(id),
  grantee_principal TEXT NOT NULL,
  operation TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('pending_owner','active','revoked')),
  expires_at TIMESTAMPTZ NOT NULL,
  granted_by TEXT NOT NULL,
  activated_revision BIGINT,
  idempotency_key TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL, activated_at TIMESTAMPTZ, revoked_at TIMESTAMPTZ,
  UNIQUE (granted_by, idempotency_key));
CREATE UNIQUE INDEX IF NOT EXISTS collab_grants_one_live ON collab_grants (project_id, grantee_principal, operation)
  WHERE state IN ('pending_owner','active');

CREATE TABLE IF NOT EXISTS collab_events (
  project_id TEXT NOT NULL REFERENCES collab_projects(id),
  seq BIGINT NOT NULL,
  kind TEXT NOT NULL,
  actor_principal TEXT NOT NULL,
  owner_principal TEXT NOT NULL,
  recipient_principal TEXT,
  revision_after BIGINT NOT NULL,
  detail JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (project_id, seq));
`

// Feature names used in schema errors.
const (
	featureSnapshots = "snapshots"
	featureInbox     = "inbox"
)

// featureDDL is the schema of one optional feature. Once such a constant has
// merged to main it is append-only: later changes are idempotent ALTER TABLE
// ... ADD COLUMN IF NOT EXISTS or CREATE INDEX IF NOT EXISTS statements, safe
// beside a replica running the previous image.
type featureDDL struct{ name, ddl string }

// createSchema applies the schema of a store. The base tables and those of the
// features are one transaction, except the inbox: it rests on the others and
// nothing of them rests on it, so it is applied afterwards in a transaction of
// its own, under a lock of its own, and its failure is returned as inbox, beside
// a store that serves everything else. Nothing builds such a store again, so the
// step is retried while the budget lasts. It leaves a quarter of what is left of
// ctx, a second at most, so that a step that hangs, on a lock of its table for
// one, does not take the whole of it.
func createSchema(ctx context.Context, pool *pgxpool.Pool, features []featureDDL) (inbox, err error) {
	var core, optional []featureDDL
	for _, f := range features {
		if f.name == featureInbox {
			optional = append(optional, f)
			continue
		}
		core = append(core, f)
	}
	if err := ensureSchema(ctx, pool, core...); err != nil {
		return nil, err
	}
	if len(optional) == 0 {
		return nil, nil
	}
	if end, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		left := time.Until(end)
		ctx, cancel = context.WithTimeout(ctx, left-min(left/4, time.Second))
		defer cancel()
	}
	delay := inboxSchemaDelay
	for attempt := 1; ; attempt++ {
		// Only the inbox DDL, and not under the lock of ensureSchema: a step
		// that waits for a lock of its table must not hold up the boot of
		// another replica, or of one running an earlier image. Of the older
		// tables it can only lock collab_projects, when it creates its own, and
		// it holds nothing of them while it waits. A conflict with other DDL is
		// retried like any other error.
		err := applySchema(ctx, pool, inboxSchemaLock, "", optional...)
		if err == nil || attempt == inboxSchemaAttempts {
			return err, nil
		}
		select {
		case <-ctx.Done():
			return err, nil
		case <-time.After(delay):
		}
		delay *= 2
	}
}

// The retries of the inbox schema step: a lock wait is one long attempt, an
// error that returns at once, a deadlock victim for one, is tried again.
const (
	inboxSchemaAttempts = 5
	inboxSchemaDelay    = 200 * time.Millisecond
)

// The schema advisory locks, by the name that is hashed. Earlier images take the
// first one only.
const (
	schemaLock      = "collab-schema"
	inboxSchemaLock = "collab-schema-inbox"
)

// ensureSchema creates the base tables and the tables of the selected features
// in one transaction under a schema advisory lock so replicas starting
// together do not race the DDL.
func ensureSchema(ctx context.Context, pool *pgxpool.Pool, features ...featureDDL) error {
	return applySchema(ctx, pool, schemaLock, schema, features...)
}

// applySchema runs base, unless empty, and the DDL of the features in one
// transaction under the advisory lock named lock.
func applySchema(ctx context.Context, pool *pgxpool.Pool, lock, base string, features ...featureDDL) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("collab: begin schema: %w", err)
	}
	defer rollback(ctx, tx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, lock); err != nil {
		return fmt.Errorf("collab: schema lock: %w", err)
	}
	if base != "" {
		if _, err := tx.Exec(ctx, base); err != nil {
			return fmt.Errorf("collab: create schema: %w", err)
		}
	}
	for _, f := range features {
		if f.ddl == "" {
			continue
		}
		if _, err := tx.Exec(ctx, f.ddl); err != nil {
			return fmt.Errorf("collab: create %s schema: %w", f.name, err)
		}
	}
	if err := commit(ctx, tx); err != nil {
		return fmt.Errorf("collab: commit schema: %w", err)
	}
	return nil
}
