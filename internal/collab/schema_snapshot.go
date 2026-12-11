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

// schemaSnapshot is the schema of published snapshots (mctl-api#1231), applied
// only to a store built WithSnapshots. Once on main it is append-only (see
// featureDDL).
//
// A stage and the snapshot it becomes are one collab_snapshots row, which stays
// as a tombstone for ever: it holds no path and no content. Paths and content
// live in collab_snapshot_documents only, whose rows are inserted once, never
// updated, and deleted when their snapshot ends. ended_at is set when a row
// reaches a terminal state or the purge removes its content.
const schemaSnapshot = `
CREATE TABLE IF NOT EXISTS collab_snapshots (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES collab_projects(id),
  created_by TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('staged','published','superseded','unshared','discarded')),
  version BIGINT CHECK (version >= 1),
  base_version BIGINT NOT NULL CHECK (base_version >= 0),
  salt TEXT NOT NULL,
  manifest_digest TEXT NOT NULL,
  request_digest TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  audience JSONB NOT NULL,
  retain_days INTEGER NOT NULL CHECK (retain_days BETWEEN 1 AND 30),
  document_count INTEGER NOT NULL CHECK (document_count >= 1),
  total_bytes BIGINT NOT NULL CHECK (total_bytes >= 1),
  created_at TIMESTAMPTZ NOT NULL,
  stage_expires_at TIMESTAMPTZ NOT NULL,
  published_at TIMESTAMPTZ, retain_until TIMESTAMPTZ, ended_at TIMESTAMPTZ,
  CONSTRAINT collab_snapshots_idempotency_key UNIQUE (created_by, idempotency_key),
  CONSTRAINT collab_snapshots_project_version UNIQUE (project_id, version),
  CONSTRAINT collab_snapshots_version_when_published CHECK (
    (state IN ('staged','discarded') AND version IS NULL AND published_at IS NULL AND retain_until IS NULL)
    OR (state IN ('published','superseded','unshared') AND version IS NOT NULL AND published_at IS NOT NULL AND retain_until IS NOT NULL)));
CREATE UNIQUE INDEX IF NOT EXISTS collab_snapshots_one_published ON collab_snapshots (project_id)
  WHERE state = 'published';
CREATE INDEX IF NOT EXISTS collab_snapshots_project_created ON collab_snapshots (project_id, created_at);

CREATE TABLE IF NOT EXISTS collab_snapshot_documents (
  snapshot_id TEXT NOT NULL REFERENCES collab_snapshots(id),
  source_id TEXT NOT NULL,
  path TEXT NOT NULL,
  section TEXT NOT NULL,
  revision TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('original','excerpt','summary')),
  classification TEXT NOT NULL CHECK (classification IN ('public','internal')),
  size INTEGER NOT NULL CHECK (size >= 1),
  lines INTEGER NOT NULL CHECK (lines >= 1),
  content_sha256 TEXT NOT NULL,
  content BYTEA NOT NULL,
  PRIMARY KEY (snapshot_id, source_id));

CREATE INDEX IF NOT EXISTS collab_snapshots_live_stages ON collab_snapshots (project_id, stage_expires_at)
  WHERE state = 'staged' AND ended_at IS NULL;
CREATE INDEX IF NOT EXISTS collab_memberships_active_principal ON collab_memberships (principal_id)
  WHERE state = 'active';
`
