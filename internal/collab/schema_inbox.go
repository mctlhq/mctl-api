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

// schemaInbox is the schema of the question inbox (mctl-api#1232), applied only
// to a store built WithInbox. Once on main it is append-only (see featureDDL):
// later changes are idempotent ALTER TABLE ... ADD COLUMN IF NOT EXISTS or
// CREATE INDEX IF NOT EXISTS statements.
//
// question and the reply_* columns, reply_approved_at aside, are the content of
// a request: they are set to NULL when it is deleted. The rest of a row stays
// as its record, so that quotas and idempotency keys keep counting.
const schemaInbox = `
CREATE TABLE IF NOT EXISTS collab_requests (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES collab_projects(id),
  sender_principal TEXT NOT NULL,
  recipient_principal TEXT NOT NULL CHECK (recipient_principal <> sender_principal),
  state TEXT NOT NULL CHECK (state IN ('pending','claimed','running','awaiting_approval',
    'completed','refused','cancelled','authority_lost')),
  reason TEXT CHECK (reason IN ('declined','out_of_scope','unavailable')),
  snapshot_id TEXT NOT NULL,
  snapshot_version BIGINT NOT NULL,
  manifest_digest TEXT NOT NULL,
  ask_grant_id TEXT NOT NULL,
  query_grant_id TEXT NOT NULL,
  authority_revision BIGINT NOT NULL,
  hop INTEGER NOT NULL CHECK (hop BETWEEN 1 AND 2),
  claim_fence BIGINT NOT NULL DEFAULT 0 CHECK (claim_fence >= 0),
  claim_key TEXT,
  lease_expires_at TIMESTAMPTZ,
  deadline TIMESTAMPTZ NOT NULL,
  question TEXT,
  reply_outcome TEXT CHECK (reply_outcome IN ('answered','insufficient_evidence')),
  reply_text TEXT,
  reply_citations JSONB,
  reply_digest TEXT,
  reply_approved_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL,
  recipient_listed_at TIMESTAMPTZ,
  claimed_at TIMESTAMPTZ,
  started_at TIMESTAMPTZ,
  ended_at TIMESTAMPTZ,
  idempotency_key TEXT NOT NULL,
  request_digest TEXT NOT NULL,
  UNIQUE (sender_principal, idempotency_key));
CREATE INDEX IF NOT EXISTS collab_requests_sender ON collab_requests (project_id, sender_principal, created_at);
CREATE INDEX IF NOT EXISTS collab_requests_open_project ON collab_requests (project_id)
  WHERE state IN ('pending','claimed','running','awaiting_approval');
CREATE INDEX IF NOT EXISTS collab_requests_open_recipient ON collab_requests (recipient_principal)
  WHERE state IN ('pending','claimed','running','awaiting_approval');
CREATE INDEX IF NOT EXISTS collab_requests_open_sender ON collab_requests (sender_principal)
  WHERE state IN ('pending','claimed','running','awaiting_approval');
CREATE INDEX IF NOT EXISTS collab_requests_pinned ON collab_requests (project_id, snapshot_id)
  WHERE state IN ('pending','claimed','running','awaiting_approval','completed');
CREATE INDEX IF NOT EXISTS collab_requests_content ON collab_requests (project_id, id)
  WHERE question IS NOT NULL OR reply_outcome IS NOT NULL OR reply_text IS NOT NULL
    OR reply_citations IS NOT NULL OR reply_digest IS NOT NULL;
`
