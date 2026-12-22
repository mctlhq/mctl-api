-- Optional S2 migration, applied separately by the migration owner. No destructive down migration.
BEGIN;
SELECT pg_advisory_xact_lock(hashtext('source-admission'));
CREATE TABLE IF NOT EXISTS source_public_routes (
 workflow text NOT NULL,
 item_id text NOT NULL,
 reserved_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(workflow,item_id)
);
CREATE TABLE IF NOT EXISTS source_bindings (
 id text PRIMARY KEY CHECK (id ~ '^sb_[0-9a-f]{16}$'),
 issue_url text NOT NULL,
 issue_repo_id bigint NOT NULL,
 issue_number bigint NOT NULL,
 item_id text UNIQUE NOT NULL,
 record jsonb NOT NULL,
 seal text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(issue_repo_id,issue_number)
);
CREATE UNIQUE INDEX IF NOT EXISTS source_issue_key ON source_bindings(lower(issue_url));
-- A claim survives an ambiguous create, process restart and Workflow GC.
CREATE TABLE IF NOT EXISTS source_submissions (
 execution_id text NOT NULL,
 scope text NOT NULL CHECK(scope IN ('investigate','implement')),
 binding_id text NOT NULL REFERENCES source_bindings(id),
 temporal_namespace text NOT NULL CHECK (temporal_namespace<>''),
 first_run uuid NOT NULL,
 reserved_run uuid NOT NULL,
 CHECK (scope <> 'investigate' OR reserved_run=first_run),
 workflow text UNIQUE NOT NULL CHECK (workflow ~ ('^mctl-agents-private-'||scope||'-[a-f0-9]{8}$')),
 claimed_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(execution_id,scope),
 UNIQUE(binding_id,scope)
);
-- A pre-release claim has no proof of the run used for dispatch.
-- Do not infer it from the current head or backfill any old rows.
DO $$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_attribute
  WHERE attrelid='source_submissions'::regclass AND attname='reserved_run'
  AND atttypid='uuid'::regtype AND attnotnull AND NOT attisdropped) THEN
  RAISE EXCEPTION 'unverified source submission schema';
 END IF;
END $$;
-- The admission survives token expiry and pod deletion. No bearer material.
CREATE TABLE IF NOT EXISTS source_jobs (
 execution_id text NOT NULL,
 scope text NOT NULL CHECK(scope IN ('investigate','implement')),
 item_id text NOT NULL,
 workflow_uid uuid UNIQUE NOT NULL,
 pod_uid uuid UNIQUE NOT NULL,
 admitted_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(execution_id,scope),
 UNIQUE(execution_id,scope,item_id,workflow_uid,pod_uid),
 FOREIGN KEY(execution_id,scope) REFERENCES source_submissions(execution_id,scope)
);
CREATE TABLE IF NOT EXISTS source_job_tokens (
 token_id text PRIMARY KEY,
 execution_id text NOT NULL,
 scope text NOT NULL,
 item_id text NOT NULL,
 workflow_uid uuid NOT NULL,
 pod_uid uuid NOT NULL,
 FOREIGN KEY(execution_id,scope,item_id,workflow_uid,pod_uid)
 REFERENCES source_jobs(execution_id,scope,item_id,workflow_uid,pod_uid)
);
-- One chain per execution. A NULL run is a terminal revocation.
CREATE TABLE IF NOT EXISTS source_run_grants (
 execution_id text NOT NULL,
 root_scope text NOT NULL DEFAULT 'investigate' CHECK(root_scope='investigate'),
 revision integer NOT NULL CHECK(revision BETWEEN 1 AND 18),
 run_id uuid,
 previous_run uuid,
 workflow_type text NOT NULL CHECK(workflow_type<>''),
 task_queue text NOT NULL CHECK(task_queue<>''),
 recorded_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(execution_id,revision),
 UNIQUE(execution_id,run_id),
 UNIQUE(execution_id,previous_run),
 FOREIGN KEY(execution_id,root_scope) REFERENCES source_submissions(execution_id,scope),
 FOREIGN KEY(execution_id,previous_run) REFERENCES source_run_grants(execution_id,run_id),
 CHECK ((revision=1 AND previous_run IS NULL AND run_id IS NOT NULL)
     OR (revision>1 AND previous_run IS NOT NULL)),
 CHECK (revision<=17 OR run_id IS NULL)
);
CREATE TABLE IF NOT EXISTS source_token_grants (
 token_id text PRIMARY KEY REFERENCES source_job_tokens(token_id),
 execution_id text NOT NULL,
 run_id uuid NOT NULL,
 FOREIGN KEY(execution_id,run_id) REFERENCES source_run_grants(execution_id,run_id)
);
CREATE TABLE IF NOT EXISTS source_revocations (
 binding_id text PRIMARY KEY REFERENCES source_bindings(id),
 revoked_by text NOT NULL,
 revoked_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS source_proposals (
 binding_id text NOT NULL REFERENCES source_bindings(id),
 version bigint NOT NULL CHECK(version>0),
 execution_id text NOT NULL,
 digest text NOT NULL,
 files jsonb NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(binding_id,version)
);
CREATE TABLE IF NOT EXISTS source_dispositions (
 binding_id text NOT NULL,
 version bigint NOT NULL,
 approval_id text UNIQUE NOT NULL,
 status text NOT NULL CHECK(status IN ('accepted','rejected')),
 decided_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(binding_id,version),
 FOREIGN KEY(binding_id,version) REFERENCES source_proposals(binding_id,version)
);
CREATE TABLE IF NOT EXISTS source_archives (
 binding_id text NOT NULL, version bigint NOT NULL,
 archived_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(binding_id,version),
 FOREIGN KEY(binding_id,version) REFERENCES source_proposals(binding_id,version)
);
CREATE OR REPLACE FUNCTION source_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 RAISE EXCEPTION 'source history is immutable';
END $$;
DO $$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY['source_run_grants','source_token_grants','source_submissions','source_jobs','source_job_tokens','source_public_routes','source_bindings','source_revocations','source_proposals','source_dispositions','source_archives'] LOOP
  EXECUTE format('REVOKE ALL ON TABLE %I FROM PUBLIC',t);
  EXECUTE format('CREATE OR REPLACE TRIGGER immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON %I FOR EACH STATEMENT EXECUTE FUNCTION source_append_only()',t);
 END LOOP;
END $$;
COMMIT;
