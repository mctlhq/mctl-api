# Source binding and private proposal storage

Implementation for [mctl-agents #1174](https://github.com/mctlhq/mctl-agents/issues/1174), D2 and S2. The source host registry is closed. The API stores content in PostgreSQL alongside work-item grants. The default configuration mounts no new routes. No new MCP tools, Argo jobs or automatic migrations are included.

## Private job admission

S3 requires source_submissions, source_jobs, source_job_tokens,
source_run_grants and source_token_grants in the
optional migration. Apply the additive SQL to a clean or S2-only database before any private exchange.
The draft S3 submission table requires a non-null UUID reserved_run.
An earlier draft lacks proof of the dispatch run and fails the migration.
Never infer this field from the latest grant or backfill historical claims.
The public route checks still recognize a six-table S2 deployment.
Disable private routes during upgrades. Never enable a mixed set of API
versions for private work. Existing manually minted tokens cannot access
private sources, even if listed in run_ids.

The private exchange requires the schema flag, mounted source policy and
explicit inclusion of mctl-agents-private-runner in the exchange service
account allowlist. Keep the existing public account configured for public
jobs. Only mctl-agents-private-investigate and mctl-agents-private-implement
are paired with the private account. Both require an execution. No template,
service account, policy or cluster role is deployed by this change.

### Claim the submission before creating a Workflow

Use LaunchSource only from a trusted controller. This draft registers no
caller, public route, credentials or cluster client. The optional `launch`
field on a mounted source entry grants a single operation on its sealed
binding. Keep the policy out of request bodies and workflow inputs. Leave
the field absent to deny new launches and transitions. Existing job and
token access is controlled separately. Revoke the chain to stop access.

For dispatch, pin `action` to `dispatch`, the binding and execution IDs,
the role, the namespace and both run IDs. The type and queue must be the
ones authorized for this private workflow. A synthetic policy fragment
inside one source entry follows.

```yaml
launch:
  action: dispatch
  binding_id: sb_0123456789abcdef
  execution_id: we_fixture_shared
  scope: investigate
  namespace: fixture
  first_run: 11111111-1111-4111-8111-111111111111
  current_run: 11111111-1111-4111-8111-111111111111
  workflow_type: PrivateFixture
  task_queue: fixture-private
```

The caller supplies the expected permit and item. The launcher compares
the complete permit and derives the source and workflow from the mounted
entry. Require a canonical execution with engine reference
`<workflow>#run_<first_run>`. Bare workflow and dispatch-request references
cannot identify a run. The Temporal client checks its own namespace and
describes the latest execution with an empty run selector. It must be
running and match the pinned workflow, first and current run, type and
queue. Use an independently secured Temporal connection. The local probe
uses a disposable server on loopback and does not establish production
transport security.

Private dispatch requires an initialized exchange in `argo-workflows`.
A different `AGENT_RUN_EXCHANGE_NAMESPACE` leaves the public exchange
unchanged and disables private dispatch before any reservation.

DispatchSourceSubmission looks for an existing claim before contacting
Temporal. For a new launch it checks the running execution, commits the
reservation and checks Temporal again outside the transaction. Before
calling the adapter, it rechecks the exact claim, grant, source, execution
and policy while holding the execution and binding locks. A failed second
check leaves the reservation consumed.
Implementation additionally requires the accepted head for that execution.
The generated Argo Workflow uses the fixed private cluster template for its
scope, the original reserved name and only the execution ID parameter in
the argo-workflows namespace. The create adapter must send this object once
with retries disabled and honor the supplied context. Lock acquisition,
final checks and the create share a five-second budget. A revocation that
commits first stops submission. A create already sent can complete even
after a transport timeout. Keep checking admission before every access.
Never use the generic operations submission route.

A lost response, empty result, cancellation, failed create or process death
does not free the claim. On replay ErrSourceExists and the name permit a
read-only lookup even when Temporal is closed or unavailable. The exact
mounted permit and a valid binding and grant chain are still required.
After Continue-As-New an investigation can recover its name with its
original first-run dispatch permit. Implementation needs its current
authorized run. Neither lookup creates a Workflow. A missing or mismatched Workflow requires operator
recovery. Never recreate it, even after garbage collection. Restore the
claim, job and token records together. The six S2 tables may stand alone,
but partial S3 schemas fail closed. A legacy draft with job records and no
claims must remain offline pending a reviewed recovery.

### Keep Temporal grants current

The investigation claim and first grant commit together. Initial admission
requires the current run to be the original run. The two roles share the
same execution and grant chain. Implementation reserves its exact active
run, which may already be a verified successor. A later transition closes
that implementation's access, including an initial delayed exchange, rotation
and submission replay. The original reservation remains consumed. Do not
move a running implementation to a new run.
Each exchange links the new token row to that run in source_token_grants.
A token for an earlier run cannot read or publish private content after the
transition. Rotation must use the original Pod, the current policy and a
newly authorized token row.

For each transition, use `action: advance` on the investigation permit,
pin `current_run` to the existing grant and `next_run` to the exact approved
successor. Invoke LaunchSource without a create adapter. It reads only the
predecessor close event and checks the command, successor UUID, queue and
type before describing the latest run. Reject retries, cron, failures,
missing task references, partial history and skipped links. Each direct
edge is checked against the persisted head by AdvanceSourceRun. The job
authority independently walks the complete history on each access.

Policy is checked again at commit. Temporal calls run outside database
locks. A close or revocation can race a previous check. Keep per-command
authorization and token checks enabled. A stale writer must reload and
verify the chain again. At most 16 transitions are admitted. No transition
RPC or operator CLI is registered here.

SourceRunForJob returns the metadata expected by the investigation authority
in mctlhq/mctl-agents#1217. The route uses the Temporal namespace, workflow
ID and verified Pod UID. The source fingerprint covers the issue URL, item,
execution, binding ID and sealed SHA. Supply an independent policy callback
for that exact job and run. The authority must verify current Temporal state
and reread the grant for each request. Do not forward Temporal history to
the agent. A grant is not a content credential.

RevokeSourceRun appends a permanent tombstone for the whole execution,
including a successor that wins a concurrent transition. Grant transitions,
token issuance and source access serialize on the execution lock. Requests
that already acquired the lock may finish before revocation commits. After
commit, prior grants cannot dispatch, mint tokens or authorize new reads or writes.
The original binding revocation remains available independently. Preserve
every revision and token link during backup and recovery. Incomplete or
older draft histories must remain offline. Restoring an entire database to
a point before revocation requires separate reconciliation of revocations.

### Read the grant from the trusted authority

ServeSourceAuthority takes ownership of a dedicated listener for one
investigation job. The controller supplies an immutable credential pair
and a cancellation context. Startup requires a matching mounted job,
distinct server and peer keys, valid leaf lifetimes and the correct key
usages. Each accepted socket runs ServeSourceGrant with a two-second
deadline. At most four sockets are handled per listener. Overflow closes
immediately. A failed lookup closes only that connection.

Cancel the context on retirement or credential rotation and wait for the
listener to return before provisioning another pair. Cancellation or an
accept failure closes the listener and interrupts active connections.
Revoking a database grant denies subsequent lookups. It does not itself
signal the listener or retract responses already delivered. Keep the
controller responsible for explicit retirement and network isolation.

No listener or public HTTP route is registered. Supply the verified job,
a dedicated server key pair and the exact non-CA authority leaf from a
trusted source outside the request. Pin a distinct pair for every job.
Disable admission before replacing or retiring these identities. Restrict
network reachability to the authority. Bound concurrent connections and
stop serving the route on retirement. Keep this key material separate
from the worker and job channels.

Require mutually authenticated TLS 1.3 and ALPN `mctl-source-grant/1`.
Both leaf certificates must permit digital signatures. Each connection
accepts one fixed-size frame consisting of a 16-byte run UUID in network
order and a fresh 32-byte nonce. A short frame fails. The server responds
after 48 bytes without waiting for EOF. It discards trailing bytes on close
and never interprets them as another request or includes them in the hash.
The API checks the mounted job policy and reads
the current grant with policy rechecks. Success returns SHA-256 of the
request, an unsigned four-byte big-endian length and at most 8192 bytes
of UTF-8 SourceRunGrant JSON. All other outcomes close the connection
without application diagnostics. The caller must match the route and run
against its own configuration. Never reuse a successful lookup.

Before granting access or advancing a run, validate all admitted jobs in
both roles under the execution lock. If any job lacks a token or any token
lacks its run link, park the execution. Never use rotation to repair it.
The same applies when surviving records imply lost ones. A proposal or an
implementation reservation requires the investigation job, that job requires
a token link on the first run, and no job, token link or run link may be
left without the record it belongs to, and every token link must name a run
row that still exists in the grant chain. These checks cannot detect the loss
of one rotation when another link on the same run survives together with no
reference to the lost one.
Revocation remains available against the verified run chain.

Once any private record names an execution, ordinary issuance for either
investigate or implement returns 403. A partially installed source schema
fails that issuance as unknown rather than permitting it. It shares the reservation lock so
a generic bearer cannot be inserted between admission checks. A surviving
bearer without a complete link is ambiguous even when older rotations
are intact. Investigators must make their first exchange on the first run.
Only an already admitted pod can rotate on an authorized successor.
A pre-existing generic bearer prevents a new private reservation. Resolve
the conflict through operator review before any dispatch.

### Authorize the exact job

A trusted launcher must obtain the immutable Argo Workflow and Pod UIDs
before running any private code. An operator authorizes the tuple in the
source entry's jobs list. Each job has execution_id, scope (investigate or
implement), workflow_name, workflow_uid and pod_uid. Require the reserved
Workflow name from the verified Kubernetes owner. Use canonical lowercase UUIDs from the
cluster. Omit jobs to deny exchange. Never infer these values from a caller's
request body. The API checks the verified pod and controller owner reference,
the policy and the existing sealed source. Implement requires an accepted
head belonging to the same execution.

The first successful exchange pins the Workflow and Pod UIDs in PostgreSQL
and records token provenance in the same transaction. Rotation must use the
same pod and workflow. The new token row ID must independently appear in
run_ids before content access. Both lists are checked on private requests.
Revoking a token or removing policy entries does not free a reservation.
Never transfer a reservation to a replacement Pod. A lost Pod requires
operator recovery and investigation of the original proposal and intent.
Restore the job records and token provenance together with the original
source history. Grant lookup, content access and rotation require at least one durable job
token link and a matching recorded run for every link. This includes older
rotations before a successor receives its first token. Backups must cover
them even after expired bearer rows are purged. Stop on incomplete
restoration. The tables cannot detect a full
rollback of all evidence.

The launcher must use the reservation path, authenticate the Temporal run
and successor runs, and withhold private data and credentials until admission
succeeds. The helper alone cannot prevent direct Kubernetes creates or stop
a policy change after the final check. Recheck before releasing credentials.
No production use until the launcher, private templates, provider policy,
worker isolation and recovery procedure have independent approval.

## Rollout boundary

Do not admit a bound workflow with this change alone. Agents must select the store from durable binding state, park on unknown, and stop using public checkout, approval and artifact paths before any such run. A binding or its tombstone always wins over a missing or unreadable lookup. Only a separate positive determination of never-bound permits public routing. S2 provides no public fallback. Provider authorization, private evidence, consumer parity and synthetic admission require separate work.

In a separately approved migration, apply [the additive SQL](../internal/workitems/source_bindings.sql) as a migration owner in the work-items database with the intended schema first on a trusted search path. Grant the existing runtime role SELECT and INSERT only on source_public_routes, source_submissions, source_jobs, source_job_tokens, source_run_grants, source_token_grants, source_bindings, source_revocations, source_proposals, source_dispositions and source_archives. Use a different owner from the runtime. Deny public schema creation, DDL, trigger management, TRUNCATE, DELETE and UPDATE to the runtime. Validate backup protection, access logs, database error detail and retention privately before enabling. File bytes use JSON base64 encoding, which provides no encryption. The append-only triggers guard ordinary writes. The seal detects record drift. A privileged database administrator can replace both data and seals.

After migration, set MCTL_SOURCE_SCHEMA_REQUIRED=true on every replica before enabling MCTL_SOURCE_POLICY_FILE. Keep the schema requirement in independent deployment configuration permanently, including rollback and recovery. Missing tables must block public approval even after disabling private routes. It names a trusted, read-only YAML file by absolute path. Symlinks must stay inside its parent directory. Replace it atomically and consistently on every replica. The file is read on each request and at both review steps. Do not store it in this repository. A missing or malformed file denies access. Use dedicated read-only credentials through MCTL_SOURCE_GITHUB_TOKEN_FILE and, for Forgejo, MCTL_SOURCE_FORGEJO_TOKEN_FILE. There is no fallback to GitOps credentials or an ambient proxy. Validate provider connectivity and API response shapes in an authorized environment before use. The test suite uses a fake transport.

The top-level operator is a canonical principal ID of a direct human platform admin. Each element in entries has a source, jobs and run_ids. The run_ids field is a separate explicit list of allowed run-token row IDs, never bearer secrets. An empty list grants no run access. The source contains issue_url, issue_repo_id, work_item_id, tenant, provider, host, owner, repo, repo_id, base_ref and reviewer. The reviewer is a canonical principal ID of a platform admin. Use one reviewed mapping per issue and work item. Before binding, check that the first Temporal attempt for this workflow has not already closed. A closed first attempt leaves the binding unusable, and revocation permanently reserves the issue. Run rotation changes only run_ids. An operator policy change cannot retarget a sealed binding. Later automated issuance must preserve these checks.

## HTTP contract

All paths below are relative to /api/v1. Use existing authentication. Responses have Cache-Control no-store. Keep request and response bodies out of logs, traces and third-party reporting.

- POST /source-bindings/items/{item} takes no body or query. The operator selects an allowlisted work item. Its issue must be an existing GitHub issue under mctlhq. Resolve the branch through the fixed provider API, verify both repository identities before and after resolution and seal the full commit SHA. Only simple single-component branch names are supported. A second bind returns 409 source_binding_exists, including after revocation.
- GET /source-bindings/items/{item} returns the operator's opaque ID for recovery. This also names a tombstone and never proves access. POST /source-bindings/{binding}/revoke takes no body and permanently tombstones the binding. Retry the same request after a lost response. Success preserves the original tombstone.
- GET /work-items/{item}/executions/{execution}/source-binding returns the sealed source to the authorized run. Use the sealed SHA, never fetch a moving branch as a substitute. No provider credential is returned.
- POST /work-items/{item}/executions/{execution}/proposals/{binding} is restricted to the allowlisted investigator. Send a JSON object containing base_version (zero for the first write), content_digest and files. Each file is a base64 string for exact UTF-8 bytes. Include requirements.md, design.md and tasks.md, with optional proposed-content.md. Empty and missing differ. The total decoded cap is 256 KiB and the request cap is 360 KiB. No arbitrary paths or extra fields. An accepted version cannot be superseded. A concurrent writer must re-read the head on conflict.
- GET /work-items/{item}/executions/{execution}/proposals/{binding}/{version} takes a positive decimal or latest. The investigator can read history from the same execution only. Only the first Temporal attempt for this workflow and work item can resolve the binding, read versions or publish. Later executions are denied even when the store is empty. Token rotation within that first execution is supported. Any future handoff needs explicit authorization. An allowlisted implementer with implement scope can read accepted content only. A grant-pinned or generic service credential has no new route. The server checks the token row, expiry, revocation, scope, tenant, execution, workflow, work item and live binding. Only investigators can confirm absence. Treat only proposal_version_absent with access_confirmed true for an exact version as absence. A missing head, archived version, expired token, other 404, outage or malformed reply must park the caller.

## Decision and recovery

Use the existing control-worker grant path. Name the same work item, execution and artifact_hash, with action_kind mctl-agents-approve and target source:{binding_id}:{version}. The decision link carries an opaque private_grant. The reviewer must sign in with a second factor. The page escapes Unicode formatting controls and shows an exact ASCII-escaped representation alongside the readable text. No public GitOps review is requested. On confirmation the API rechecks authority, grant, version, execution and digest. The decision and version disposition commit together. Neither a public approval workflow nor an implementation is dispatched by this path.

ArchiveSourceVersions is a retention hook for a separately authorized maintenance process. It hides superseded versions or revoked histories without erasing evidence. The newest active version stays readable. There is no scheduler in S2. Before any admission, the work-items database operator must own a reviewed schedule, cutoff, monitoring and recovery test for this hook. Until then superseded versions remain accessible to authorized investigators on active bindings. Revocation already denies normal reads. Physical deletion, encryption policy and backup expiry are separate operational decisions.

Stop admission first for rollback. Revoke affected bindings, remove run permissions, unset MCTL_SOURCE_POLICY_FILE and keep the tables and tombstones. Never roll back to a client that interprets missing storage as unbound. Restore the binding, content and grants together. Verify row seals and digests and reconcile decisions before readmission.

## Verification

With TEST_DATABASE_URL pointing at a disposable PostgreSQL 16 database, run the following from the repository root. The tests create tables and clean test data.

```sh
go test -p 1 -count=1 -run '^TestSource' ./internal/workitems ./internal/api
go test -p 1 ./...
```

The byte vector is shared with mctl-agents #1215. PostgreSQL fixtures cover immutable history, concurrent writers, stale decisions, rollback, archive and revocation. The HTTP fixtures exercise the existing fake IdP and local handlers without starting a DevLoop.


## Recovery

Keep routes disabled during restore. Restore the binding, revocation, proposal, disposition, archive and work-item tables to the same transaction boundary. Before re-enabling, verify the result against an independent backup inventory and validate all foreign keys against restored rows. If triggers were disabled during import, recheck existing rows even when the catalog marks constraints valid. Block all admission and signal traffic until those checks pass. The route checks cover selected inconsistencies in surviving evidence and cannot certify a damaged database. The API rejects visible gaps and mismatched decisions and grants. It cannot detect a consistent rollback of all evidence, including a missing tail without a surviving decision, or a lost tombstone with no surviving reference. Retain independent protected recovery records. Revocation remains available for a sealed binding even with inconsistent proposal history.

History verification reads each stored version, including archived bytes, under the binding lock. It holds one version at a time. Latency and database traffic grow with total history size. Measure long histories and concurrent requests before enabling routes. Archive markers restrict access and do not reduce this cost.

Public DevLoop grants and private bindings exclude each other by item, execution and workflow. Public approval creation and binding creation share a transaction lock. A tombstone still blocks public approval, including the legacy no-grant path. Finish existing public work separately. Do not bind a workflow with an existing public approval. Keep the legacy approver disabled during rollout.

After migration public approval dispatch reserves the workflow and attached work items in source_public_routes before sending a signal. Failed or ambiguous deliveries keep that reservation. Drain pre-migration approvals and reconcile existing public workflow history before allowing private bindings. Historical legacy signals without a durable record cannot be inferred from the database.

Use a dedicated work item for one Temporal workflow. Even closed attachments to another workflow or work item disqualify the pair. Future attachments must preserve that pair, including after revocation. Drain approvals before applying the migration. In an installation without this schema, signalling runs outside the database transaction and cannot leave a source reservation.
