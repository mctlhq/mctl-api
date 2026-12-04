# Agent Connect: collaboration surface

Slice M1b of mctl-api#1230 (issue mctl-api#1236). The parent specification is
`platform-gitops/agents-state/mctl-api/proposals/issue-1230-feat-agent-connect-m1-native-mcp-onboard/`
in mctl-gitops (merge commit `e3571ca5`). Later slices (M1a, M1c-M1e) append their
own sections here.

## Connect contract audit

Audited at mctl-api `6655fe204903aa05ebf74a99b83889161240c3c5`, the same SHA as
the parent audit. No drift from the proposal's "Current state" was found before
coding.

Where the facts live:

- Verified audience: `OAuthServer.verifyAccessToken` (`internal/auth/oauth_server.go`)
  classifies the audience; `ValidateJWT` copies it to `User.tokenAudience`
  (`User.TokenAudience()`), and sets `supportAudience`, `glovoAudience` and, from
  this slice, `connectAudience` (`User.IsConnectAudience()`). The flags travel the
  federation path through `Claims` (`internal/auth/federation.go`), filled by
  `localOAuthProvider.Verify` (`provider_localoauth.go`) and copied back by
  `userFromVerified` (`oidc.go`) for the GitHub and Principal providers.
- Agent run marker: `User.IsAgent()` / `User.AgentRunID()` (`internal/auth/agent.go`);
  a relayed surface principal is `User.ActingPrincipal()` (`oidc.go`),
  `User.DelegatingAgent()`; the principal is `User.PrincipalID()` / `User.Identity()`
  (`principal.go`). None of these is a Connect token: only `IsConnectAudience()` is.
- Host routing: `withGlovoBasketHost` and `hostOnly` (`internal/api/glovo_basket.go`).
  `hostOnly` lowercases and strips any port and a trailing dot, which is too lenient
  for a reserved host, so Connect uses its own `auth.NormalizeConnectHost`.
  No code rewrites `r.Host` or trusts `X-Forwarded-Host`.
- 401 discovery: the auth middleware calls `writeUnauthorizedOAuth` (`oidc.go`),
  which names the main `BaseURL` metadata; `auth.WithResourceMetadataURL` overrides
  the hint for the Connect router and leaves every other output unchanged.
- Loopback: `NewInProcessServer` fixes `apiURL` to `http://localhost:<port>`; tools
  call back through `doRequest`, which sets the bearer. `connectRequest`
  (`internal/mcp/connect.go`) additionally sets `req.Host = connect.mctl.ai`.

## Connect endpoint in this slice

Connect is dark: `cmd/api` hard-wires it not ready (no environment variable opens
it; M1e derives readiness from `COLLAB_ENABLED` and principal mode). Every request
whose normalized Host is `connect.mctl.ai` answers 503 `connect_unavailable`; a
malformed reserved host (port other than 443, empty port, trailing dot) answers
400 `connect_host_invalid`. The wrapper `withConnectHost` is the outermost handler,
so the reserved host reaches neither the main router nor the Glovo basket router.
On any other host `/api/v1/collab*` and `/collab/*` answer 404.

While ready (tests only in this slice) the Connect host serves `/mcp`, the two
protected-resource documents, `/api/v1/collab/*` and `/collab/*` (UI flag and page
handler), and 404 for everything else. A Connect token (audience exactly
`https://connect.mctl.ai/mcp`) is refused with 401 `invalid_token` on every route
of the main router (`connectAudienceGate`); any other token on the Connect router
is refused with 403 `collab_audience_refused` (`connectHostAudienceGate`, and again
inside the Connect MCP registry). The Connect registry registers no production tool.

The discovery documents and 401 hints of the main host and of the Glovo basket host
are pinned byte for byte by `internal/api/discovery_baseline_test.go` and the golden
files in `internal/api/testdata/discovery/`, recorded before the first behaviour
change.

## Audience mutation run

Each mutation was applied by hand to the tree, the Connect tests of
`internal/auth`, `internal/api` and `internal/mcp` were run, and the mutation was
reverted.

| Mutation | Failing tests |
| --- | --- |
| 1. drop `len == 1` in the Connect verifier case | `TestConnectExactAudience`, `TestConnectExactAudienceAsymmetric`, `TestConnectTokenRefusedOnMainRouter` |
| 2. Connect case after the default case | `TestConnectExactAudience`, `TestConnectExactAudienceAsymmetric`, `TestConnectAudienceThroughFederation`, `TestConnectTokenRefusedOnMainRouter`, `TestConnectHostAudienceGate`, `TestConnectHostReadyRoutingTable`, `TestConnectRegistryIsolationAndLoopback` |
| 3. (2) and no default-branch Connect refusal | the same set as (2) |
| 4. remove `connectAudienceGate` from the main group | `TestConnectTokenRefusedOnMainRouter`, `TestConnectHostAudienceGate` |
| 5. `connectHostAudienceGate` passes every token | `TestConnectHostAudienceGate`, `TestConnectRegistryIsolationAndLoopback` |
| 6. drop `connectAudienceMiddleware` from the registry | `TestConnectRegistryIsolationAndLoopback` |
| 7. drop `ConnectAudience` from the provider claims | `TestConnectAudienceThroughFederation` |
| 8. accept any port in `NormalizeConnectHost` | `TestNormalizeConnectHost`, `TestConnectHostInvalid` |
| 9. drop the readiness check in `ResolveResource` | `TestResolveConnectResource`, `TestConnectTokenLifecycle`, `TestConnectRegistryIsolationAndLoopback` |

## Wiring and readiness (M1e2)

Slice M1e2 (mctl-api#1245) wires the earlier slices together. Everything stays dark
by default: no environment sets the flags below, and the chart ships them as `"false"`.

| Variable | Meaning |
| --- | --- |
| `COLLAB_ENABLED` | exactly `true` builds the collaboration store and may open Connect |
| `COLLAB_UI_ENABLED` | exactly `true` mounts the decide pages (needs Connect ready) |
| `COLLAB_SNAPSHOTS_ENABLED` | exactly `true` creates the snapshot tables and mounts published snapshots (see below) |
| `COLLAB_DB_URL` | database of the `collab_*` tables. Required when `COLLAB_ENABLED=true`: there is no fallback to `AUDIT_DB_URL`, an unset or invalid value refuses boot, and so does a value naming the same host, port and database as `AUDIT_DB_URL` |
| `COLLAB_UI_CLIENT_ID`, `COLLAB_UI_CLIENT_SECRET` | the ZITADEL web client of the decide pages; delivered only through the `envFromSecret` Secret, never as plain chart values |
| `TENANT_AUTHZ_MODE` | must be `principal` for Connect to open |

The page issuer and provider name reuse `ZITADEL_LINK_PROVIDER` and its
`MCTL_OIDC_PROVIDERS` entry. `COLLAB_ENABLED=true` with no resolvable database URL
refuses boot (`invalid configuration`).

Readiness is derived by `deriveConnectReady` in `cmd/api/connect.go`:

| `COLLAB_ENABLED` | principal mode | store built | Connect |
| --- | --- | --- | --- |
| not `true` | any | not built | 503 `connect_unavailable` |
| `true` | no | any | 503, one log line names `TENANT_AUTHZ_MODE not principal` |
| `true` | yes | failed | 503; the failure is recorded through `initStore`, so `/readyz` reports not ready |
| `true` | yes | built | ready: `/api/v1/collab/*` and `/mcp` (eleven tools) on the Connect host |

`configureConnect` returns an error, and startup fails, if Connect would be ready
without a store, so a ready host with a nil collaboration handler cannot be built.
When `COLLAB_UI_ENABLED=true` but a page dependency is missing, the pages stay
unmounted and one log line names each missing item (`collab decide pages disabled`).

### Published snapshots wiring (mctl-api#1231)

`wireCollab` in `cmd/api/collab_wiring.go` is the one wiring of Connect, used by
`main` and by the boot tests: flags, store with the feature options, readiness,
decide pages, mount decision, feature wiring, and only then the Connect MCP
handler, whose tool list is fixed when it is built.

Published snapshots are mounted only if `COLLAB_SNAPSHOTS_ENABLED` is exactly
`true`, Connect is ready and the decide pages are configured. Mounted, the Connect
host serves 17 tools, 20 REST routes and the publication page. Not mounted while
Connect is ready (the flag off, or no decide pages), it serves the surface without
them (11 tools, 14 routes). While Connect is not ready it serves none of this: the
host answers 503 `connect_unavailable`, whatever the snapshot flag says. With the
flag on and snapshots not mounted, one log line says why
(`collab snapshots not mounted`). The two snapshot tables are created whenever the
store is built with the flag on, mounted or not.

A successful list writes one audit row for every owner whose snapshots it
released, naming that owner and only their snapshot ids; an empty list writes one
row that names no owner. The rows of one list are one write under one five second
bound. As for every collaboration operation, a failed audit write is counted
(`mctl_audit_write_failures_total`) and logged, and does not withhold the answer. The
client address, user agent and request id of a collaboration row, and whether a
list was truncated, are served to its caller and to platform admins only, not to
the other principals it names.

Collaboration rows a reader may not see take no place in the newest 50 rows of
`GET /api/v1/audit`, and none takes one in the workflow and agent-run lists. The
audit and workflow lists answer 503 if the audit log cannot be read. The
agent-run list has a second source, the cluster: it answers with the history it
could read and names the other in `operatorHistoryError` or `cronHistoryError`,
and 503 if it could read neither.

The feed is served by four partial indexes (`audit_events_feed*`). The audit
logger builds the missing ones in the background after start, with
`CREATE INDEX CONCURRENTLY`: reads and writes of `audit_events` go on, schema
changes of that table wait, and the build waits for transactions that were open
when it began. On 300000 rows (90 MB) it took about a second and 29 MB on a
laptop. One replica builds at a time, and an index a cut-off build left invalid is
dropped and built again at the next start. A failed build is logged
(`could not build the feed indexes`); the feed is then complete but may be slow.

A start changes `audit_events` only where a column or index is missing, so another
replica or a restart during a build neither waits for it nor holds back writes. A
change that is needed waits at most 1 s for its table lock, then lets the queued
writes through and asks again until the start budget ends. A release without this
check, started during a build (a rollback, for example), asks for that lock in any
case: its start can fail, and audit writes of the running replicas can be lost
while it waits. Roll back after the four indexes are valid.

Whenever the collaboration store was built, whatever the other flags and
readiness say, a purge runs at start and then hourly. It deletes the documents of
expired stages, of publications past retention and of archived projects. A store
that never had the snapshot tables has nothing to purge. A failed run is logged
(`collab snapshot purge failed`) and tried again at the next one. With
`COLLAB_ENABLED` not `true` nothing is purged.

A grant page for `agent.context.query` says when published snapshots are not
enabled. `/openapi.yaml` is the static contract of the server: it lists the
snapshot operations whether or not they are mounted, and each says when it is
served.

### Rollback of published snapshots

1. Set `COLLAB_SNAPSHOTS_ENABLED` to `"false"` and change `ROLLOUT_MARKER` in the
   same gitops values, so that the pods restart. The tools, routes and the
   publication page vanish and stored content is unreadable. The purge goes on.
2. An owner who needs their content deleted before its retention ends archives
   the project (`PATCH /api/v1/collab/projects/{id}` with `{"archived": true}` on
   the Connect host, while Connect is ready). The next purge run, at start or
   within an hour, deletes its documents. Archiving cannot be undone.
3. With `COLLAB_ENABLED` not `"true"`, or with an image that has no snapshot purge,
   nothing is purged and retention is not enforced. Before the first retention
   ends (at most 30 days after a publication, 24 hours after a stage), restore a
   configuration and image that purge, or delete the content by hand.
4. A manual delete needs the owner's approval. In the collaboration database, for
   each approved project:

```sql
BEGIN;
SELECT id FROM collab_projects WHERE id = 'cprj_REPLACE_ME' FOR UPDATE;
DELETE FROM collab_snapshot_documents d USING collab_snapshots s
  WHERE d.snapshot_id = s.id AND s.project_id = 'cprj_REPLACE_ME';
UPDATE collab_snapshots
  SET state = CASE state WHEN 'published' THEN 'unshared' ELSE 'discarded' END, ended_at = now()
  WHERE project_id = 'cprj_REPLACE_ME' AND state IN ('staged', 'published') AND ended_at IS NULL;
COMMIT;
```

   It leaves the tombstones, which hold no path and no content. It writes no
   project event, so record who approved it and when.

## Tools and scopes

The tools are the single source `collabToolRoutes` in `internal/mcp/collab.go`.

| Tool | REST route | Class |
| --- | --- | --- |
| `mctl_list_collab_projects` | `GET /api/v1/collab/projects` | read |
| `mctl_get_collab_project` | `GET /api/v1/collab/projects/{id}` | read |
| `mctl_list_collab_invitations` | `GET /api/v1/collab/invitations` | read |
| `mctl_list_collab_grants` | `GET /api/v1/collab/grants` | read |
| `mctl_check_collab_access` | `GET /api/v1/collab/projects/{id}/access` | read |
| `mctl_get_collab_identity` | `GET /api/v1/collab/identity` | read |
| `mctl_create_collab_project` | `POST /api/v1/collab/projects` | request |
| `mctl_request_collab_invitation` | `POST /api/v1/collab/projects/{id}/invitations` | request |
| `mctl_request_collab_grant` | `POST /api/v1/collab/projects/{id}/grants` | request |
| `mctl_revoke_collab_grant` | `DELETE /api/v1/collab/grants/{id}` | de-escalate |
| `mctl_leave_collab_project` | `DELETE /api/v1/collab/projects/{id}/members/{prn}` | de-escalate |

No tool confirms an invitation or activates a grant; those happen only on the decide
pages after a fresh interactive sign-in.

## Connect transport limits

A `POST /mcp` body on the Connect host is read and checked before mcp-go decodes
it (`connectMCPRawInput` in `internal/api/connect_host.go`):

- more than 2 MiB, or more than 10000 JSON values (containers included, object
  keys not): HTTP 413 `collab_content_too_large`;
- not strict JSON (invalid UTF-8, a lone surrogate escape, a duplicate key, a BOM,
  trailing bytes, nesting deeper than 32), or not readable in full: HTTP 400
  `collab_invalid`;
- more than 128 KiB while two other such bodies are being worked on in the same
  process: HTTP 503 `collab_busy` with `Retry-After`. Nothing was applied.

The check is `jcs.Validate`, which refuses what `jcs.Canonicalize` refuses
without building the canonical form. A body is held and decoded several times on
its way to the REST route, so the value limit and the two slots, not the 2 MiB
limit alone, bound what these requests cost in memory. A slot is held from the
first 128 KiB until the answer; a slow upload keeps it for at most the server's
`ReadTimeout` plus the time to answer.

An accepted body is passed on byte for byte. Each tool's loopback call
(`connectCall`) has its own bounds, reported as tool errors:

- `collab_transport_timeout`: no complete answer within 20 seconds, or by 27
  seconds after the request reached the Connect host if that comes first (the
  server's 30 second `WriteTimeout` also covers authentication and the upload).
  This is not a refusal. The outcome is unknown: read the current state before retrying.
- `collab_response_too_large`: the answer exceeds 4 MiB. It is not relayed, so a
  cut answer is never presented as a shorter one. The request itself may have been
  applied.
- `collab_decide_url_untrusted`: the answer carries a `decide_url` other than the
  tool's own decide page, lacks the one it must carry, or cannot be read for one.
  Only the tools with a decide page may relay a `decide_url`.

## Connecting a client

These are the intended commands for a later, separately approved pilot; they were
not run in this slice.

- Claude Code: `claude mcp add --transport http mctl-connect https://connect.mctl.ai/mcp`
- Codex: add a remote MCP server entry with the URL `https://connect.mctl.ai/mcp`.

## Onboarding steps

At most 6 steps and at most 15 minutes. Both numbers are planning targets that have
not been measured.

1. The owner creates a project (`mctl_create_collab_project`).
2. The owner requests an invitation for the recipient.
3. The owner opens the returned `decide_url` and confirms it.
4. The recipient opens the invitation page and accepts.
5. The owner requests a grant for one operation.
6. The owner opens the grant page and activates it.

Record a pilot run in `docs/collaboration-pilot-record.md`.

## Fence contract for M2/M3

`Access` is a point-in-time decision: it takes no lock and reads the owner role
after its transaction ends. It never allows the project owner. An operation that
releases protected content or changes snapshot or request state therefore does
not rely on an earlier `Access` answer. It runs in one transaction (`withFence`
in `internal/collab/fence.go`) that locks the project row `FOR UPDATE`, reads the
clock after the lock and decides everything again: archive, membership, grant
state and expiry, owner role, and the state of what is released.

`authority_revision` alone is never sufficient. It is raised only by a grant
revoke, a member removal or leave, an invitation revoke and a project archive. A
grant expiring and the owner losing the tenant `owner` role do not raise it.
Whoever holds earlier evidence needs a full re-evaluation that allows, and in
addition the same grant ids, the same revision and the same snapshot reference.

The guarantee is this and no more. A release and a revoke each linearize at
commit and hold the same row lock, so after a revoke, removal, archive or unshare
call has returned success, no release linearized later succeeds. Bytes of an
earlier release may still be in transit (at most 30 seconds). Loss of the owner
role is a fact outside the database: it takes effect within the staleness bound
of the gitops snapshot (about 1 minute, at most 10). A role that cannot be read
is 503 `collab_role_unavailable`, never an allow and never "not found".

A fence reads no file under the lock: it decides the owner role from memory
only. A bounded fence that finds no usable gitops membership snapshot rolls back,
loads one while it holds no turn, connection or lock, and decides everything
again, once. If nothing usable is loaded then, the role is unavailable. A fence
that needs no owner role reads no file. A load takes the gitops checkout read
lock, as `Access` does when it finds no snapshot, so a stalled file system holds
up the calls that are loading, which can then outlast the call budget, and can
delay the next gitops refresh.

Releases and snapshot or request state changes run in bounded fences: at most one
per project and `max(1, pool size - 2)` in total per replica and connection pool
hold a connection. Connections are left for revocations and other callers only
with a pool of at least 3; the pool is shared with other stores, so the two are
not reserved for collaboration alone.
They wait at most 2 seconds in total for that turn and at most 1.5 seconds in
each lock wait, and a missed turn or lock wait is 503 `collab_busy`. The lock
limit applies to every wait separately; the whole call is limited to 5 seconds
(plus at most 2 seconds to roll back), and a call that runs out of that budget
fails as an unavailable store instead.
Fences that only take authority or content away (unshare, discard, refuse,
cancel, reject) have neither a turn nor a lock limit. Changes to projects,
invitations, memberships and grants do not run in a fence and are bounded only
by the 5 second call budget.

`agent.question.ask` is a separate operation from `agent.context.query`. A store
refuses to request, confirm or allow it unless wiring enabled it, and nothing
does so yet. Revoking a grant never depends on that.

## Test coverage matrix T1-T17

Names are Go test names; all but the boot test live in the package named in
brackets. Postgres-backed tests skip without `TEST_DATABASE_URL`; with
`COLLAB_E2E_REQUIRE_DB=1` (`make test-collab-e2e`) they fail instead.

| Test | Covered by |
| --- | --- |
| T1 happy path | `TestConnectBootToolToREST` [cmd/api], `TestCollabPGEndToEndFlow` [internal/api], `TestPGInvitationFlowReplayExpiryAndSigner` [internal/collab] |
| T2 replay | `TestPGInvitationFlowReplayExpiryAndSigner` [internal/collab], `TestCollabPageReplayAndBrowserBinding` [internal/api] |
| T3 expiry | `TestEffectiveLazyExpiry`, `TestPGInvitationFlowReplayExpiryAndSigner` [internal/collab], `TestCollabPageExpiryAndTTL` [internal/api] |
| T4 wrong recipient | `TestCollabPageWrongSignerIndistinguishable`, `TestCollabDeclineWrongRecipientAudited` [internal/api], `TestPGArchivedInvitationRefusalDoesNotLeakToWrongSigner` [internal/collab] |
| T5 forged owner/tenant | `TestCollabForgedOwnerFieldIs404`, `TestCollabPGMalformedTenantNeverReachesReader` [internal/api] |
| T6 visibility | `TestCollabStrangerGets404` [internal/api], `TestPGProjectsAndLimit` [internal/collab] |
| T7 scope | `TestIsAllowedOperation`, `TestPGGrantsAndAccess` [internal/collab] |
| T8 revocation fence | `TestPGRemoveLeaveArchiveFence` [internal/collab], `TestCollabPGRevocationAndRoleLoss` [internal/api] |
| T9 concurrency | `TestPGConcurrentRaces` [internal/collab] |
| T10 no escalation | M1c: `TestCollabCallerRefusesAgentRelayedDelegatedWrites`, `TestCollabOwnerOnlyWritesNeverReachStore` [internal/api]; M1d: `TestCollabPageDecisionOutsideAllowed`, `TestCollabPageHappyPaths` [internal/api]; M1e1: `TestCollabToolsNeverReachDecideOrConfirmRoutes` [internal/mcp] |
| T11 audience | `TestCollabForeignAudienceTokensRefused`, `TestCollabCallerRefusesNonConnectAudience` [internal/api], `TestCollabToolsAudienceAndHost` [internal/mcp] |
| T12 dark by default | `TestConnectBootDarkByDefault`, `TestConnectBootNotPrincipalMode`, `TestConnectBootStoreFailure`, `TestDeriveConnectReady` [cmd/api], `TestConnectDarkInvariant` [internal/mcp] |
| T13 mutation check | the audience run above, plus the final run on merged `main` in the next section: 34 mutations, 33 killed, 1 equivalent survivor |
| T14 isolated registry | `TestConnectRegistryExactToolSet`, `TestConnectRegistryIsolationAndLoopback`, `TestCollabToolsRoundTrip` [internal/mcp] |
| T15 fixed limits | `TestPGProjectsAndLimit`, `TestPGDeclineRevokeAndPendingCap`, `TestPGMemberLimitAndReactivation` [internal/collab], `TestCollabPGLimitsAndIdempotencyScope` [internal/api] |
| T16 discovery and lifecycle | `TestConnectTokenLifecycle`, `TestResolveConnectResource` [internal/auth] |
| T17 decide pages and host | `TestCollabPageHostBinding`, `TestCollabPageDarkAndStoreFailures`, `TestCollabPageRoutingThroughNewRouter` [internal/api] |
| debt #1242 | not covered |

## Final mutation run (T13)

Run on merged `main` at `ba37313d` (all of M1a to M1e2), after the full suite
`go test -p 1 -count=1 ./...` passed (75 packages ok, 0 failed) against a throwaway
Postgres 16 (`TEST_DATABASE_URL`). Each mutation was applied alone to the tree,
the package tests were run, and the file was restored. The audience mutations
(M1b) are in the section above and were not repeated here.

| Slice | Mutation | Failing tests |
| --- | --- | --- |
| M1a | recipient predicate removed from the accept CAS | `TestPGConcurrentRaces`, `TestPGGetInvitationForAndGrantFor`, `TestPGEventsAttribution` |
| M1a | inviter predicate removed from the confirm CAS | `TestPGArchivedInvitationRefusalDoesNotLeakToWrongSigner`, `TestPGConcurrentRaces` |
| M1a | `expires_at > now` removed from the accept CAS | `TestPGInvitationFlowReplayExpiryAndSigner` |
| M1a | `expires_at > now` removed from the grant-confirm CAS | `TestPGGrantsAndAccess` |
| M1a | `bumpRevision` removed from `RevokeGrant` | `TestPGConcurrentRaces`, `TestPGGrantsAndAccess` |
| M1a | grant expiry check removed from `Access` | `TestPGGrantsAndAccess` |
| M1a | owner-role check removed from `Access` | `TestPGGrantsAndAccess` |
| M1a | member cap removed | `TestPGMemberLimitAndReactivation` |
| M1a | expired-grant retirement disabled | `TestPGGrantsAndAccess` |
| M1c | Connect audience check removed from the REST caller | `TestCollabCallerRefusesNonConnectAudience` |
| M1c | principal-mode check removed from the REST caller | `TestCollabCallerRequiresPrincipalMode`, `TestCollabNotPrincipalMode` |
| M1c | agent, relayed and delegated refusal removed | `TestCollabCallerRefusesAgentRelayedDelegatedWrites` |
| M1c | owner-only check removed from writes | `TestCollabOwnerOnlyWritesNeverReachStore` |
| M1d | signer binding removed from the invitation read | `TestPGGetInvitationForAndGrantFor` |
| M1d | digest comparison removed from the confirm POST | `TestCollabPageDigestBinding` |
| M1d | one-time flow `Take` no longer consumes | `TestCollabPageReplayAndBrowserBinding` |
| M1d | callback URL built from a foreign host | `TestCollabPageHostBinding`, `TestCollabPageHappyPaths` and more |
| M1e1 | second "must open" block dropped from request tools | `TestCollabRequestToolsCarryMustOpenNoteEveryCall` |
| M1e1 | `decide_url` checked by prefix only | `TestCollabDecideURLOnlyFromRESTWithConnectPrefix` |
| M1e1 | `CheckRedirect` removed from the loopback client | `TestConnectCallHelperProperties` |
| M1e1 | `apiToken` fallback restored | `TestConnectCallHelperProperties` |
| M1e1 | empty-token check removed | `TestConnectCallHelperProperties` |
| M1e1 | a main-registry tool added to the Connect registry | `TestConnectRegistryExactToolSet`, `TestConnectRegistryIsolationAndLoopback`, `TestEveryToolDeclaresBothHintsInSource` |
| M1e1 | `connectAudienceMiddleware` dropped | `TestConnectRegistryIsolationAndLoopback` |
| M1e1 | `url.PathEscape` dropped | survives, by design (see below) |
| M1e2 | store-nil case dropped from `deriveConnectReady` | `TestConfigureConnectNeverReadyWithoutStore`, `TestDeriveConnectReady` |
| M1e2 | store-error case dropped | `TestDeriveConnectReady` |
| M1e2 | both store guards dropped | `TestConfigureConnectNeverReadyWithoutStore`, `TestDeriveConnectReady` |
| M1e2 | principal-mode case dropped | `TestConnectBootNotPrincipalMode`, `TestDeriveConnectReady` |
| M1e2 | enabled case dropped | `TestDeriveConnectReady` |
| M1e2 | "needs a database" config rule dropped | `TestConfigValidateCollabNeedsDB` |
| M1e2 | pages options ignore readiness | `TestCollabPagesOptions` |
| M1e2 | pages options ignore the UI flag | `TestCollabPagesOptions` |
| M1e2 | readiness forced true | `TestConfigureConnectIsNotReadyByDefault`, `TestConfigureConnectNeverReadyWithoutStore`, `TestConnectBootDarkByDefault`, `TestConnectBootNotPrincipalMode` |

The one survivor, dropping `url.PathEscape` alone, is an equivalent mutation: every
path variable is already restricted by the id regular expressions, and dropping the
id shape check fails its own tests. The escape stays as a second line of defence.
