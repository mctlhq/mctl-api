# Orchestrator DevLoop principal

`service:mctl-orchestrator-devloop` (mctl-api#963) lets the Codex orchestrator
on the Mac mini start a DevLoop for an issue it has triaged, and read that loop
back, without a human relaying the start. It cannot approve a proposal: that
stays a human admin's decision (#571), made on the DevLoop decide page
(docs/principals.md, "Decide page only").

## Authentication

The principal is a ZITADEL machine user, verified by the existing federated
OIDC path (`MCTL_OIDC_PROVIDERS`). Its JWT-profile key stays on the mini; the
bearer the API sees is a short-lived access token. The verified
`(MCTL_ORCHESTRATOR_DEVLOOP_PROVIDER, MCTL_ORCHESTRATOR_DEVLOOP_SUBJECT)` pair
is mapped to this principal ahead of the generic OIDC user, so whatever groups
the token carries are dropped. The principal is provisioned as kind `service`;
disabling that principal refuses it like any other.

Its token carries the MCTL API project id in `aud`, not the client id the
`zitadel` entry enforces: a machine user signing in with its own key gets no
application's client id. The entry therefore lists that project id under
`subject_audiences` for this machine user's subject only (docs/federation.md);
adding it to `audiences` would accept the project audience from every ZITADEL
client.

Both variables must be set. A provider naming a built-in namespace (`service`,
`github`, `github-actions`, `dev`, `dex`, `agent`, `principal`) disables the
mapping, and a customer identity is never mapped.

## What it may call

`orchestratorDevLoopGate` runs before every handler, `/mcp` included:

| Request | Answer |
|---|---|
| `POST /api/v1/agents/dev-loop/start` for a repository on `MCTL_ORCHESTRATOR_DEVLOOP_REPOS` | handled (the Temporal path) |
| the same for any other repository, or with an empty list | 403 `orchestrator_devloop_repo_not_allowed` |
| a malformed start (bad JSON, no or invalid `issue_url`) | 400, audited as `orchestrator_devloop_invalid_request` |
| `GET /api/v1/agents/dev-loop/dev-loop-mctlhq-<repo>-<n>` for an allowed repository | handled |
| the same for any other repository | 403 `orchestrator_devloop_repo_not_allowed` |
| `GET /api/v1/whoami` | handled |
| `POST /api/v1/agents/dev-loop/{id}/approve` | 403 `orchestrator_devloop_approve_forbidden` |
| `/api/v1/operations/mctl-agents-investigate/...` (the `use_temporal=false` path) | 403 `orchestrator_devloop_temporal_required` |
| anything else, `/mcp` and encoded paths included | 403 `orchestrator_devloop_route_not_allowed` |

Repositories match exactly and case-sensitively: the workflow id keeps the
issue URL's case, so `mctlhq/MCTL-API` is refused rather than starting a second
loop beside `mctlhq/mctl-api`'s.

Every request the API reaches past authentication and the gate writes exactly
one record of its outcome; a 429 from the rate limiter, which runs after the
gate, is not audited. A refusal, a read and
`whoami` write an `orchestrator-devloop.request` row (`allowed` or `denied`,
with the code). An admitted start writes no gate row; the handler records it:
the usual `dev-loop-start` row when it reaches Temporal, or a `denied`
`orchestrator-devloop.request` row when it is refused, malformed or the control
plane is unavailable.

## Abandoned loops

The orchestrator never restarts a DevLoop a person abandoned. Its start uses
the same composition as a roadmap wave: an abandoned loop answers
`already_exists` and nothing starts. An admin's start through the same route
still restarts a loop abandoned before implement (mctl-api#640).

## Receipt gate

The agent receipt gate (mctl-api#723) guards governed MCP tool calls of agent
principals. This principal is not an agent and never reaches `/mcp`, so the
receipt gate does not apply to it; the route gate above is the whole decision,
and `TestOrchestratorDevLoop_GateRefusals` pins `/mcp` as refused.

## Advisory proposal review eligibility

`PROPOSAL_REVIEW_MODE` defaults to `off`. Slice 1 adds an `observe` planner and
an advisory panel on the MFA decide page. The planner pins public issue
evidence and proposal files before staging a job in the evidence database.
No route hands these jobs to an external reviewer in this slice. When the
evidence store is configured, `off` still records verified DevLoop starts
for later eligibility checks.

The planner uses `PROPOSAL_REVIEW_REPOS` or `PROPOSAL_REVIEW_LABEL`, together
with `PROPOSAL_REVIEW_INITIATOR_PRINCIPALS` and
`PROPOSAL_REVIEW_INITIATOR_GITHUB_IDS`. Populate initiator lists through
secrets. A start that was not proven by an API-generated Temporal memo, an
incomplete read, or an issue that cannot be read anonymously cannot stage a
job. The issue and label history calls are anonymous. The pinned GitOps
proposal is read from GitHub and checked against the grant's artifact hash.
Label matching is case-insensitive. A grant first checked without an
eligibility match stays ineligible if a label is added later.

Failed or duplicate grant checks are retried no sooner than 15 minutes.
The planner shares a budget of 20 anonymous GitHub requests per UTC hour
across replicas. When the budget runs out it stops that sweep, leaving
unchecked grants eligible. MFA reads have independent access to the
remaining upstream quota.

The panel appears only after MFA. Its verdict is advisory, and approve and
reject proceed through the existing decision handlers. A separate rollout
decision is required before setting `observe` in deployment configuration.
