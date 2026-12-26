# Federation registry (slice A)

mctl-api#374, slice A. This is the boundary that turns a verified bearer
token into `(provider, issuer, subject)` plus claims, one step *before* the
canonical principal model ([docs/principals.md](principals.md)). It exists so
that adding or replacing an identity provider is a configuration change to
`internal/auth`, not an edit to `auth.Middleware`.

Authorization and tenant resolution are **unaffected**: `User.ID` /
`User.Groups` / `IsAdmin` still decide access, `ADMIN_USERS` and gitops
tenant membership are untouched, and nothing here changes who counts as an
admin or a tenant member. That is mctl-api#377. This registry only relocates
*how a token is verified* behind a named seam.

The audience flag day — flipping `audience_enforcement` to `enforce` for Dex
and deleting the legacy shim — is its own separately approved follow-up
issue (slice D), because it is the only step in this area that can refuse a
production boot. Nothing in this document authorizes that step.

## Why: one middleware, four token types, an unverified peek

Before this change, `auth.Middleware` decided which verifier ran with a
literal `if/else if` chain, keyed on an **unverified** peek at a JWT's `iss`
claim. There was exactly one OIDC verifier (Dex), bound to one issuer, whose
audience check was silently skipped when `DEX_CLIENT_ID` was empty. Adding a
second identity provider meant editing that chain.

## The contract

```go
// Verified is everything a provider may assert. It has no field able to
// express "speaking for someone else": that is the non-impersonation
// invariant of this boundary, enforced by the type, not by review.
type Verified struct {
    Identity Identity // Provider, Issuer, Subject, Display, Kind
    Claims   Claims   // Groups, GitHubID
}

type Provider interface {
    // Name is the registry key AND the external_identities.provider value
    // this provider's Verified.Identity.Provider must equal.
    Name() string
    // Claims decides routing only, from cheap unverified inspection.
    Claims(t tokenShape) bool
    // Verify proves the token and returns the identity it proves.
    Verify(ctx context.Context, raw string) (*Verified, error)
}
```

`tokenShape` is opaque-vs-JWT plus the JWT's **unverified** `iss`, computed
once per request. It is routing information only: a provider's `Claims`
method must never derive identity, kind, groups or trust from it — only
`Verify`, after checking the signature, may do that.

`Registry.Verify(ctx, raw)`:

1. constant-time match against every static-secret provider, in order:
   `MCTL_AGENT_SERVICE_TOKEN`, each surface token
   (`MCTL_SURFACE_TELEGRAM_TOKEN` / `MCTL_SURFACE_PORTAL_TOKEN`),
   `MCTL_USAGE_WRITER_TOKEN`, `MCTL_EVIDENCE_WRITER_TOKEN`,
   `MCTL_REGISTRY_PUBLISHER_TOKEN`;
2. for a JWT, exact match of the unverified `iss` against an issuer index
   built from every JWT-routed provider's own declared issuer (the local
   OAuth server's `BaseURL`, each configured OIDC provider's `issuer`);
3. otherwise the single registered opaque-token provider (the GitHub PAT
   validator);
4. no provider claims the token → 401 and
   `federation_token_verifications_total{provider="none",result="unclaimed"}`.

There is deliberately **no** "try every provider" fallback. Once a JWT or
opaque candidate is chosen, a verification failure is final: a token whose
unverified `iss` names provider A but is signed by provider B's key is
refused, never re-routed to B.

After a provider answers, the registry enforces the provider contract before
the result is used:

- `Verified.Identity.Provider` must equal the provider's own `Name()` — a
  provider may only mint identities in its own namespace. The one modelled
  exception is the local-OAuth provider, whose declared namespace is
  `github` by design (it mints only for a login the GitHub OAuth callback
  already verified), not derived.
- `Verified.Identity.Subject` must be non-empty unless
  `Identity.GitHubLoginOnly()`.
- `Verified.Identity.Kind` must be one of `auth.KindHuman`, `auth.KindAgent`,
  `auth.KindService`.

A violation is refused with 401, logged, and counted in
`federation_provider_contract_violations_total{provider}` — this metric
should read zero forever; non-zero means a provider returned an identity
outside its namespace.

`*auth.User` is built in exactly one new place, the unexported
`userFromVerified` in `internal/auth/oidc.go`, from the provider's declared
namespace and the identity it proved — never from token claims directly.
This is what keeps `User`'s discriminating fields (`service`, `githubLogin`,
`surface`, `usageWriter`, `actingPrincipal`, `relaySurface`, ...) unforgeable
by a provider: they stay unexported, set only by constructors inside package
`auth`.

## Non-impersonation

`Verified` has no field able to express an acting principal, a relay
surface, or an on-behalf-of subject. A token's `act`, `on_behalf_of` or any
vendor-equivalent claim is simply never read by any provider in this
package. The two existing on-behalf paths are untouched and stay outside
this boundary entirely: the `mctl-agents-approve` `approver` input (gated on
`IsService()`) and the surface relay (`auth.NewRelayedUser`, reachable only
from `internal/api/handlers_surface_identity.go`).

## Registry invariants (refused at boot)

- **Duplicate provider name** among JWT-routed providers (the local-OAuth
  provider and every configured OIDC entry, including the legacy Dex shim).
- **Duplicate normalized issuer** among the same set (trailing `/`
  stripped): two providers claiming one issuer would make routing
  order-dependent.
- **Reserved provider name**: `github`, `service`, `dev`, `agent`,
  `github-actions` may never
  be used by a *configured* `MCTL_OIDC_PROVIDERS` entry. `agent` is reserved
  because mctl-api#376 introduces `auth.ProviderAgent = "agent"` for
  delegated agent identity — a federation provider must never be able to
  mint an `(agent, ...)` identity ahead of that work landing. (The
  local-OAuth provider is the one built-in exception allowed to declare
  `github` — see above — and the GitHub Actions provider the one allowed to
  declare `github-actions`, see "GitHub Actions" below.) `dex` is **not**
  reserved: it is how an operator
  replaces the legacy shim while keeping existing `external_identities`
  rows (`provider='dex'`) resolving.
- **Collision with a registered surface name** (`telegram`, `portal`,
  `internal/surfaceid`): both write into the same
  `external_identities.provider` namespace, so a provider named after a
  surface would collide with identities mirrored from surface links.
- **More than one opaque-token provider**: an opaque token carries nothing
  to route on, so there can be at most one (the GitHub PAT provider).
- **`grant_groups` on the trusted Dex slot** (an entry named `dex` on
  `DEX_ISSUER_URL`), whether `true` or `false`: that slot always passes its
  groups unfiltered, so the field would be silently ignored there.

## Configuration: `MCTL_OIDC_PROVIDERS`

A JSON array, parsed by `auth.ParseOIDCProviders` and validated in
`config.validate` (same style as `OAUTH_PREREGISTERED_CLIENTS`):

```json
[
  {
    "name": "dex",
    "issuer": "https://ops.mctl.ai/api/dex",
    "audiences": ["mctl-api"],
    "audience_enforcement": "audit",
    "subject_claim": "sub",
    "display_claims": ["preferred_username", "email", "sub"],
    "groups_claim": "groups",
    "kind": "human"
  }
]
```

| Field | Required | Default | Notes |
|---|---|---|---|
| `name` | yes | — | The provider's identity namespace; must not repeat, be reserved, or collide with a surface name. |
| `issuer` | yes | — | Matched exactly against the token's `iss`, both for routing and by the underlying verifier. Must not repeat (normalized) across providers. |
| `audiences` | yes | — | Non-empty. The `SkipClientIDCheck` escape hatch is not reachable from this variable — every explicit entry validates an audience. |
| `audience_enforcement` | no | `enforce` | `audit` accepts a mismatched token and counts `federation_audience_mismatch_total{provider}`; `enforce` refuses it. |
| `subject_claim` | no | `sub` | Claim that becomes `Identity.Subject`. |
| `display_claims` | no | `["preferred_username","email","sub"]` | Tried in order for `Identity.Display` — this reproduces the pre-registry Dex fallback as configuration, the concrete meaning of "swappable". |
| `groups_claim` | no | `groups` | Claim read for groups: an array of strings, or (outside the trusted Dex slot) an object whose keys are the group names (ZITADEL's `urn:zitadel:iam:org:project:roles`). Any other shape, or non-string array elements, counts in `federation_groups_claim_unreadable_total{provider}` and is dropped. It reaches `User.Groups` only for the trusted Dex slot or when `grant_groups` is on (see "Groups" below). |
| `kind` | no | `human` | One of `human`, `agent`, `service`. |
| `grant_groups` | no | `false` | Whether this entry's groups reach `User.Groups`, i.e. grant tenant access. Off: the claim is dropped and counted in `federation_groups_withheld_total{provider}`. On: kept, with `admins` still stripped. Refused at boot on the trusted Dex slot. See "Groups" below. |
| `customers_org_id` | no | — | The ZITADEL organization of self-service customer accounts (digits; `human` entries only; at most one entry). When set, every token from this entry must carry `urn:zitadel:iam:user:resourceowner:id` or it is refused (except a listed `service_subjects` machine user, which skips this), and a customers token resolves by its proven GitHub id. See "Self-service customers" below. |
| `subject_audiences` | no | — | Extra accepted audiences for single verified subjects, as `{"<subject>": ["<audience>", ...]}` (not on `dex`, and only with the default `subject_claim` `sub`: a mutable claim such as email could be taken by another user). A ZITADEL machine user signing in with its own key (JWT profile) gets only the project id in `aud`, never the client id this entry enforces. Listing the project id in `audiences` would accept it from every client that requests the project audience scope, so any relying party could replay its users' tokens here; keyed by subject, it holds for that machine user alone. Signature, issuer and expiry are checked as for every token. Used by the orchestrator DevLoop principal (docs/orchestrator-devloop.md). |
| `service_subjects` | no | — | Exact machine subjects that resolve to `kind: service` on this otherwise `human` entry, as `{"<subject>": "<audience>"}`, each pinned to the one audience it must present (also in `audit` mode). For a ZITADEL machine user (JWT profile) that must be a service identity, e.g. the Glovo consent reader, without converting the human ZITADEL entry or adding a second entry on the same issuer (refused). Rules: exact match only (no wildcard, no padding, no empty subject or audience); never derived from token claims, so a human subject of the issuer cannot become a service; such an identity carries no groups even with `grant_groups`; refused at boot on `dex`, on a `kind` other than `human`, with a `subject_claim` other than `sub`, when empty, when a subject repeats, when a subject is also a `subject_audiences` key, and when the same subject is listed on two entries. It may share an entry with `customers_org_id` (see "Threat model" below). Unset: no behaviour change. |

A malformed value, an entry missing `audiences`, an invalid
`audience_enforcement` or `kind`, a reserved or surface-colliding name, or two
entries sharing a name or a normalized issuer all refuse startup, naming the
offending entry — unless `MCTL_FEDERATION_DISABLED` is on (below).

### The legacy Dex shim

Unset `MCTL_OIDC_PROVIDERS` (or an array with no entry named `dex`)
reproduces today's single-Dex configuration exactly, synthesized from
`DEX_ISSUER_URL` / `DEX_CLIENT_ID`:

- `DEX_CLIENT_ID` set → `audiences: [DEX_CLIENT_ID]`, `audience_enforcement:
  enforce` (library-equivalent to the pre-registry `ClientID` check).
- `DEX_CLIENT_ID` empty → no audience decision is computed at all;
  `federation_audience_check_skipped_total{provider="dex"}` is incremented
  on every verification, and a startup warning names the variable to set.

If an explicit `MCTL_OIDC_PROVIDERS` entry is **named `dex`**, the shim is
**not** synthesized — the explicit entry supersedes it, whatever its issuer.
Boot logs which of the two is active. The name is the identity namespace, so
this is how an operator replaces the shim: keep `name: "dex"` and change the
entry's `issuer` / `audiences` (existing `external_identities` rows with
`provider='dex'` keep resolving), or add a second entry under a new name and
migrate users by linking. An entry under any other name on the Dex issuer
does not replace the shim: both would claim one issuer, and boot is refused
with a duplicate-issuer error naming both.

Which of these keeps the `admins` group is a separate, narrower rule. A
`dex` entry on the **same** issuer as `DEX_ISSUER_URL` (the audit canary
below) keeps Dex's unfiltered groups exactly as the shim does, because the
operator already trusts that issuer. A `dex` entry repointed at **any other**
issuer is a new trust decision: like every other `MCTL_OIDC_PROVIDERS` entry,
its groups are withheld unless it sets `grant_groups: true`, and even then
`admins` is stripped (see "Groups" below).

An unreachable OIDC issuer at boot — for either the shim or an explicit
entry — is **not** one of the conditions that refuses startup. It is logged
and that one provider is simply omitted, the same graceful degradation Dex
init failure has always had.

### Groups

`User.Groups` is still the authorization input: `IsAdmin` reads `admins`
from it and `HasTenantAccess` reads tenant names from it. A groups claim from
a newly federated identity provider would therefore grant tenant access the
moment a group is named like a tenant. Until mctl-api#377 moves
authorization onto principals, every `MCTL_OIDC_PROVIDERS` entry other than
the trusted Dex slot is fail-closed:

| Provider | Groups reaching `User.Groups` |
|---|---|
| Legacy shim, or `dex` on `DEX_ISSUER_URL` | The claim, unfiltered (`admins` included) — unchanged from before the registry. |
| Any other entry, `grant_groups` unset or `false` | None. A non-empty claim is counted in `federation_groups_withheld_total{provider}`. |
| Any other entry, `grant_groups: true` | The claim with `admins` stripped. |

The identity itself is unaffected: the caller is still authenticated, keyed
on `(provider, issuer, sub)` in `external_identities`, and resolved to a
principal. It simply holds no tenant and no admin access through this path.

Principal mode (mctl-api#377, `TENANT_AUTHZ_MODE`, see
[principals.md](principals.md#tenant-membership-by-principal-377)) removes
provider groups from authorization altogether: membership is read from
GitOps by the caller's principal id. Until it is switched on, this table
holds.

## GitHub tokens as the bearer (mctl-api#525)

The only check a raw GitHub token gets is GitHub's `GET /user`, which answers
200 for any token that acts for a user: a personal access token of any scope,
including a read-only one, and the user token of any OAuth or GitHub App the
person authorized. `GITHUB_BEARER_MODE` limits what such a token may do:

| Mode | Platform admin | Everyone else |
|---|---|---|
| `deny-admin` (default) | 401 | accepted |
| `deny` | 401 | 401; no unknown bearer is sent to GitHub |
| `observe` | accepted | accepted |

"Platform admin" is the final answer in the configured `TENANT_AUTHZ_MODE`
(`ADMIN_PRINCIPALS` in principal mode, `ADMIN_USERS` otherwise). The policy
covers REST and `/mcp`, with or without `MCTL_FEDERATION_DISABLED`. Sign-in
through GitHub, identity linking, local OAuth JWTs, ZITADEL, GitHub Actions
OIDC and static tokens are not affected.

`github_bearer_decisions_total{kind,admin,decision}` counts every request a
GitHub token authenticated: `allowed`, `would_deny` (the next stricter mode
refuses it) or `denied`. Each `would_deny` and `denied` also logs `github
bearer token <decision>` with `login`, `kind`, `admin`, `user_agent` and
`path`, not deduplicated. In `deny` mode a GitHub token is no longer verified,
so it shows only as `federation_token_verifications_total{provider="none",result="unclaimed"}`.
A request refused with 503 because principal authorization was unavailable is
counted as `would_deny` with `admin="unknown"`.

Before setting `deny`, `decision="would_deny"` under `deny-admin` has to reach
zero. `observe` gives admin back to every GitHub token of an admin; use it only
to roll back.

## ZITADEL (mctl-api#434)

ZITADEL is the MCTL human identity provider (mctlhq/.github#157). It enters
here as one more `MCTL_OIDC_PROVIDERS` entry, not as a broker in front of
every request: service tokens, local MCP OAuth JWTs and GitHub PATs are still
verified by mctl-api itself, and the Dex shim keeps running next to it. No
new verifier code: the entry is configuration.

```json
[
  {
    "name": "zitadel",
    "issuer": "https://auth.mctl.ai",
    "audiences": ["<client id of the mctl-api application in ZITADEL>"]
  }
]
```

- **Audience is enforced from day one.** `audience_enforcement` is left at
  its `enforce` default and must not be set to `audit` for this entry: the
  audit mode exists only to canary the *existing* Dex traffic, and there is
  no existing ZITADEL traffic to protect. A token ZITADEL signed for another
  application (or carrying only the project id) is refused with 401 and
  counted in `federation_audience_rejected_total{provider="zitadel"}`.
  ZITADEL puts the project id and the client ids of the project's
  applications in `aud`; only the configured client id is accepted.
- **Tokens must be JWTs.** ZITADEL issues opaque access tokens unless the
  application's token type is set to JWT; an opaque token is routed to the
  GitHub PAT provider and fails there. ID tokens are always JWTs.
- **Identity.** `external_identities` rows are keyed on
  `('zitadel', 'https://auth.mctl.ai', <ZITADEL user id>)`. `User.ID` is
  `preferred_username` (the ZITADEL login name), falling back to `email`,
  then `sub`. It never reads as a GitHub-proven login, so `ADMIN_USERS` and
  GitHub-login tenant resolution never apply to it.
- **No authorization from ZITADEL.** `grant_groups` stays unset: neither a
  `groups` claim nor ZITADEL project roles
  (`urn:zitadel:iam:org:project:roles`) grant tenant or admin access until
  mctl-api#377.
- **Name and issuer are permanent.** `zitadel` is the
  `external_identities.provider` value; renaming the entry, or changing the
  issuer (for example a custom domain), orphans every linked identity.

Rollout is a production canary (mctl-api has no staging): add the entry,
then watch `federation_token_verifications_total{provider="zitadel"}` by
`result` and `federation_audience_rejected_total{provider="zitadel"}` —
a non-zero rejection rate means a client is requesting tokens for the wrong
application. Dex traffic (`provider="dex"`) must be unchanged. Rollback is one
env change: remove the entry from `MCTL_OIDC_PROVIDERS` (or unset the
variable if it is the only one). ZITADEL tokens are then unclaimed (401) and
nothing else changes. If `auth.mctl.ai` is unreachable at boot, the entry is
logged and omitted; mctl-api still starts.

### Self-service customers (mctl-web site onboarding, stage C0)

A customer signs in to ZITADEL with GitHub and lands in the organization
`customers`. The identity hook (`docs/zitadel-identity-hook.md`) records the
GitHub numeric id the IdP proved and issues it as `mctl:github_id`, next to
`mctl:org`, `mctl:idp` and `mctl:github_login`. With `customers_org_id` set on
the ZITADEL entry:

- **The organization must be observable.** A token without
  `urn:zitadel:iam:user:resourceowner:id` is refused (401): an organization
  that could not be read is never taken to be "not customers". Clients must
  request the scope `urn:zitadel:iam:user:resourceowner`; mctl-api's own
  OAuth sign-in does whenever `customers_org_id` is set.
- **A customer is keyed on GitHub, never on a login.** The principal is the
  one holding the GitHub identity `('github', '', <github_id>)`, provisioned
  on first sight; the ZITADEL identity is then linked to it. A reused GitHub
  login therefore never reaches another person's principal. A ZITADEL subject
  already linked elsewhere, or a GitHub id whose principal already has
  another live ZITADEL identity, is a conflict (409 on the sign-in page and
  the portal route) for an admin to merge, never a guess.
- **Unproven is refused.** A customers token with `mctl:refused`, or without
  a well-formed `mctl:github_id` and `mctl:github_login`, `mctl:org=customers`
  and `mctl:idp=github`, is refused (401 bearer, 403 sign-in and portal
  route). It never falls back to the ZITADEL-only principal.
- **No groups.** A customer's groups claim is dropped even with
  `grant_groups`; access comes from GitOps entries naming the principal.
- **An explicit entry.** mctl-api's OAuth chooser offers customers
  "Sign in with GitHub" once `ZITADEL_HOOK_GITHUB_IDP_ID` is also set; it
  sends ZITADEL the customers organization and GitHub IdP scopes
  (`docs/principals.md`, "Customer entry").
- **Principal mode only.** The OAuth sign-in refuses a customer (403) unless
  `TENANT_AUTHZ_MODE=principal`: outside it a token is authorized by a GitHub
  login and its groups, which a customer has none of.
- Users of every other organization are unaffected.

`customers_org_id` must equal `ZITADEL_HOOK_CUSTOMERS_ORG_ID` when both are
set, or the boot is refused.

The portal resolves a customer with `POST /api/v1/surface-principals/zitadel`
(see `docs/principals.md`).

#### Google customers (mctl-api#1079, slice 2)

A customer may sign in with Google instead. The identity hook then issues
`mctl:idp=google` and `mctl:google_sub` (the Google subject) and no
`mctl:github_*` claim (`docs/zitadel-identity-hook.md`, "Google").

- **Dark by default.** A Google customer is accepted only when
  `ZITADEL_HOOK_GOOGLE_IDP_ID` is a ZITADEL resource id, differs from
  `ZITADEL_HOOK_GITHUB_IDP_ID`, and `ZITADEL_HOOK_CUSTOMERS_ORG_ID` equals
  the entry's `customers_org_id`. The same condition decides the OAuth
  chooser's "Sign in with Google" and the bearer path (only the entry of
  that organization accepts Google tokens). Otherwise a Google token is
  refused as unproven, exactly as before. zitadel-iac writes the id only
  while `customers_google_idp_enabled` is on, so a release is inert until
  that flip.
- **Keyed on the Google subject.** The principal is the one holding
  `('google', '', <sub>)`, provisioned on first sight, then linked to the
  ZITADEL identity, as for GitHub. The provider name `google` is reserved:
  no `MCTL_OIDC_PROVIDERS` entry may use it. A Google identity has no
  display name (the token carries neither email nor name) and never an
  issuer, so the namespace has one row per subject.
- **Separate from GitHub.** A Google subject and a GitHub id with the same
  digits are different principals. Linking is off in ZITADEL, so a person
  who signs in once with each gets two customers accounts and two
  principals; a ZITADEL subject already linked to a GitHub customer is a
  conflict (409), never re-keyed.
- **Mixed tokens are refused.** A Google token with any `mctl:github_*`
  claim, or a GitHub token with `mctl:google_sub`, is unproven.
- **Portal resolution (slice 3).** `POST /api/v1/surface-principals/zitadel`
  accepts a Google customer under the same condition and answers
  `provider: "google"` and `googleSub` instead of the GitHub fields
  (`docs/principals.md`).
- **Workspaces.** A workspace claim (`POST
  /api/v1/surface-principals/signup-claim`) is keyed on the customer's
  provider: `signup_requests.github_id` for GitHub, `google_sub` for Google,
  never both. Invitations are decided by GitHub login, so there are none
  for Google: a Google customer is admitted by the public flow only, which
  is on when `ZITADEL_HOOK_CUSTOMER_CREATE_GOOGLE_SUBS` is exactly `*`,
  Google customers are accepted and `SIGNUP_PUBLIC_WORKSPACES` is exactly
  `true`. It spends the same slot budget as GitHub claims. The same flag
  gates the GitHub public flow: an open creation allowlist alone creates
  accounts, never workspaces. A Google creation allowlist grants an account, not a workspace,
  and no Google subject joins the GitHub pilot cohort. A principal holding
  both a GitHub and a Google identity is refused as ambiguous.
- **Deletion.** A Google customer's deletion manifest names its Google
  subject and no GitHub login (`google_sub` in the manifest; stored as
  `google:<sub>` in `customer_deletions.github_id`, so the existing
  one-active-deletion index covers both providers, and a release without
  Google support never progresses a Google row). The IdP check expects one
  link to the Google IdP (`ZITADEL_HOOK_GOOGLE_IDP_ID`) naming that subject;
  while it is unset, a Google deletion fails closed there. The site's
  sessions are revoked by `{google_sub, subject}`, the signup reservation is
  released by `google_sub`, and the identity hook refuses to re-create the
  Google account until the deletion is released, as for GitHub.
- **Not yet everywhere.** A Google customer has no GitHub login, so routes
  that act as the caller's GitHub login (repository sync) answer as for any
  principal without one. The portal's cleanup and lifecycle calls receive an
  empty `login` for a Google customer.

## GitHub Actions: CI deploys (mctl-api#530)

A tenant's CI deploys with the job's own GitHub Actions OIDC token instead of
a personal access token. The token proves which repository, event and ref the
job ran for and expires within minutes. The principal it yields can do
exactly one thing: deploy a new tag of the component registered to that
repository.

### Configuration: `MCTL_GITHUB_ACTIONS_OIDC`

Off unless set. When it is unset, a GitHub Actions token is unclaimed (401).

```json
{
  "audience": "https://api.mctl.ai",
  "repository_owners": ["mctlhq"],
  "repository_owner_ids": ["123456"],
  "branches": ["refs/heads/main"]
}
```

| Field | Required | Meaning |
|---|---|---|
| `repository_owners` | yes, non-empty | GitHub owners (org or user logins) whose repositories may deploy. Case-insensitive. |
| `audience` | no, default `https://api.mctl.ai` | The token's `aud` must contain it. Always enforced; there is no audit mode. |
| `repository_owner_ids` | no | When set, `repository_owner_id` must also be one of these immutable ids. |
| `branches` | no, default `["refs/heads/main"]` | Full branch refs a token may come from. Tags (`refs/tags/*`) are always accepted. No wildcards. |

These all refuse startup: a malformed value, `null`, an unknown field, a
missing or empty `repository_owners`, or a branch that is not a full
`refs/heads/...` ref. The exception is while `MCTL_FEDERATION_DISABLED` is on.

The issuer is fixed: `https://token.actions.githubusercontent.com`, with its
JWKS read through OIDC discovery. If discovery fails at boot, the provider is
left out and logged, the same as an unreachable `MCTL_OIDC_PROVIDERS` entry.

### Token policy

The policy runs after the signature, expiry and audience checks. Every rule
fails closed; a missing or non-string claim is a refusal.

- `repository`, `repository_id`, `repository_owner`, `repository_owner_id`,
  `event_name`, `ref` and `ref_type` must all be present. The ids must be
  numeric, and `repository` must be `<repository_owner>/<name>`.
- `repository_owner` must be in `repository_owners`, and its id must be in
  `repository_owner_ids` when that is set.
- `event_name` must be `push`, `workflow_dispatch` or `release`.
  `pull_request` and `pull_request_target` are refused because they run fork
  and unmerged code. Every other event is refused too: `schedule`,
  `workflow_run`, `issue_comment` and the rest can be steered by people
  without write access.
- `ref` must be a tag (`ref_type: tag`, `refs/tags/<something>`) or one of
  `branches` (`ref_type: branch`).

Each refusal logs `github actions token refused` with a `reason` (`issuer`,
`audience`, `claims`, `owner`, `owner_id`, `event`, `ref`). It counts as
`federation_token_verifications_total{provider="github-actions",result="invalid"}`.

### The principal

| Field | Value |
|---|---|
| Identity | provider `github-actions`, issuer as above, subject = `repository_id` (immutable), kind `service` |
| `User.ID` / display | `ci:<owner>/<repo>`, lowercased; this is what the audit log records. The Workflow's `mctl.ai/user` label carries a label-safe form of it (`ci.<owner>.<repo>-<hash>`). |
| Groups | none: no tenant membership and no admin, whatever the token carries |

### What it may call

- **Route gate** (`ciPrincipalGate`). Every route except
  `POST /api/v1/operations/deploy-service/execute` and
  `GET /api/v1/ci/build-repo-binding` answers `403 ci_route_not_allowed`.
  That includes `/mcp`, every other read and every other operation. An
  encoded path is refused.
- **Request policy** (`authorizeCIDeploy`, on the raw request before
  defaults). This replaces the tenant role check for this principal only.
  Every refusal is a `403 ci_deploy_denied` (or 503, see below) and an audit
  entry with `status=denied`.
  - `action` must be `deploy`. `onboard` and `update-config` are refused.
  - Parameters are limited to `action`, `team_name`, `component_name`,
    `dockerfile_repo`, `git_tag` and `dockerfile_path`. Any other parameter
    is refused: env vars, secrets, `clear_*`, host, port, scaling, database,
    template, `image_tag`.
  - `git_tag` is required and must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`.
    Any tag of the repository may be deployed: the token's ref is not tied
    to it.
  - `dockerfile_path`, if sent, must be a relative path inside the
    repository with no `.`, `..` or empty segments.
  - `dockerfile_repo` must equal the token's `repository`.
  - The component's `github.com/source-repo` annotation must equal it too.
    The annotation lives in
    `platform-gitops/services/<team>/<component>/catalog-info.yaml` and is
    written by the `onboard` action, which only a tenant developer can run.
    That annotation is the registration.
  - All comparisons are case-insensitive.
  - The component missing, its file missing, or the annotation missing gives
    403.
  - A checkout that cannot be read, a symlink or non-regular entry on the
    path, or a file that does not parse gives 503. "Could not read" is
    neither "not registered" nor "matches".

### Residual risk: repository names are mutable

mctl-api stores no repository ids, and the registration records the
repository by name. Two things contain what that allows:

1. **The owner allowlist.** Under an org owner, only org members can create a
   repository with a freed name.
2. **`repository_owner_ids`.** This covers the owner account itself being
   renamed or deleted and its login re-registered.

Every deploy is attributed to the immutable `repository_id`, so a recreated
repository shows up as a new principal.

### CI usage

```yaml
deploy:
  if: github.event_name == 'push' && github.ref == 'refs/heads/main'
  runs-on: ubuntu-latest
  permissions:
    contents: write   # push the tag
    id-token: write   # mint the OIDC token
  steps:
    # ... compute and push TAG as before ...
    - name: Trigger mctl deploy-service
      run: |
        set -euo pipefail
        TOKEN=$(curl -fsS -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
          "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=https://api.mctl.ai" | jq -r .value)
        curl -fsS -X POST https://api.mctl.ai/api/v1/operations/deploy-service/execute \
          -H "Authorization: Bearer $TOKEN" \
          -H "Content-Type: application/json" \
          -d "{\"action\":\"deploy\",\"team_name\":\"<team>\",\"component_name\":\"<service>\",\"dockerfile_repo\":\"${GITHUB_REPOSITORY}\",\"git_tag\":\"${TAG}\"}"
```

No repository secret is needed. The body must stay flat (no nested
`parameters` object) and must not carry any field outside the allowlist.

### The build workflow's repository-binding check

`GET /api/v1/ci/build-repo-binding?team=<team>&repo=<owner>/<name>` answers
whether a GitHub App installation binds that repository to that team. It
exists for one caller: mctl-gitops `build-image.yaml`, which builds images
for components that are not registered yet (an `onboard`). Before this
route, a private repository connected only through the GitHub App could not
be onboarded, because the workflow could see neither the repository nor a
repository PAT.

- Only a GitHub Actions principal whose `job_workflow_ref` is exactly
  `mctlhq/mctl-gitops/.github/workflows/build-image.yaml@refs/heads/main`
  may call it. Every other caller, admins included, gets
  `403 ci_build_binding_denied`. The workflow is dispatched with a token
  that every namespace can read, so the dispatch itself proves nothing; the
  OIDC token proves which workflow file, on which ref, is asking. The
  token's `repository` must also be `mctlhq/mctl-gitops`: a reusable call
  of build-image.yaml from another repository carries the same
  `job_workflow_ref`.
- `team` must be a valid team name and `repo` a full `owner/name`, each
  given exactly once; anything else is a 400.
- 200 `{"team","repo","bound"}`. `bound` comes from the portal's binding
  lookup. A lookup that fails is a 503, never `bound: false`; the workflow
  refuses the build on anything but a 200 with `bound: true`.

## Client identity versus principal identity (CIMD, mctl-api#375)

A grant has two identities that are never merged:

- the **client identity**: which MCP/OAuth client asks for authorization
  (pre-registered, `dcr_...`, a Client ID Metadata Document URL, or an
  allowlisted/loopback client);
- the **principal identity**: the human or service the upstream IdP
  (ZITADEL or GitHub) authenticated, resolved to the canonical `prn_...`.

With `OAUTH_CIMD_ACCEPT=true` an `https://` `client_id` is resolved from the
document at that URL, fetched only from hosts in `OAUTH_CIMD_ALLOWED_HOSTS`
through an SSRF-safe client (`internal/netsafe`: public addresses only,
checked on the resolved address before the connect, no proxy, no redirect,
5 s, 64 KiB). The
document decides `redirect_uri` alone, with one exception: a callback on
`oauth-callbacks.cloudflareaccess.com` is refused even when the document lists
it, because every Cloudflare account shares it. It can never name a principal,
tenant or group, which come from the upstream sign-in only. A CIMD client is shown a
consent page after sign-in on every authorization (single-use token, 5
minutes; `POST /oauth/consent`; outcomes in
`oauth_consent_decisions_total{result}`). The token is the secret. A per-flow
`__Host-mctl_consent_<hash prefix>` cookie, checked before the token is spent,
is a CSRF defence that keeps a cross-site POST from burning the consent and
keeps two tabs apart; it is not a second factor, since its value derives from
the token. Every issued code writes one
`oauth.grant_issued` audit entry: principal in the principal column, client
in parameters (`client_id`, `client_kind`, `client_name`, `redirect_host`,
`upstream`).

Before turning it on, confirm that no live client uses a URL-shaped
`client_id` (an `https://` URL with a path) that is not pre-registered, or
add its host to `OAUTH_CIMD_ALLOWED_HOSTS`. Once accepted, such a client_id is
resolved as a document ahead of `OAUTH_ALLOWED_REDIRECT_URIS` and the
loopback rule; on a host off the allowlist it is refused with `400`, with no
fallback. A pre-registered client keeps its own exact redirect list and never
consults a document.

Accepting and advertising are separate switches. `OAUTH_CIMD_ACCEPT` only
makes the server resolve a URL `client_id`; `OAUTH_CIMD_ADVERTISE` (which
requires it) adds `client_id_metadata_document_supported` to discovery. A
client that prefers CIMD switches to it as soon as it is advertised, and one
whose host is off the allowlist or whose document is refused then gets `400`
with no DCR fallback. So `ACCEPT=true`, `ADVERTISE=false` is the mode for
checking the protocol by hand with a chosen client, and advertising waits
until the allowlist covers every CIMD client in use (mctl-api#693). The
pre-split `OAUTH_CIMD_ENABLED` is retired and refuses startup when set.

A document declares how its client authenticates at `/oauth/token`, and
only two methods are accepted (mctl-api#694):

- `none`: a public client, proven by PKCE alone. It must send no client
  assertion.
- `private_key_jwt` (RFC 7523; ChatGPT uses it): the document also names
  `token_endpoint_auth_signing_alg` (`RS256` or `ES256`) and a `jwks_uri` on
  the `client_id`'s own host. An inline `jwks` is refused. The key set is
  fetched like the document: allowlist, netsafe, size limit, per-host budget,
  cached by `Cache-Control`. The key set shares the host's fetch budget with
  the document. Only public signature keys are admitted (RSA of at least
  2048 bits, EC P-256, `use` absent or `sig`, `key_ops` absent or including
  `verify` or `sign`). An assertion with an unknown `kid` triggers
  at most one refetch per 30 s per set, which is how a rotated-in key is
  picked up.

  Every token request from such a client, both `authorization_code` and
  `refresh_token`, needs `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`
  and a `client_assertion`, and then `client_id` may be omitted. The
  assertion is checked as follows:
  - it is signed with the document's algorithm, whatever its header says, so
    `alg=none` and HS256 confusion are refused;
  - `iss` and `sub` equal the `client_id`;
  - `aud` is exactly one value, the issuer (`https://api.mctl.ai`) or the
    token endpoint URL, compared as exact strings;
  - `exp` is at most 5 minutes ahead; `exp`, `nbf` and `iat` get 60 s of
    skew;
  - `jti` is present and has not been used before. It is recorded in the
    shared flow store (kind `jti`) until `exp` plus the skew, so one
    assertion is accepted once across replicas. A store that cannot record
    it is a `server_error`, never a pass.

A failed client authentication answers `401 invalid_client` and is counted in
`oauth_client_auth_failures_total{grant_type,assertion}`. A document or key
set that could not be fetched, or whose fetch the rate limit refused, observed
nothing about the client and answers `500 server_error`, which the client may
retry. A fetch that failed is remembered for 30 s, the fetch floor, since it
now blocks the client's refreshes as well as its sign-ins. A fetch the rate
limit refused is not remembered at all. A document refused for its content is
remembered for 5 minutes. A key set that was fetched but holds no usable key
is the client's configuration and stays `invalid_client`. The client is authenticated before
the code is redeemed or the refresh token rotated, so a failed attempt
consumes neither. There is no downgrade: the method is read from the
document at consent and recorded on the code, and a code exchanged under
`private_key_jwt` records it on the refresh session, which carries it through
every rotation. Neither is redeemed with `none` after the document changes,
and a refresh token presented that way has its whole family revoked. While CIMD is off, a URL
`client_id` that is not pre-registered is refused at the token endpoint, since
its required method cannot be known. Discovery lists `private_key_jwt` and
`token_endpoint_auth_signing_alg_values_supported` only while
`OAUTH_CIMD_ACCEPT=true`.

These limits are deliberate:

- **Exact hosts.** List one exact host per known client. The fetch budget
  (10 per minute) is per host and shared by every document on it, and a
  `.suffix` entry lets a caller pick hosts and fill the bounded rate map.
- **Unusable redirect entries are dropped.** A well-formed `redirect_uris`
  entry that is neither https nor loopback http (for example a custom
  scheme) is ignored rather than refusing the document; a document left with
  none is refused, and a malformed entry still refuses it. The `redirect_uri`
  of a request must match the accepted set exactly (loopback hosts with any
  port), with no normalisation. A
  refused `redirect_uri` is logged with the dropped entries
  (`oauth: redirect_uri not in the client metadata document`).
- **Loopback is the host spelled exactly `127.0.0.1`, `[::1]` or
  `localhost`.** The check compares text, so other loopback addresses and
  other spellings (`127.000.000.001`, `[::0001]`, `LOCALHOST`, `localhost.`)
  are refused, and `localhost` and `127.0.0.1` never match each other's
  entries. This is stricter than RFC 8252 section 7.3, which allows any
  loopback address. Widen it only for a real native client that needs it.
  `localhost` is accepted for that reason, despite section 8.3: Claude Code's
  document (`https://claude.ai/oauth/claude-code-client-metadata`) lists
  `http://localhost/callback` and sends that form with an ephemeral port.

## `MCTL_FEDERATION_DISABLED`: the kill switch

Same shape as `PRINCIPALS_DISABLED`: any value except an explicit
`false`/`f`/`0`/`no`/`off` (or empty) restores the pre-registry `if/else if`
chain in `auth.Middleware`, unchanged — including its plain (non-constant-
time) service-token compare, which is the one thing this proposal otherwise
fixes (see below). The old chain stays in the tree, exercised by its own
tests, until slice D deletes it.

While the switch is on, `MCTL_OIDC_PROVIDERS` is neither validated nor built
into a registry, so none of the boot refusals above apply. That is what makes
it a rollback for them too: a value that crash-loops the pod (say, an entry
under a new name on the Dex issuer) is recovered by setting the switch alone,
without first editing the provider JSON. The value is validated again the
moment the switch is turned off.

## The one behaviour fix: constant-time static-secret matching

Before this change, `staticServiceUser` compared `MCTL_AGENT_SERVICE_TOKEN`
with a plain `==`, while the surface and usage-writer checks already used
`crypto/subtle.ConstantTimeCompare`. All three now route through one helper:

```go
func secretMatches(configured, presented string) bool {
    if configured == "" {
        return false
    }
    return subtle.ConstantTimeCompare([]byte(configured), []byte(presented)) == 1
}
```

An empty configured secret never matches, and no comparison against the
presented token is even performed in that case. This is a **deliberate,
stated behaviour fix** — the accept/reject outcome is identical for every
input; only the timing signal is removed. It is pinned two ways: a
behavioural table test over `secretMatches`, and a source-scanning test
(`internal/auth/provider_static_test.go`) asserting the new static-secret
path (`provider_static.go`) contains no `==`/`!=` comparison against a
presented token and does reference `subtle.ConstantTimeCompare`.
`oidc.go`'s original `staticServiceUser` keeps its plain `==` deliberately:
it is the pre-registry fallback `MCTL_FEDERATION_DISABLED` restores
wholesale, and is not part of that pin.

## Metrics

| Metric | Labels | Meaning |
|---|---|---|
| `federation_token_verifications_total` | `provider`, `result` (`ok`\|`invalid`\|`unclaimed`) | Every verification attempt through the registry. |
| `federation_verify_duration_seconds` | `provider` | Time spent verifying, per provider. |
| `federation_audience_check_skipped_total` | `provider` | No audience decision was even computed (the legacy shim with an empty `DEX_CLIENT_ID`). |
| `federation_audience_mismatch_total` | `provider` | A decision *was* computed, came out negative, and the token was accepted anyway (`audience_enforcement: audit`) — the canary gate. |
| `federation_audience_rejected_total` | `provider` | A decision was computed, came out negative, and the token was refused (`audience_enforcement: enforce`). Also counted as `result="invalid"` above; this is the audience-only share of it. |
| `federation_provider_contract_violations_total` | `provider` | A provider returned an identity outside its own namespace. Should be permanently zero. |
| `federation_groups_withheld_total` | `provider` | A verified token carried a non-empty groups claim that was dropped because the entry does not set `grant_groups`. What the entry *would* have granted. |
| `federation_groups_claim_unreadable_total` | `provider` | A groups claim could not be fully read (wrong shape, non-string elements, or an object on the trusted Dex slot). Usually a misconfigured `groups_claim`. |
| `github_token_verifications_total` | `kind` (`fine_grained_pat`\|`classic_pat`\|`oauth_app`\|`app_user`\|`app_installation`\|`other`), `result` (`ok`\|`invalid`\|`unavailable`) | Opaque bearer tokens verified by the GitHub provider (mctl-api#525). `kind` is read from GitHub's documented token prefix only. `invalid` means GitHub refused the token (401, or a 403 that is not a rate limit); `unavailable` means the lookup failed (rate limit, timeout, 5xx). The provider is the registry's only opaque fallback, so every non-JWT token no static provider claims lands here: `kind="other", result="invalid"` is mostly not GitHub traffic. Each `ok` also logs `github token verified` with `login`, `kind` and `user_agent`, at most one line per user agent per (login, kind) per hour and at most 4 per window. Not counted on the `MCTL_FEDERATION_DISABLED` path, so the series reads zero there while raw tokens are still accepted. |

`provider` is the provider's namespace, with one exception: mctl-issued
OAuth JWTs (the local-OAuth provider, namespace `github`) are counted as
`provider="mctl_oauth"`, so `provider="github", result="ok"` counts only
raw GitHub tokens accepted as bearers. That series reaching zero is the
gate for retiring `provider_github.go`; `result="invalid"` under `github`
never will, because the GitHub provider is the catch-all for every
unrecognised non-JWT bearer. The name `mctl_oauth` is reserved: a
configured provider of that name is refused at boot.

The two audience counters are deliberately distinct: "we never checked" and
"we checked, it failed, we let it through" are different operational facts,
and only the second can gate a flag day.

## Cut-over order

1. **Slice A (this document).** Registry, behaviour-identical plus the one
   stated constant-time fix. Rollback: `MCTL_FEDERATION_DISABLED=true`.
2. **Production canary, audit mode.** Set `MCTL_OIDC_PROVIDERS` to an
   explicit Dex entry with real `audiences` and `"audience_enforcement":
   "audit"`. Gate for at least 7 days on
   `federation_audience_mismatch_total{provider="dex"} == 0` and
   `federation_token_verifications_total{provider="dex",result="ok"}`
   holding its pre-change rate. Rollback: unset `MCTL_OIDC_PROVIDERS`; the
   shim returns.
3. **Slice D (separate, separately approved issue).** Flip
   `audience_enforcement` to `enforce`, then delete the legacy shim, the
   `SkipClientIDCheck` branch, the retained pre-registry chain and
   `MCTL_FEDERATION_DISABLED`. The only step that can refuse a production
   boot.

Not covered by this document (explicitly out of scope for slice A, see
mctl-api#374's requirements/design records):

- Carrying the numeric GitHub id into local OAuth JWTs (slice B).
- Re-resolving groups on refresh (slice C).
- Any change to authorization, `ADMIN_USERS`, or tenant resolution by GitHub
  login — that is mctl-api#377.

### Service identity for a ZITADEL machine user (`service_subjects`)

The Glovo consent gate (`GLOVO_CONSENT_SERVICE_PROVIDER` /
`GLOVO_CONSENT_SERVICE_SUBJECT`) requires an identity of kind `service`. The
ZITADEL entry stays `human`; the machine user is listed on it. Exact shape
(placeholders, no real ids):

```json
{"name":"zitadel","issuer":"https://<zitadel-issuer>","audiences":["<client-id>"],
 "service_subjects":{"<consent-reader-machine-user-id>":"<zitadel-project-id>"}}
```

Add the `service_subjects` key to the existing ZITADEL entry of
`MCTL_OIDC_PROVIDERS` (keep every other key as is), then set

```
GLOVO_CONSENT_SERVICE_PROVIDER=zitadel          # the entry's name
GLOVO_CONSENT_SERVICE_SUBJECT=<consent-reader-machine-user-id>
```

The audience is the project id a machine user receives in `aud` with a JWT
profile exchange (the same value `subject_audiences` uses). The kill-switch
caller (mctl-api to mctl-glovo) is outbound and needs no entry here.

With `GLOVO_CONSENT_ENABLED=true`, boot (and `--check-config`) also refuses a
reader that can never resolve to kind `service`: a provider that is not an
`MCTL_OIDC_PROVIDERS` entry, or, on a `human` or `agent` entry, a subject that
is not in its `service_subjects`.

Boot-time refusals where the consent routes used to stay silently off (new in
this change; `GLOVO_CONSENT_ENABLED` is not set in any deployment today, checked
on mctl-gitops `origin/main`, so no existing rollout changes). With
`GLOVO_CONSENT_ENABLED=true` (env names exact):

- `GLOVO_CONSENT_SERVICE_PROVIDER` or `GLOVO_CONSENT_SERVICE_SUBJECT` empty or
  unset: refused (`--check-config` exits 1; boot exits 1). Before, boot logged
  `glovo link consent disabled` and kept the routes off while the flag said on.
- `GLOVO_CONSENT_ENABLED` set to anything other than `true` or `false` (for
  example `yes`, `TRUE`): refused the same way. Unset or `false` is off and
  unchecked.
- Like every federation check, boot skips these while
  `MCTL_FEDERATION_DISABLED` is on; `--check-config` never skips.

Not checked, because the values live in Secrets `--check-config` cannot see:
`GLOVO_CONSENT_DB_URL` / `AUDIT_DB_URL` (a missing one still leaves the routes
off with a boot log line) and whether the store opens.

#### What a machine-user token carries (evidence and gaps)

Sources: ZITADEL docs via Context7 (`/zitadel/zitadel`: service-account
"private key JWT" guide and the reserved-scopes reference), the zitadel-iac
Terraform and the mctl-glovo `token-refresher` on `origin/main`.

- Grant: the refresher posts `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`,
  an RS256 `assertion` (`iss` = `sub` = machine user id, `aud` = the issuer URL,
  5 minute lifetime) and `scope` = the value of `ZITADEL_SCOPE`
  (`mctl-glovo/internal/tokenrefresh`; `cmd/token-refresher` reads
  `ZITADEL_SCOPE`, `ZITADEL_USER_ID`, `ZITADEL_KEY_ID`, `KEY_FILE`, `TOKEN_FILE`).
- Access token format: the consent reader is declared with
  `access_token_type = ACCESS_TOKEN_TYPE_JWT` (`iac/c2-machine-users.tf`), so the
  token is a JWT mctl-api can verify against the issuer's keys.
- `sub`: the machine user id. `iss`: the ZITADEL issuer. These are the standard
  claims of the issued token.
- `aud`: ZITADEL documents that the reserved scope
  `urn:zitadel:iam:org:project:id:{projectId}:aud` "adds the requested project id
  to the audience of the access token". It adds; it does not say the audience is
  that id alone. So `aud` contains the project id when that scope is requested,
  and may contain other values. mctl-api only requires that `aud` CONTAINS the
  subject's pinned audience, and refuses a listed subject whose `aud` lacks it,
  so extra values are harmless; a token minted without the scope is refused.
- `urn:zitadel:iam:org:project:id:{projectId}:aud` is also what the docs require
  for the token to pass ZITADEL's own introspection; mctl-api does not
  introspect, it verifies the JWT.
- `resourceowner`: ZITADEL documents `urn:zitadel:iam:user:resourceowner`
  ("id, name and primary_domain of the user's organization will be included").
  The claim `urn:zitadel:iam:user:resourceowner:id` is therefore present only when
  that scope is requested. The consent refresher's scope does not request it,
  which is why the customers rule above exempts a listed service subject.
- The pinned audience: zitadel-iac publishes, in the ConfigMap
  `mctl-api-c2-machine-ids` (ids only, no secret), `consent_audience` =
  the `mctl-api` project id and `consent_scope` =
  `openid urn:zitadel:iam:org:project:id:<that project id>:aud`
  (`iac/c2-machine-users.tf`, pinned by `tests/c2_machine_users.tftest.hcl`). The
  Deployment of the refresher takes `ZITADEL_SCOPE` from the `scope` key of the
  `<app>-consent-reader` Secret, which the operator copies from that ConfigMap by
  hand into Vault (the c2-machine-users.tf comment: "The operator copies the
  consumer's values into Vault by hand").

So the assumption "aud contains the project id" holds if, and only if, the value
operators put into Vault for `scope` equals the ConfigMap's `consent_scope` and
`service_subjects` pins `consent_audience`. The unit tests here fake the verified
token with `aud = [project id]`, which is the minimal shape and a subset of what
ZITADEL may issue.

Unverified until a live token is minted (nobody has decoded one): the exact `aud`
list ZITADEL puts into a JWT-profile token of this machine user (extra entries,
the order); that `sub` and `iss` are exactly the user id and
`https://auth.mctl.ai` in the issued JWT; that the Vault `scope` value is the
ConfigMap one (the secret is not read); and that no `resourceowner` claim is
present. Check once: mint with the refresher, decode the payload locally and
compare `sub`, `iss` and `aud` with `consent_user_id`, the issuer and
`consent_audience` from the ConfigMap, never printing the token.

#### `service_subjects` with `customers_org_id` (the live ZITADEL entry)

The ZITADEL entry carries `customers_org_id`, so every other token of it must
name its user's organization. A machine user's JWT-profile token carries no
`urn:zitadel:iam:user:resourceowner:id` claim unless that scope is requested,
so the rule is per subject:

| Token | Result |
| --- | --- |
| `sub` is a listed service subject, `aud` contains its pinned audience | `kind: service`. No resourceowner needed; a resourceowner or customer claims it carries are ignored. Never a customer, no groups (not even with `grant_groups`), no principal mapping by GitHub id. |
| `sub` is a listed service subject, any other audience (the entry's own included), in `audit` mode too | refused |
| any other subject | exactly as before: resourceowner required (else refused), customers-org users resolve as customers, a user of another org is `human`, an unproven customer is refused |

Precedence: `service_subjects` is decided first, by exact match on `sub`; only
a subject that is not listed reaches the customers checks. Nothing in a token
(`kind`, `groups`, `azp`, `client_id`, `preferred_username`, a resourceowner)
can make an unlisted subject a service, or a listed one a customer.

#### Threat model

The service identity is a verified machine user of the issuer, listed by id in
configuration, presenting a token minted for one audience only. What an
attacker would need and what stops it:

- Be a human with the machine user's id as `sub`: the id is the issuer's, a
  human cannot choose it; and such a token still needs the pinned audience,
  which a user-facing client does not request (the entry's own audience is
  refused for the listed subject).
- Replay the machine user's token elsewhere: it carries the project audience,
  which no other subject may use on this entry, and the consent gate reaches
  only its own prefix (every other path is 401 for it).
- Present a token from another issuer or signed by another key: issuer routing
  and the signature check are unchanged; the same subject on two entries is
  refused at boot.
- Pad, case-fold or extend the id, send it empty, swap `sub` and `aud`: exact
  match only; no wildcard, padded or empty key or audience is accepted.
- Gain a customer identity (and so a customers-org principal) through a
  resourceowner claim of the customers org: the customers block is skipped for
  a listed subject, so the identity has `Customer == nil`.
- Gain tenant or admin access through groups: groups are dropped for a service
  subject whatever `grant_groups` says.

A `kind: service` federated identity has no capability beyond the kind itself:
it is not the built-in service token, not an agent, not CI, and the consent
gate additionally requires the exact provider and subject.

## Checking the configuration without booting

`mctl-api --check-config` runs the startup validation of the values the
zitadel-iac Job writes (`MCTL_OIDC_PROVIDERS`, the `OAUTH_UPSTREAM` /
`OAUTH_ZITADEL_*` / `ZITADEL_LINK_PROVIDER` cross-checks, the
`ZITADEL_HOOK_*` keys and `customers_org_id` against
`ZITADEL_HOOK_CUSTOMERS_ORG_ID`) from the environment, then exits: `0` with
the line `mctl-api check-config: ok` on stdout, or `1` with the refusal on
stderr. It needs no database, cluster or network, and ignores
`MCTL_FEDERATION_DISABLED` (a value that boots only because the kill switch is
on is not one to merge). `validate()` calls the same function, so a rule added
there is a rule in the check. An image that predates the flag ignores it and
boots the server, so a caller must require the `ok` line, not just exit 0.
Not covered: `auth.NewRegistry` composition (needs issuer discovery) and keys
from other Secrets.
