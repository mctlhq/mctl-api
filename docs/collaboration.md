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
