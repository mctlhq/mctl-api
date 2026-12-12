# Spike: Creem Agentic Marketplace as a thin seller-access adapter over Commerce Core

Issue: mctlhq/mctl-api#1197 (parent mctlhq/.github#427, workstream F3a).
Scope: Stage A, a read-only audit and contract mapping. No vendor call, signup, charge or deployment was made. No store, account, order or personal identifiers appear here.

## 1. Pinned sources

Every external claim below cites a row of this table. No Creem page was fetched in this run; contract facts come from the issue text and must be reverified.

| # | Source | Observed | Pin | Reverify at implementation |
|---|--------|----------|-----|----------------------------|
| S1 | Creem agentic-marketplace doc (URL as given in issue #1197) | 2026-12-07 (issue text) | file blob SHA `bf980dc9966197c911c90befdbb29c3ebf73626b` | yes |
| S2 | Creem agentic payment terms (URL as given in issue #1197) | 2026-12-07 (issue text) | none | yes |
| S3 | Creem account-review guide (URL as given in issue #1197) | 2026-12-07 (issue text) | none | yes |
| S4 | Creem account re-review guide (URL as given in issue #1197) | 2026-12-07 (issue text) | none | yes |
| S5 | Creem rejected-accounts guide (URL as given in issue #1197) | 2026-12-07 (issue text) | none | yes |

Unverified Creem facts (all reverify per S1): webhook signature header format and timestamp tolerance, `operationId` and order-allocation fields, result API path and `marketplace:write` scope, retry schedule, fees, geographic eligibility.

## 2. Eligibility and readiness matrix

No approval or rejection is claimed anywhere in this document. Evidence classes: PE = provider evidence, OP = owner-private unverified, H = hypothesis.

| Gate | Status | Evidence | Owner issue |
|------|--------|----------|-------------|
| Marketplace invitation | unconfirmed | OP | #1197 / owner |
| Store review | verification pending | OP | #1197 / owner |
| Open risk review | unknown | OP | #1197 / owner |
| Marketplace enabled for store | unknown | OP | #1197 / owner |
| Product category (automated SaaS vs bespoke) | MCP Check fits; Builder unclear | H (S1) | #428 |
| Fees | unknown | H (S2) | #428 |
| Geography | unknown | H (S2, S3) | #429 |
| Payouts | unknown | OP | #429 |
| Legal seller / KYC | DEFER_NO_ELIGIBLE_RAIL stands | OP | #429 |
| SKU / economics | one offer not yet selected | H | #428 |
| Buyer discovery API/CLI | unknown | H (S1) | #1197 |
| Autonomous purchase rollout | one-time only per issue | H (S1) | #1197 |

## 3. Contract mapping

| Creem concept | Local record / invariant |
|---------------|--------------------------|
| store | allowlisted store id; mismatch refused |
| listing / product | allowlisted product mapped to (capability_id, units, price, currency) |
| order | `commerce_marketplace_orders`, globally UNIQUE on (provider, mode, order_ref, allocation) |
| grant | `commerce_marketplace_grants`, one per (agent, store, product), backed by one entitlement and one key hash |
| operation | `commerce_marketplace_operations`, PK (provider, mode, operation_id), first answer wins |
| action provision / top_up / revoke / revoke_credit | grant + entitlement; extra entitlement; retire all; reverse one top-up |

## 4. Code reuse and gaps

Reused (file and symbol):

- `internal/commerce/store.go` `Store.GrantEntitlement`: requires active terms, inserts a paid entitlement; duplicate maps to `ErrEntitlementConflict`.
- `internal/commerce/store.go` `Store.RetireEntitlement`: only flips `status` to `retired`.
- `internal/commerce/budget.go` `Store.holdEntitlementUnit`: takes the soonest-expiring active entitlement; falls back to the currency budget when `activePackages == 0`.
- `commerce_entitlements_invoice` unique index on (tenant_id, invoice_ref): per-tenant only.
- `internal/api/handlers_commerce_budget.go` `GrantCommerceEntitlement`: admin-only; no machine path.
- `internal/zitadelhook/signature.go` `VerifySignature`: HMAC-SHA256 over raw body, key rotation, tolerance.
- `internal/auth/refreshstore`: token hash storage precedent.
- `internal/auth/agent.go` `AgentRunResolver`: prefix-routed bearer resolver precedent; `art_` tokens are not customer keys.
- `internal/netsafe`: `ErrNonPublic` / `ErrTooLarge` dialer guard for SSRF.

Gaps: invoice uniqueness is per tenant only; no top-up or reversal; fallback to the budget after retire; no API-key principal; no webhook ingress.

Not present in this repository: MCP Check (#616 / PR #617), x402, Creem or marketplace code. Their deployed state, and whether commerce is enabled in production, are unknown.

## 5. Sequence and offer comparison

MCP Check: order paid -> `provision` ask -> signature and allowlist check -> operation row -> order row -> grant, dedicated tenant, entitlement, `mkt_` key hash -> answer with env var names -> check call -> diagnostic (Reserve, netsafe-guarded `initialize` / `tools/list`, Finalize) -> refund -> `revoke` -> key disabled, entitlements retired fail-closed -> later calls 401/422.

| | MCP Check | MCP Builder |
|---|-----------|-------------|
| Fit for one-time seller_access | natural | poor |
| Job store | not needed | gap |
| Artifact custody and expiry | not needed | gap |
| GitHub delivery authority | not needed | gap |
| Refund after delivery | simple (revoke) | cannot express |
| Dependencies | none known in repo | #450/#451 outputs, unknown here |

No pricing decision is made here (owned by #428).

## 6. Economics

| Metric | Value |
|--------|-------|
| Fee / margin per pack | unknown |
| Fulfillment latency | unknown |
| Quota consumption per run | unknown |
| Refund rate | unknown |
| Discovery volume | unknown |

## 7. Negative-case test plan (for Stage B)

- T1 invalid, missing, stale, future signatures refused with no row; rotated secrets accepted.
- T2 duplicate `operationId`, same payload returns stored answer; different payload is an idempotency conflict.
- T3 `provision` and `checkout.completed` for one order yield one entitlement; same order under two tenants refused.
- T4 store, product, price, currency, action mismatch and unpaid orders refused.
- T5 test-mode ask with live secret (and vice versa) refused; test asks never write live rows.
- T6 reordered events: `top_up` before `provision` pends then refuses; `revoke` before `provision` leaves a tombstone.
- T7 `top_up` adds units once, no second key; `revoke_credit` reverses only that order, never negative.
- T8 after `revoke`, invocations fail 401/422 with no budget fallback (fail_closed).
- T9 no plaintext key in logs, audit parameters, history or stored answers; replay material gone after 15 min.
- T10 concurrent diagnostics never exceed quota; crash between Reserve and Finalize recovered by `ExpireStale`.
- T11 private, loopback, link-local, DNS-rebinding, redirect, non-HTTPS and non-allowlisted targets refused; `tools/call` never sent.
- T12 a marketplace key presented to `/mcp`, `/api/v1/commerce/*` or another tenant is refused without fallback.
- T13 ledger unavailable or `COMMERCE_DISABLED` yields a retryable error and no acknowledgement.

## 8. Recommendation

- Adapter: **REUSE_THIN_ADAPTER**. Commerce Core already has the right shape; the gaps in section 4 are bounded.
- Next step: **AMEND**. Stage B (offline signed fixtures only) after a separate owner GO.
- Stage C (live): **DEFER**. Blocking reasons: store verification, Marketplace invitation, product approval, #429 eligibility (DEFER_NO_ELIGIBLE_RAIL), #428 SKU choice, and unverified Creem contract facts.
- First SKU: MCP Check. MCP Builder is better suited to a separately gated hosted or recurring offer.
