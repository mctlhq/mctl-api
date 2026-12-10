// Copyright 2025 MCTL Authors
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

package mcp

import (
	"context"
	"fmt"

	mcplib "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/mctlhq/mctl-api/internal/operations"
)

// ─── mctl-agents triggers ─────────────────────────────────────────────
// Six admin-only tools that drive the mctl-agents pipeline (proactive
// platform R&D — researcher → analyst → spec-writer per service, plus a
// mentor weekly digest, plus a Tier 2 implementer that opens PRs from
// accepted proposals, plus a Tier 3 shepherd that drives those PRs to
// merge). Three of them submit the same Argo ClusterWorkflowTemplate
// `mctl-agents-run` with different `mode` parameters;
// `mctl_trigger_implementer` submits the separate `mctl-agents-implement`
// template (RiskMedium — opens PRs in sibling repos);
// `mctl_trigger_shepherd` submits the separate `mctl-agents-shepherd`
// template (RiskMedium — drives review fix loops and merges PRs);
// `mctl_list_recent_agent_runs` lists recent runs.

func (s *Server) toolTriggerAgentsRun() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_trigger_agents_run",
		mcplib.WithTitleAnnotation("Run mctl-agents (full)"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Trigger a full mctl-agents run — every service-agent (researcher → analyst → spec-writer in parallel) followed by the mentor weekly digest. Same as the weekly Saturday 00:00 UTC cron, on demand.

Cost: ~$10 against the Claude Pro/Max subscription (no Console billing).
Duration: ~15 minutes.
Result: a chore(agents) commit lands in mctl-gitops main under platform-gitops/agents-state/.

Admin-only. Returns workflow_name; poll mctl_get_workflow_status(workflow_name) or mctl_list_recent_agent_runs to track progress.`),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		body, err := s.apiPost(ctx, "/api/v1/operations/mctl-agents-run/execute", map[string]string{})
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to trigger agents run: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolTriggerMentorOnly() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_trigger_mentor_only",
		mcplib.WithTitleAnnotation("Run mctl-agents (mentor only)"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Trigger mentor only — re-aggregates the existing per-service proposals into a fresh weekly digest. Skips the expensive service-agent runs. Useful after manually triaging proposals when you want the digest to reflect updated state.

Cost: ~$1.
Duration: ~2 minutes.
Result: only platform-gitops/agents-state/_mentor/digest/<YYYY-WNN>.md is rewritten in mctl-gitops main.

Admin-only. Returns workflow_name.`),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		body, err := s.apiPost(ctx, "/api/v1/operations/mctl-agents-mentor-only/execute", map[string]string{})
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to trigger mentor: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolTriggerSingleService() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_trigger_single_service",
		mcplib.WithTitleAnnotation("Run mctl-agents (single service)"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Trigger one service-agent only (no mentor). Useful after a large change in a specific repo when you want fresh proposals for that service without paying for a full pipeline run.

Cost: ~$1.50.
Duration: ~7 minutes.
Result: only that service's inbox/ and proposals/ are updated in mctl-gitops main.

Admin-only. Returns workflow_name.`),
		mcplib.WithString("service",
			mcplib.Required(),
			mcplib.Description("Which service-agent to run"),
			mcplib.Enum(operations.MctlAgentsSingleServiceServices()...),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		params := extractStringParams(req.GetArguments())
		body, err := s.apiPost(ctx, "/api/v1/operations/mctl-agents-single-service/execute", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to trigger single service: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolTriggerIncidentResponder() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_trigger_incident_responder",
		mcplib.WithTitleAnnotation("Run mctl-agents incident responder"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Trigger the incident responder: diagnose TypeGeneric incidents stuck in status=analyzing (older than 30 minutes) and write auto-accepted proposals for the Tier 2 implementer, then resolve the incident. Same as the every-30-minute cron (15,45 * * * * UTC), on demand.

Cost: ~$2 (subscription quota), max 5 incidents per run.
Duration: variable, up to ~10 minutes.
Result: proposal directories (requirements/design/tasks.md + .status.yaml status=accepted) land in mctl-gitops main under platform-gitops/agents-state/<service>/proposals/incident-<id>/, and matched incidents are resolved.

Admin-only. Returns workflow_name; poll mctl_get_workflow_status or mctl_list_recent_agent_runs for progress.`),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		body, err := s.apiPost(ctx, "/api/v1/operations/mctl-agents-incidents/execute", map[string]string{})
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to trigger incident responder: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolTriggerImplementer() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_trigger_implementer",
		mcplib.WithTitleAnnotation("Run mctl-agents Tier 2 implementer"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Trigger Tier 2 implementer for at most one accepted proposal. Before any model call it queries GitHub for the deterministic feat/agents-<slug> branch and canonical PR. Existing open/merged/closed results are reconciled without spending model quota. Only when no prior result exists does it run the sub-agent, push the branch, and open a PR.

Failures and no-commit results move to needs-triage and are not retried automatically. Retry requires an operator-reviewed GitOps change moving that one proposal back to accepted.

Cost: at most one model attempt per invocation.
Duration: variable, typically 1-10 minutes per proposal.
Result: a reconciled existing result or at most one new PR, plus a durable .status.yaml projection.

Optional service/slug filters narrow the run scope. There is no force or unbounded batch mode.

Admin-only. Returns workflow_name; poll mctl_get_workflow_status or mctl_list_recent_agent_runs for progress.`),
		mcplib.WithString("service",
			mcplib.Description("Optional. Filter to one service. Leave empty to consider all services."),
			mcplib.Enum(operations.MctlAgentsServiceEnum()...),
		),
		mcplib.WithString("slug",
			mcplib.Description("Optional. Filter to one proposal slug (across services unless service is also set)."),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		params := extractStringParams(req.GetArguments())
		body, err := s.apiPost(ctx, "/api/v1/operations/mctl-agents-implement/execute", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to trigger implementer: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolTriggerShepherd() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_trigger_shepherd",
		mcplib.WithTitleAnnotation("Run mctl-agents Tier 3 PR shepherd"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Trigger Tier 3 PR shepherd to drive an existing implementer-PR through codex review fix loops to merge.

The shepherd reads .status.yaml entries with status in {implementing, review-fixing}, evaluates decide() against the linked PR's codex review state, and may invoke the implementer with --review-feedback or merge the PR with --match-head-commit.

Cost: ~$1-5 per proposal (subscription quota).
Duration: 1-10 minutes per proposal.
Result: either a follow-up commit on the implementer's branch (review-fixing transition) or a merged PR + .status.yaml=merged.

Admin-only. Returns workflow_name; poll mctl_get_workflow_status or mctl_list_recent_agent_runs for progress.`),
		mcplib.WithString("service",
			mcplib.Description("Optional. Filter to one service. Leave empty to consider all services."),
			// `mctl-agents` is intentionally INCLUDED here, mirroring the
			// Tier 2 implementer's allowlist (which added mctl-agents in
			// mctlhq/mctl-agents PR #11). The implementer produces PRs in
			// the agents repo itself for self-improvement (e.g. the Tier 3
			// shepherd PRs); the shepherd must drive those to merge too.
			// Keep aligned with internal/operations/registry.go entry for
			// `mctl-agents-shepherd` and with the implementer's enum.
			mcplib.Enum(operations.MctlAgentsServiceEnum()...),
		),
		mcplib.WithString("slug",
			mcplib.Description("Optional. Filter to one proposal slug (across services unless service is also set)."),
		),
		mcplib.WithString("dry_run",
			mcplib.Description("Set to 'true' to evaluate decide() for every matched proposal and print the decision WITHOUT calling the implementer or merging anything. Default 'false'."),
			mcplib.Enum("true", "false"),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		params := extractStringParams(req.GetArguments())
		body, err := s.apiPost(ctx, "/api/v1/operations/mctl-agents-shepherd/execute", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to trigger shepherd: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolTriggerReconcile() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_trigger_reconcile",
		mcplib.WithTitleAnnotation("Run mctl-agents reconcile sweep"),
		// Not purely read-only: for a proposal whose .status.yaml lost its
		// pr field, reconcile may OPEN the canonical PR for an
		// already-pushed branch (allow_pr_create=not dry_run). It never
		// runs a model or merges, but it can create a PR, matching why
		// toolTriggerShepherd and toolTriggerImplementer both set this hint.
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Reconcile pass: read canonical GitHub PR state for every non-terminal proposal and project it onto platform-gitops/agents-state/<service>/proposals/<slug>/.status.yaml (merged PR -> merged, closed-unmerged -> rejected, conflicted open PR -> needs-triage).

Discovers canonical feat/agents-* PRs even when .status.yaml lost its pr field, and may open that one PR for a branch a prior attempt pushed before dying. Never runs a model, applies code fixes, or merges.

Cost: none (no model).
Duration: ~3-5 minutes for a full sweep.
Result: updated .status.yaml entries in mctl-gitops main, and possibly one newly opened PR per proposal missing its pr field.

Optional service filter narrows the sweep; dry_run=true prints every decision and writes nothing.

Admin-only.`),
		mcplib.WithString("service",
			mcplib.Description("Optional. Reconcile only this service. Leave empty to sweep every service."),
			mcplib.Enum(operations.MctlAgentsServiceEnum()...),
		),
		mcplib.WithString("dry_run",
			mcplib.Description("Set to 'true' to print every would-be flip without writing .status.yaml or opening any PR. Default 'false'."),
			mcplib.Enum("true", "false"),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		params := extractStringParams(req.GetArguments())
		body, err := s.apiPost(ctx, "/api/v1/operations/mctl-agents-reconcile/execute", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to trigger reconcile: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolTriggerApprove() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_trigger_approve",
		mcplib.WithTitleAnnotation("Approve mctl-agents proposal (break-glass only)"),
		// Destructive: authorizes the Tier 2 implementer to spend a model
		// attempt and open a PR for the approved proposal, same class as
		// toolTriggerImplementer and toolTriggerShepherd.
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(true),
		mcplib.WithDescription(`Break-glass only: flip platform-gitops/agents-state/<service>/proposals/<slug>/.status.yaml from proposed to accepted via a gitops commit, recording the approver identity. This tool does not approve a proposal on a normal server.

A proposal is approved on the DevLoop decide page only (owner decision 2026-11-18): a bearer token cannot prove a person decided, because AI clients hold it too. So this call is refused with 403 decide_page_required unless the server's break-glass DEVLOOP_BEARER_APPROVE_ENABLED is on, and even then only for a human admin acting directly. The refusal names the proposal's DevLoop workflow_id and, when its grant is pending and the page is enabled, the decide_url.

To get a proposal approved: call mctl_get_dev_loop_approval for its DevLoop, give the person its decide_url and ask them to open it. The page has them sign in fresh to ZITADEL with a second factor and approve or reject there; the DevLoop then flips the proposal itself. Do not open the link for them, never call this tool on your own initiative, and never to relay a "yes", "approve" or "go ahead" typed in chat.

Under the break-glass this is the automated form of the old manual .status.yaml edit; the Tier 2 implementer only picks up accepted proposals. Idempotent on already-accepted proposals; any other status fails. It is distinct from mctl_approve_dev_loop, which signals a running Temporal DevLoopWorkflow; for a proposal with a live DevLoopWorkflow, calling this operation would race the DevLoop's own approve, though it is idempotent if it lands on an already-accepted proposal.

The approver parameter is optional: if omitted, the server defaults it to the authenticated caller's identity.

expected_content_digest is required: the digest of the proposal content you reviewed. Compute it from the reviewed commit of mctl-gitops with scripts/proposal-content-digest.py --rev <commit> platform-gitops/agents-state/<service>/proposals/<slug>. The flip refuses content that no longer hashes to it; a call without it is refused with approval_content_unbound, a malformed one with approval_content_digest_malformed, and nothing is submitted.

Cost: none (no model).
Duration: <1 minute.
Result: under the break-glass, .status.yaml for the one named proposal flips to accepted in mctl-gitops main.

Human admins only, acting directly, and only under the break-glass; a service or agent credential is refused either way.`),
		mcplib.WithString("service",
			mcplib.Required(),
			mcplib.Description("Service owning the proposal."),
			mcplib.Enum(operations.MctlAgentsServices()...),
		),
		mcplib.WithString("slug",
			mcplib.Required(),
			mcplib.Description("Proposal slug (directory name under proposals/), e.g. issue-42-fix-foo."),
		),
		mcplib.WithString("approver",
			mcplib.Description("Optional. Identity of whoever approved (recorded in .status.yaml and the commit message). Defaults to the authenticated caller's identity if omitted."),
		),
		mcplib.WithString("expected_content_digest",
			mcplib.Required(),
			mcplib.Description("The digest of the proposal content you reviewed, sha256:<64 lowercase hex>. Compute it with mctl-gitops scripts/proposal-content-digest.py."),
			mcplib.Pattern(`^sha256:[0-9a-f]{64}$`),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		params := extractStringParams(req.GetArguments())
		body, err := s.apiPost(ctx, "/api/v1/operations/mctl-agents-approve/execute", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to trigger approve: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolTriggerIssue() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_trigger_issue",
		mcplib.WithTitleAnnotation("Run mctl-agents issue-investigator"),
		// Not destructive: the investigator only writes a proposal and posts
		// an issue comment. It opens no PR and merges nothing — the proposal
		// stops at status=proposed for human approval.
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Trigger the mctl-agents issue-investigator to turn a GitHub issue into a spec-driven proposal.

Given a GitHub issue URL under the mctlhq org, the investigator reads the issue, clones the target repo read-only to ground the design in real code, and writes requirements.md / design.md / tasks.md plus a .status.yaml (status=proposed) under platform-gitops/agents-state/<service>/proposals/<slug>/. It then comments the proposal link back on the issue.

The proposal stops at status=proposed and awaits human approval — a person approves it on the DevLoop decide page (hand them the decide_url from mctl_get_dev_loop_approval; the DevLoop then flips .status.yaml to 'accepted') before the Tier 2 implementer (mctl_trigger_implementer) picks it up. No PR is opened by this step.

Only when the server runs with MCTL_SUBMIT_CREATES_EXECUTION=on (off by default): the server first records the run as an execution of the issue's work item (opening the item if the issue has none) and passes its ids to the workflow; if that cannot be done nothing is submitted, and a second trigger while the issue's previous run is still open is refused (409 execution_active). With the switch off, the run is submitted without a server-created execution.

Cost: ~$3 (subscription quota).
Duration: ~5-10 minutes.
Result: a new proposal directory committed to mctl-gitops main, plus a comment on the issue.

Admin-only. Returns workflow_name; poll mctl_get_workflow_status or mctl_list_recent_agent_runs for progress.

Set use_temporal=true to route through the dev-workflow control plane's Temporal deployment instead (plan phase 4) — a durable DevLoopWorkflow that pins a registry-resolved agent version, then waits for a signalled approval (POST /api/v1/agents/dev-loop/{workflow_id}/approve) before running the implementer, rather than requiring a separate mctl_trigger_implementer call against a gitops .status.yaml flip. Defaults to false (the direct-Argo path this tool has always used) until that slice is proven in production. Requires the server's Temporal client to be configured — returns 503 otherwise.

The Temporal start is idempotent on the workflow id dev-loop-mctlhq-{repo}-{issue}: calling this again for an issue that already has a DevLoopWorkflow does not duplicate a running one or restart a closed one. The one exception is a loop an operator abandoned (mctl_abandon_dev_loop) before it reached the implement step: then a new run starts on the same workflow id, re-investigates the issue, and the response says outcome restarted_after_abandon with the abandoned run as previous_run_id. The response's started field says whether anything new was actually submitted this call; started:false means nothing was — check the existing execution's run_id and status (also in the response) with mctl_get_dev_loop rather than assuming a fresh run began.`),
		mcplib.WithString("issue_url",
			mcplib.Required(),
			mcplib.Description("Full GitHub issue URL under the mctlhq org, e.g. https://github.com/mctlhq/mctl-telegram/issues/123"),
		),
		mcplib.WithBoolean("use_temporal",
			mcplib.Description("Start a durable DevLoopWorkflow on Temporal instead of submitting the investigate CWFT directly. Defaults to false."),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		if useTemporal, ok := req.GetArguments()["use_temporal"].(bool); ok && useTemporal {
			body, err := s.apiPostJSON(ctx, "/api/v1/agents/dev-loop/start", map[string]interface{}{
				"issue_url": stringArg(req, "issue_url"),
			})
			if err != nil {
				return mcplib.NewToolResultError(fmt.Sprintf("Failed to start dev-loop workflow: %v", err)), nil
			}
			return mcplib.NewToolResultText(string(body)), nil
		}
		params := extractStringParams(req.GetArguments())
		body, err := s.apiPost(ctx, "/api/v1/operations/mctl-agents-investigate/execute", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to trigger issue-investigator: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolListRecentAgentRuns() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_list_recent_agent_runs",
		mcplib.WithTitleAnnotation("Recent mctl-agents runs"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription(`List the most recent mctl-agents triggers (up to 10): scheduled cron runs and operator-initiated submissions, merged and sorted newest-first. Each item includes operation, mode, service (for single-service runs), status, who triggered it (user id or "cron"), timestamp, and a "source" field of "cron" or "operator" so the caller can distinguish autonomous schedule firings from manual triggers. If one of the two histories could not be read, the answer holds the other and names the missing one in "operatorHistoryError" or "cronHistoryError": the list is then not complete. Admin-only.`),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		body, err := s.apiGet(ctx, "/api/v1/agent-runs")
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to list agent runs: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}
