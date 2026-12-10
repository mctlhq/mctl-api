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
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	mcplib "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/mctlhq/mctl-api/internal/temporalclient"
)

func (s *Server) toolApproveDevLoop() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_approve_dev_loop",
		mcplib.WithTitleAnnotation("Approve a DevLoopWorkflow"),
		// Not destructive: it unblocks a workflow that is itself scoped and
		// reviewable — it does not delete or overwrite anything.
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Re-send the durable Temporal "approve" signal for a DevLoopWorkflow grant a person ALREADY approved on the DevLoop decide page. This tool does not decide a DevLoop approval.

A DevLoop approval is decided on the DevLoop decide page only (owner decision 2026-11-18): a bearer token cannot prove a person decided, because AI clients hold it too. So this call is refused with 403 decide_page_required when it would decide -- approve a pending grant, or record an approval for a loop with no grant -- unless the server's break-glass DEVLOOP_BEARER_APPROVE_ENABLED is on. The refusal carries details.decide_url when the grant is pending and the page is enabled.

To get a proposal decided: call mctl_get_dev_loop_approval, give the person its decide_url and ask them to open it. The page has them sign in fresh to ZITADEL with a second factor and approve or reject there. Do not open the link for them, and never relay a "yes", "approve" or "go ahead" typed in chat: a chat message is not a signed-in decision. Without a decide_url the grant is not pending or the page is not enabled on this server; say so instead of trying to approve.

The one remaining use: the grant is already in state "approved" (decided on the page) but the run did not get the signal, for example because the signal failed after the decision was recorded. Then this call re-sends the grant's approval_ref and decides nothing; bind it with approval.decided_context_digest as binding_context_digest.

This calls the same handler/path as the REST endpoint (POST /api/v1/agents/dev-loop/{workflow_id}/approve) and the Temporal CLI signal — it does NOT start a new workflow, and it does NOT edit a proposal's .status.yaml directly.

This is distinct from the standalone mctl-agents-approve REST operation (mctl_trigger_approve), which directly mutates a proposal's .status.yaml outside DevLoop's ownership and, like a bearer decision here, is refused with 403 decide_page_required unless the break-glass is on. Use this tool only for workflow_ids returned by mctl_trigger_issue with use_temporal=true or by mctl_get_workflow_status for a dev-loop-* workflow.

To approve with amendments, edit the proposal's requirements.md, design.md or tasks.md on mctl-gitops main through a PR before approving. The edit supersedes the pending grant, and the loop asks for a decision on the new one; approve that, and the implementer works from the amended files. The reason argument does not carry amendments, and neither does an @MCTL reinvestigate comment (mctlhq/mctl-agents#729).

Human admins only, acting directly: a service or agent credential is refused 403 (mctl-api#571), break-glass or not. Requires the server's Temporal client to be configured — returns 503 otherwise.`),
		mcplib.WithString("workflow_id",
			mcplib.Required(),
			mcplib.Description("The DevLoopWorkflow's Temporal workflow ID, e.g. dev-loop-mctlhq-mctl-telegram-296."),
		),
		// No `approver` argument on purpose: the approver is the authenticated
		// caller, established by the credential this call is made with, and
		// the endpoint rejects a body that tries to set it (gitops#986).
		mcplib.WithString("reason",
			mcplib.Description("Optional. Free-text reason for the approval, recorded on the signal payload and in the audit log for audit only. The implementer never sees it, so it cannot carry amendments."),
		),
		// The optional binding (mctl-api#869): all three or none.
		mcplib.WithString("binding_approval_ref",
			mcplib.Description("Optional binding. The aar_ id of the grant you were shown (approval.id from mctl_get_dev_loop_approval). Send all three binding_* arguments or none; only that grant is decided, never the newest."),
		),
		mcplib.WithString("binding_context_digest",
			mcplib.Description("Optional binding. decision_context.context_digest of that grant at render time, as mctl_get_dev_loop_approval returns it."),
		),
		mcplib.WithString("binding_content_digest",
			mcplib.Description("Optional binding. The grant's artifact_hash (proposal content digest) at render time: approval.artifact_hash from mctl_get_dev_loop_approval."),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		workflowID := stringArg(req, "workflow_id")
		body := map[string]interface{}{}
		if reason := stringArg(req, "reason"); reason != "" {
			body["reason"] = reason
		}
		ref, cd, ct := stringArg(req, "binding_approval_ref"), stringArg(req, "binding_context_digest"), stringArg(req, "binding_content_digest")
		if ref != "" || cd != "" || ct != "" {
			// A partial binding is sent as is: the API refuses it with
			// 422 approval_binding_missing.
			body["binding"] = map[string]interface{}{"approval_ref": ref, "context_digest": cd, "content_digest": ct}
		}
		respBody, err := s.apiPostJSON(ctx, "/api/v1/agents/dev-loop/"+url.PathEscape(workflowID)+"/approve", body)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to approve dev-loop workflow: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(respBody)), nil
	}
	return tool, handler
}

func (s *Server) toolAbandonDevLoop() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_abandon_dev_loop",
		mcplib.WithTitleAnnotation("Abandon a DevLoopWorkflow"),
		// Destructive: it ends a running loop, and the run it ends is never
		// resumed: mctl_trigger_issue(use_temporal=true) can only start a NEW
		// run on the same workflow id, and only for a loop abandoned before
		// the implement step (mctl-api#640). Idempotent: a repeat against a
		// finished execution only reports its final status.
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(true),
		mcplib.WithDescription(`Gracefully end an EXISTING DevLoopWorkflow execution by sending its durable Temporal "abandon" signal (mctl-agents#420).

Use it for a loop that must not continue — typically one parked at the approval gate for a proposal that will never be approved. The workflow ends at its next observation point (the approval park observes it) and records "abandoned: <reason>" as its result. Unlike a Temporal terminate, it keeps the workflow's own cleanup, which releases the lifecycle-ownership row.

Wraps POST /api/v1/agents/dev-loop/{workflow_id}/abandon. Returns outcome "signalled" for a running execution (status still reads "Running" at that moment; poll mctl_get_dev_loop for the terminal status) or "already_finished" with the final status for one that had already ended, in which case nothing is signalled. A 404 means no DevLoopWorkflow exists under that id. A 409 means the run that was looked at ended and a new run took the id before the signal; the new run was not abandoned, so call again if it should be. Who abandoned the loop is the authenticated caller, not an argument.

This does not edit the proposal's .status.yaml.

Admin-only. Requires the server's Temporal client to be configured — returns 503 otherwise.`),
		mcplib.WithString("workflow_id",
			mcplib.Required(),
			mcplib.Description("The DevLoopWorkflow's Temporal workflow ID, e.g. dev-loop-mctlhq-mctl-telegram-296."),
		),
		mcplib.WithString("reason",
			mcplib.Required(),
			mcplib.Description("Why the loop is being ended, e.g. \"superseded by mctl-gitops#1363\". Recorded on the signal and in the workflow's result."),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		workflowID := strings.TrimSpace(stringArg(req, "workflow_id"))
		reason := strings.TrimSpace(stringArg(req, "reason"))
		if workflowID == "" {
			return mcplib.NewToolResultError("missing required argument: workflow_id"), nil
		}
		if reason == "" {
			return mcplib.NewToolResultError("missing required argument: reason"), nil
		}
		respBody, err := s.apiPostJSON(ctx, "/api/v1/agents/dev-loop/"+url.PathEscape(workflowID)+"/abandon",
			map[string]interface{}{"reason": reason})
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to abandon dev-loop workflow: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(respBody)), nil
	}
	return tool, handler
}

func (s *Server) toolGetDevLoop() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_get_dev_loop",
		mcplib.WithTitleAnnotation("Describe a DevLoopWorkflow"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription(`Read-only liveness check for a DevLoopWorkflow: is there a live loop for this issue, and is it still running?

Wraps GET /api/v1/agents/dev-loop/{workflow_id} (mctl-api#244) — no side effects, unlike mctl_approve_dev_loop or mctl_trigger_issue with use_temporal=true. Use this BEFORE deciding how to approve a proposal: a hand-edited .status.yaml is invisible to a workflow already parked on the approve signal (wait_condition has no timeout, so the loop then waits forever), and re-signalling approve on an already-accepted proposal is not a safe probe either — the standalone mctl-agents-approve operation treats it as an idempotent no-op and can send an already-approved proposal straight into the implementer.

Returns: workflow_id, status (Temporal's short execution status — "Running", "Completed", "Failed", "Canceled", "Terminated", "ContinuedAsNew", "TimedOut", or "Unknown"), shepherd_in_loop (whether this specific execution ticks its own PR shepherd; only meaningful while status is "Running"), and shepherd_in_loop_known.

Read shepherd_in_loop_known before acting on shepherd_in_loop=false. While status is "Running", that false means either a live execution declining to shepherd or a query that did not complete (an old worker, an outage, a timeout); shepherd_in_loop_known=false is the second — the value is false and the answer is unknown. For a finished execution the false is derived from the status and known is true: a Completed workflow definitively is not ticking a shepherd. When status is "Unknown" — this route's own answer for an execution status it could not determine — known is false: nothing was determined, so the false is derived from nothing. For deciding whether the cron should sweep the distinction does not matter; for comparing this answer against anything else it does.

This does not distinguish which step a Running execution is on (investigating vs. parked at approval vs. implementing) — it answers "is a loop alive for this issue", not "what is it doing right now". A 404 means no DevLoopWorkflow was ever started for this workflow_id (or it aged out of retention) — the proposal, if one exists, predates use_temporal and its .status.yaml can be edited directly.

Admin-only. Requires the server's Temporal client to be configured — returns 503 otherwise.`),
		mcplib.WithString("workflow_id",
			mcplib.Description("The DevLoopWorkflow's Temporal workflow ID, e.g. dev-loop-mctlhq-mctl-telegram-296. Provide this or issue_url, not both."),
		),
		mcplib.WithString("issue_url",
			mcplib.Description("Full GitHub issue URL under the mctlhq org, e.g. https://github.com/mctlhq/mctl-telegram/issues/123 — the workflow_id is derived from it (dev-loop-mctlhq-{repo}-{issue}). Provide this or workflow_id, not both."),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		workflowID := strings.TrimSpace(stringArg(req, "workflow_id"))
		issueURL := strings.TrimSpace(stringArg(req, "issue_url"))
		switch {
		case workflowID != "" && issueURL != "":
			return mcplib.NewToolResultError("provide workflow_id or issue_url, not both"), nil
		case workflowID == "" && issueURL == "":
			return mcplib.NewToolResultError("missing required argument: workflow_id or issue_url"), nil
		case issueURL != "":
			derived, err := temporalclient.WorkflowIDForIssueURL(issueURL)
			if err != nil {
				return mcplib.NewToolResultError(fmt.Sprintf("invalid issue_url: %v", err)), nil
			}
			workflowID = derived
		}
		body, err := s.apiGet(ctx, "/api/v1/agents/dev-loop/"+url.PathEscape(workflowID))
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to describe dev-loop workflow: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolGetDevLoopApproval() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_get_dev_loop_approval",
		mcplib.WithTitleAnnotation("Read a DevLoopWorkflow's approval grant"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription(`Read-only: the approval grant a bound mctl_approve_dev_loop of this DevLoopWorkflow would decide, so a reviewer can verify what they are about to bind to. Wraps GET /api/v1/agents/dev-loop/{workflow_id}/approval (mctl-api#936). It decides nothing and sends no signal.

Returns: workflow_id, approval (id, state, artifact_hash, expires_at and the rest of the grant), decision_context (context_digest, context_complete, missing_fields) and, while the grant is pending and the DevLoop decide page is enabled, decide_url. This is the newest grant of the run's one open execution, in any state; superseded grants are not returned because they cannot be decided.

The binding_* arguments of mctl_approve_dev_loop come from here: binding_approval_ref = approval.id, binding_context_digest = decision_context.context_digest, binding_content_digest = approval.artifact_hash. A parked loop can supersede its grant at any time, so read it right before deciding; only a grant in state "pending" with context_complete true can be newly approved. For a grant already in state "approved" (re-sending after a lost signal), the approve compares against the digest recorded at the decision, so use approval.decided_context_digest as binding_context_digest there.

An error that says the grant state is UNKNOWN means the read failed, not that no grant is pending. Only the error that says no approval grant exists is proven absence.

decide_url is how a person decides this grant: give it to them and ask them to open it. The page has them sign in to ZITADEL fresh, with a second factor, and approve or reject exactly this grant. You do not decide: mctl_approve_dev_loop refuses to decide a pending grant (403 decide_page_required) unless the server's break-glass is on, and even then do not call it on your own initiative or to relay a "yes" from chat. No decide_url means the grant is not pending or the page is not enabled on this server.

A human admin reads every grant and the requesting service its own; everyone else is refused 403.`),
		mcplib.WithString("workflow_id",
			mcplib.Description("The DevLoopWorkflow's Temporal workflow ID, e.g. dev-loop-mctlhq-mctl-telegram-296. Provide this or issue_url, not both."),
		),
		mcplib.WithString("issue_url",
			mcplib.Description("Full GitHub issue URL under the mctlhq org, e.g. https://github.com/mctlhq/mctl-telegram/issues/123. The workflow_id is derived from it. Provide this or workflow_id, not both."),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		workflowID := strings.TrimSpace(stringArg(req, "workflow_id"))
		issueURL := strings.TrimSpace(stringArg(req, "issue_url"))
		switch {
		case workflowID != "" && issueURL != "":
			return mcplib.NewToolResultError("provide workflow_id or issue_url, not both"), nil
		case workflowID == "" && issueURL == "":
			return mcplib.NewToolResultError("missing required argument: workflow_id or issue_url"), nil
		case issueURL != "":
			derived, err := temporalclient.WorkflowIDForIssueURL(issueURL)
			if err != nil {
				return mcplib.NewToolResultError(fmt.Sprintf("invalid issue_url: %v", err)), nil
			}
			workflowID = derived
		}
		body, status, err := s.apiGetStatus(ctx, "/api/v1/agents/dev-loop/"+url.PathEscape(workflowID)+"/approval")
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Grant state is UNKNOWN, the read failed: %v", err)), nil
		}
		var parsed struct {
			Code     string `json:"code"`
			Error    string `json:"error"`
			Approval struct {
				ID string `json:"id"`
			} `json:"approval"`
		}
		decodeErr := json.Unmarshal(body, &parsed)
		switch {
		// Only the API's typed code is proven absence: a bare 404 can be a
		// server that does not have this route yet.
		case status == http.StatusNotFound && decodeErr == nil && parsed.Code == "approval_grant_missing":
			return mcplib.NewToolResultError("No approval grant exists to decide: " + parsed.Error), nil
		case status == http.StatusOK && decodeErr == nil && parsed.Approval.ID != "":
			return mcplib.NewToolResultText(string(body)), nil
		case status == http.StatusOK:
			return mcplib.NewToolResultError("Grant state is UNKNOWN: the API answered 200 without a readable grant."), nil
		case decodeErr == nil && parsed.Error != "":
			return mcplib.NewToolResultError(fmt.Sprintf("Grant state is UNKNOWN (HTTP %d): %s", status, parsed.Error)), nil
		}
		return mcplib.NewToolResultError(fmt.Sprintf("Grant state is UNKNOWN (HTTP %d).", status)), nil
	}
	return tool, handler
}
