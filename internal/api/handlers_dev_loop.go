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

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/governance"
	"github.com/mctlhq/mctl-api/internal/operations"
	"github.com/mctlhq/mctl-api/internal/temporalclient"
	"github.com/mctlhq/mctl-api/internal/workitems"
)

// shepherdQueryTimeout bounds the best-effort shepherd_in_loop query so a
// worker outage degrades to "false" quickly instead of holding the HTTP
// request open until the API-wide 30s timeout.
const shepherdQueryTimeout = 3 * time.Second

// devLoopDescribeTimeout bounds each pre-start describe call startDevLoop
// makes, so a hung Temporal frontend fails fast instead of eating the
// request's full API-wide timeout. It is independent of the (shorter)
// roadmapWaveCallTimeout, which is derived from ServerWriteTimeout.
const devLoopDescribeTimeout = 10 * time.Second

// devLoopResultReadTimeout bounds restartIfAbandoned's read of a Completed
// run's result. It is its own deadline, not what the describe left over, so a
// slow but successful describe cannot pre-decide the read into a 502; and it
// is short, so describe plus read stay within 15s of the API-wide 30s and the
// restart keeps the rest (mctl-api#640).
const devLoopResultReadTimeout = 5 * time.Second

// devLoopOutcome* is the shared vocabulary both the single-issue start route
// and the roadmap wave route report; waveOutcome* in handlers_roadmap_wave.go
// are aliases of these so the two routes cannot drift on what
// "already_running" means.
const (
	devLoopOutcomeStarted        = "started"
	devLoopOutcomeAlreadyRunning = "already_running"
	devLoopOutcomeAlreadyExists  = "already_exists"
	devLoopOutcomeFailed         = "failed"
	// devLoopOutcomeRestartedAfterAbandon is the one outcome only the
	// single-issue route reports: the latest run was abandoned by an
	// operator, so a new run started on the same workflow id
	// (mctl-api#640). The roadmap wave route never produces it; see
	// restartIfAbandoned.
	devLoopOutcomeRestartedAfterAbandon = "restarted_after_abandon"
)

// devLoopStartResult is startDevLoop's answer: what happened, and everything
// a caller needs to report it (the pre-existing execution's status/run id, or
// the new run's id, or why nothing could be decided/started).
type devLoopStartResult struct {
	Outcome string
	Status  string // Temporal status of the pre-existing execution, when one exists
	RunID   string
	// PreviousRunID is the abandoned run a restarted_after_abandon start
	// replaced; empty for every other outcome.
	PreviousRunID string
	// NotRestarted says why an already_exists Completed run was not
	// restarted, once its result was read — for the audit trail, so a
	// skipped restart is not indistinguishable from one never considered.
	NotRestarted string
	Err          error
}

// startDevLoop implements the describe -> classify -> start decision shared
// by StartDevLoopWorkflow (the single-issue route) and ExecuteRoadmapWave
// (the wave route), so the two cannot report "already_running" or
// "already_exists" differently for the same execution (issue #287:
// StartDevLoopWorkflow used to report "started" even when
// WorkflowIDReusePolicy/WorkflowIDConflictPolicy silently absorbed the call
// into an existing run).
//
// It is deliberately composed of two separately-callable halves,
// classifyDevLoop and startDevLoopAfterNotFound: ExecuteRoadmapWave bounds
// each one with its own fresh per-item Temporal-call timeout (so one item's
// slow describe cannot eat its own start's budget, or another item's), while
// this function bounds the describe with devLoopDescribeTimeout and
// otherwise lets the caller's context govern the start.
//
// This route alone adds a third path: an already_exists classification goes
// through restartIfAbandoned (mctl-api#640), which the wave route deliberately
// does not call; its result read has its own devLoopResultReadTimeout.
//
// TOCTOU: two callers racing can both observe NotFound between the describe
// and the start; the second start is then absorbed by StartDevLoopWorkflow's
// WorkflowIDConflictPolicy USE_EXISTING and reported as "started" even though
// nothing new actually began. This is strictly narrower than the bug this
// function fixes (which reported every no-op as a start regardless of
// timing) and is not closable without dropping USE_EXISTING, which would be a
// cross-repo behaviour change to orchestrator/temporal/start.py's start
// policy — out of scope here (see mctl-api#404).
func startDevLoop(ctx context.Context, c DevLoopClient, issueURL, workflowID string) devLoopStartResult {
	dctx, cancel := context.WithTimeout(ctx, devLoopDescribeTimeout)
	result := classifyDevLoop(dctx, c, workflowID)
	cancel()
	if result.Outcome == devLoopOutcomeAlreadyExists {
		return restartIfAbandoned(ctx, c, issueURL, workflowID, result)
	}
	if result.Outcome != "" {
		return result
	}
	// Empty Outcome is classifyDevLoop's signal for "not found; start it".
	return startDevLoopAfterNotFound(ctx, c, issueURL, workflowID)
}

// startDevLoopWithoutRestart is startDevLoop without restartIfAbandoned, the
// composition ExecuteRoadmapWave uses: an abandoned loop reports
// already_exists instead of starting again. The orchestrator principal
// (mctl-api#963) starts through it, because an abandon is a person's
// decision that an automated re-triage must not silently undo; a human admin
// restarts the loop if it should run again.
func startDevLoopWithoutRestart(ctx context.Context, c DevLoopClient, issueURL, workflowID string) devLoopStartResult {
	dctx, cancel := context.WithTimeout(ctx, devLoopDescribeTimeout)
	result := classifyDevLoop(dctx, c, workflowID)
	cancel()
	if result.Outcome != "" {
		return result
	}
	return startDevLoopAfterNotFound(ctx, c, issueURL, workflowID)
}

// restartIfAbandoned decides what an already_exists classification means
// for the single-issue route (mctl-api#640). An operator's abandon is not a
// verdict on the issue: since the legacy approver relay was turned off
// (mctl-gitops#1913), a running DevLoop is the only way to implement a
// proposal, so a loop abandoned at its approval park would otherwise close
// the issue to DevLoop for good.
//
//   - status Completed, the run's result says "abandoned: ..." and its
//     `implement` is null -> start a new run on the same id and report
//     restarted_after_abandon with the abandoned run as PreviousRunID.
//   - status Completed and abandoned, but implement ran -> already_exists:
//     an abandon during implement or the merge watch leaves a PR behind,
//     and a fresh investigate over that would not resume it.
//   - status Completed with any other or no `ended` -> already_exists, as
//     before: the loop finished, or ended for a reason that is not an
//     operator's withdrawal (approval wait expired, issue closed, ...).
//   - status Completed but the result cannot be read -> failed, no start:
//     an unreadable result is not an abandoned one.
//   - any other closed status (Failed, Terminated, TimedOut, Canceled, ...)
//     -> already_exists without reading anything; abandon never ends a run
//     that way.
//
// The marker is the run's own result, not a memo or search attribute: the
// runs this exists for were abandoned before any such marker could have
// been written, and DevLoopResult.ended has carried "abandoned: <reason>"
// on every abandon path since mctl-agents#420.
//
// Only this route restarts. ExecuteRoadmapWave composes classifyDevLoop
// and startDevLoopAfterNotFound directly, so a wave keeps reporting an
// abandoned item as already_exists: a batch start must not silently undo an
// operator's abandon.
//
// The new run gets its own canonical execution: mctl-agents derives the
// engine ref per run (`<workflow id>#run_<run id>`), and DevLoopWorkflow.run
// ends its own `we_` on every exit, an abandon included. So the abandoned
// run leaves no open execution behind for decideDevLoopApproval's
// OpenExecutionsOfEngineRun to find beside the new one (execution_ambiguous);
// runs from before mctl-agents 1.76.0 never opened one at all.
//
// ctx governs the restart; the result read is bounded by
// devLoopResultReadTimeout derived from it.
//
// TOCTOU: the restart cannot be conditioned on which run closed (Temporal's
// reuse policy is per call, not per run), so a run that started and
// completed between the result read and the restart would be followed by
// another. And a run another caller started in that window would absorb this
// restart through USE_EXISTING: its id differs from the abandoned one, so
// this call reports restarted_after_abandon for a run it did not start — the
// same class as startDevLoop's TOCTOU, not closable without dropping
// USE_EXISTING. Both windows are a few milliseconds between admin calls on
// one issue.
func restartIfAbandoned(ctx context.Context, c DevLoopClient, issueURL, workflowID string, existing devLoopStartResult) devLoopStartResult {
	// An empty run id would make the read "whatever run is latest now" and
	// the echo guard below unreachable; without one the run is not restarted.
	if existing.Status != devLoopStatusCompleted || existing.RunID == "" {
		return existing
	}
	rctx, cancel := context.WithTimeout(ctx, devLoopResultReadTimeout)
	end, err := c.DevLoopEnded(rctx, workflowID, existing.RunID)
	cancel()
	if err != nil {
		return devLoopStartResult{Outcome: devLoopOutcomeFailed, Status: existing.Status, RunID: existing.RunID,
			Err: fmt.Errorf("could not read how the existing DevLoop run %s ended: %w", existing.RunID, err)}
	}
	switch {
	case end.Implemented:
		// Abandoned or not: a run that reached implement left its work behind.
		existing.NotRestarted = "the run reached the implement step"
		return existing
	case end.Ended == "":
		existing.NotRestarted = "the run finished with no abandon marker"
		return existing
	case !strings.HasPrefix(end.Ended, temporalclient.AbandonedEndedPrefix):
		existing.NotRestarted = fmt.Sprintf("ended %s is not an abandon", quoteForAudit(end.Ended))
		return existing
	}
	wf, runID, err := c.RestartAbandonedDevLoopWorkflow(ctx, issueURL)
	switch {
	case err != nil:
		return devLoopStartResult{Outcome: devLoopOutcomeFailed, PreviousRunID: existing.RunID,
			Err: fmt.Errorf("restart after abandoned run %s: %w", existing.RunID, err)}
	case wf != workflowID:
		return devLoopStartResult{Outcome: devLoopOutcomeFailed, PreviousRunID: existing.RunID,
			Err: fmt.Errorf("restarted workflow %s, planned %s", wf, workflowID)}
	case runID == existing.RunID:
		// The start was absorbed into the very run we read as closed, which
		// would mean the describe lied; never report that as a restart.
		return devLoopStartResult{Outcome: devLoopOutcomeFailed, PreviousRunID: existing.RunID,
			Err: fmt.Errorf("restart returned the abandoned run %s itself", runID)}
	default:
		return devLoopStartResult{Outcome: devLoopOutcomeRestartedAfterAbandon, RunID: runID, PreviousRunID: existing.RunID}
	}
}

// classifyDevLoop describes workflowID and decides whether a start should
// follow. A zero-value devLoopStartResult (empty Outcome, nil Err) means
// "not found: proceed to start" — every other case is terminal and callers
// must not start on top of it.
//
// It calls DescribeDevLoopExecution — not the plainer DescribeDevLoop — so a
// single Temporal describe RPC supplies both the status used to classify the
// execution and the run id reported alongside it. A second describe call
// purely to fetch the run id would be a redundant Temporal round trip:
// DescribeDevLoopExecution already returns both fields from the one call.
//
//   - describe succeeds and status == devLoopStatusRunning -> already_running, existing
//     run id, do NOT start.
//   - describe succeeds with any other status (a closed execution) ->
//     already_exists, existing run id, do NOT start (REJECT_DUPLICATE would
//     not restart it anyway).
//   - describe fails with temporalclient.IsNotFound -> the zero value: proceed.
//   - describe fails with any other error -> failed, WITHOUT starting: an
//     unreadable execution is never started blind.
func classifyDevLoop(ctx context.Context, c DevLoopClient, workflowID string) devLoopStartResult {
	exec, err := c.DescribeDevLoopExecution(ctx, workflowID)
	switch {
	case err != nil && !temporalclient.IsNotFound(err):
		// Cannot tell whether it exists: do not start blind.
		return devLoopStartResult{Outcome: devLoopOutcomeFailed, Err: fmt.Errorf("could not read the existing DevLoop: %w", err)}
	case err == nil && exec.Status == devLoopStatusRunning:
		return devLoopStartResult{Outcome: devLoopOutcomeAlreadyRunning, Status: exec.Status, RunID: exec.RunID}
	case err == nil:
		// A closed DevLoop is not restarted (REJECT_DUPLICATE); report it.
		return devLoopStartResult{Outcome: devLoopOutcomeAlreadyExists, Status: exec.Status, RunID: exec.RunID}
	default:
		return devLoopStartResult{}
	}
}

// startDevLoopAfterNotFound performs the actual start once classifyDevLoop
// has determined no execution exists yet, including the "started workflow X,
// planned Y" guard against trusting a start that reports a different id than
// expected.
func startDevLoopAfterNotFound(ctx context.Context, c DevLoopClient, issueURL, workflowID string) devLoopStartResult {
	wf, runID, err := c.StartDevLoopWorkflow(ctx, issueURL)
	switch {
	case err != nil:
		return devLoopStartResult{Outcome: devLoopOutcomeFailed, Err: err}
	case wf != workflowID:
		return devLoopStartResult{Outcome: devLoopOutcomeFailed, Err: fmt.Errorf("started workflow %s, planned %s", wf, workflowID)}
	default:
		return devLoopStartResult{Outcome: devLoopOutcomeStarted, RunID: runID}
	}
}

// TemporalAvailability is implemented by clients that may be configured but
// not yet connected (temporalclient.Reconnecting). Clients that do not
// implement it are treated as available.
type TemporalAvailability interface{ Available() error }

const (
	msgTemporalNotConfigured = "dev-loop Temporal client not configured"
	msgTemporalUnreachable   = "dev-loop Temporal client configured but currently unreachable"
)

// temporalState returns "" when the DevLoop client is usable, else the
// message to report.
// devLoopSignalTimeout bounds a DevLoop Temporal signal that runs detached
// from the HTTP request.
const devLoopSignalTimeout = 15 * time.Second

// devLoopSignalContext detaches a Temporal signal from request cancellation
// (the decision it delivers is already recorded) while keeping a deadline.
func devLoopSignalContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(parent), devLoopSignalTimeout)
}

func (h *Handlers) temporalState() string {
	if h.opts.TemporalClient == nil {
		return msgTemporalNotConfigured
	}
	if a, ok := h.opts.TemporalClient.(TemporalAvailability); ok && a.Available() != nil {
		return msgTemporalUnreachable
	}
	return ""
}

// requireTemporalAdmin mirrors requireAgentRegistryAdmin: configured,
// authenticated, admin. The dev-loop trigger path is a separate optional
// dependency from the agent registry store (a deployment can have one
// without the other), so it gets its own nil check.
func (h *Handlers) requireTemporalAdmin(w http.ResponseWriter, r *http.Request) (*auth.User, bool) {
	if msg := h.temporalState(); msg != "" {
		writeError(w, http.StatusServiceUnavailable, msg)
		return nil, false
	}
	user := auth.UserFromContext(r.Context())
	if user == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return nil, false
	}
	if !user.IsAdmin() {
		writeError(w, http.StatusForbidden, "dev-loop workflow control is admin-only")
		return nil, false
	}
	return user, true
}

// requireDevLoopRead admits what requireTemporalAdmin admits, plus a run token
// of the shepherd scope, whose sweep reads dev-loop liveness. It guards only
// the read: every other dev-loop route stays admin-only.
func (h *Handlers) requireDevLoopRead(w http.ResponseWriter, r *http.Request) bool {
	// The orchestrator principal reaches this read only for a workflow of an
	// allowed repository: orchestratorDevLoopGate has judged the path.
	if user := auth.UserFromContext(r.Context()); user != nil && (user.AgentScopeName() == auth.AgentScopeShepherd || user.IsOrchestratorDevLoop()) {
		if msg := h.temporalState(); msg != "" {
			writeError(w, http.StatusServiceUnavailable, msg)
			return false
		}
		return true
	}
	_, ok := h.requireTemporalAdmin(w, r)
	return ok
}

// requireDevLoopStart admits what requireTemporalAdmin admits, plus the
// orchestrator DevLoop principal (mctl-api#963), whose repository the
// handler then checks against its allow-list.
func (h *Handlers) requireDevLoopStart(w http.ResponseWriter, r *http.Request) (*auth.User, bool) {
	if user := auth.UserFromContext(r.Context()); user.IsOrchestratorDevLoop() {
		if msg := h.temporalState(); msg != "" {
			// The gate left this start's record to the handler.
			h.auditOrchestratorDevLoop(r, user, codeOrchestratorUnavailable, "")
			writeError(w, http.StatusServiceUnavailable, msg)
			return nil, false
		}
		return user, true
	}
	return h.requireTemporalAdmin(w, r)
}

type startDevLoopRequest struct {
	IssueURL string `json:"issue_url"`
}

// StartDevLoopWorkflow handles POST /api/v1/agents/dev-loop/start — the
// use_temporal path for mctl_trigger_issue (plan phase 4). Starts
// DevLoopWorkflow (orchestrator/temporal/workflows/dev_loop.py) on the
// shared Temporal deployment instead of submitting the investigate CWFT
// directly; the workflow itself pins a registry-resolved version and
// submits that same CWFT as its first activity.
//
// StartDevLoopWorkflow's own idempotency policies (REJECT_DUPLICATE +
// USE_EXISTING) mean a call against an id that already has a running or
// closed execution truly no-ops. Reporting every such call as "started"
// would be a lie (issue #287, portfolio#7): this handler describes before it
// starts, via the shared startDevLoop, and reports the real outcome.
func (h *Handlers) StartDevLoopWorkflow(w http.ResponseWriter, r *http.Request) {
	user, ok := h.requireDevLoopStart(w, r)
	if !ok {
		return
	}

	var body startDevLoopRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		h.auditOrchestratorDevLoopInvalid(r, user, "")
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if body.IssueURL == "" {
		h.auditOrchestratorDevLoopInvalid(r, user, "")
		writeError(w, http.StatusBadRequest, "missing required field: issue_url")
		return
	}

	workflowID, err := temporalclient.WorkflowIDForIssueURL(body.IssueURL)
	if err != nil {
		// Caller input (a malformed issue_url) — real 400, not audited, same
		// as before this change, except for the orchestrator principal,
		// every one of whose calls is audited (mctl-api#963).
		h.auditOrchestratorDevLoopInvalid(r, user, body.IssueURL)
		writeError(w, http.StatusBadRequest, "invalid issue_url: "+err.Error())
		return
	}

	if user.IsOrchestratorDevLoop() {
		// The orchestrator starts loops only for allowed repositories
		// (mctl-api#963). The URL already parsed above, so this cannot fail.
		if repo, _ := temporalclient.RepoForIssueURL(body.IssueURL); !orchestratorDevLoopRepoAllowed(repo) {
			h.auditOrchestratorDevLoop(r, user, codeOrchestratorRepoNotAllowed, body.IssueURL)
			writeErrorCode(w, http.StatusForbidden, codeOrchestratorRepoNotAllowed,
				orchestratorDevLoopRefusalText[codeOrchestratorRepoNotAllowed], nil)
			return
		}
	}

	auditParams := map[string]string{"issue_url": body.IssueURL}

	start := startDevLoop
	if user.IsOrchestratorDevLoop() {
		start = startDevLoopWithoutRestart
	}
	startCtx, marker := h.proposalReviewStartContext(r.Context(), user)
	result := start(startCtx, h.opts.TemporalClient, body.IssueURL, workflowID)
	h.recordProposalReviewStart(r.Context(), user, marker, workflowID, result)
	auditParams["outcome"] = result.Outcome

	switch result.Outcome {
	case devLoopOutcomeStarted:
		h.logAudit(r, audit.Entry{
			UserID:       user.ID,
			Operation:    "dev-loop-start",
			Parameters:   auditParams,
			WorkflowName: workflowID,
			Status:       "succeeded",
			RiskLevel:    string(operations.RiskMedium),
		})
		writeJSON(w, http.StatusAccepted, map[string]interface{}{
			"workflow_id": workflowID,
			"run_id":      result.RunID,
			"started":     true,
			"outcome":     result.Outcome,
			"message":     "DevLoopWorkflow started. Its implement step is decided by a person on the DevLoop decide page: once the proposal waits for approval, read decide_url with GET /api/v1/agents/dev-loop/{workflow_id}/approval and hand it to them.",
		})
	case devLoopOutcomeRestartedAfterAbandon:
		auditParams["previous_run_id"] = result.PreviousRunID
		h.logAudit(r, audit.Entry{
			UserID:       user.ID,
			Operation:    "dev-loop-start",
			Parameters:   auditParams,
			WorkflowName: workflowID,
			Status:       "succeeded",
			RiskLevel:    string(operations.RiskMedium),
			Message:      "restarted after abandoned run " + result.PreviousRunID + " (new run " + result.RunID + ")",
		})
		writeJSON(w, http.StatusAccepted, map[string]interface{}{
			"workflow_id":     workflowID,
			"run_id":          result.RunID,
			"previous_run_id": result.PreviousRunID,
			"started":         true,
			"outcome":         result.Outcome,
			"message":         "The previous DevLoopWorkflow run for this issue was abandoned, so a new run started on the same workflow id. It re-investigates the issue; its implement step is decided by a person on the DevLoop decide page (decide_url from GET /api/v1/agents/dev-loop/{workflow_id}/approval).",
		})
	case devLoopOutcomeAlreadyRunning:
		h.logAudit(r, audit.Entry{
			UserID:       user.ID,
			Operation:    "dev-loop-start",
			Parameters:   auditParams,
			WorkflowName: workflowID,
			Status:       "succeeded",
			RiskLevel:    string(operations.RiskMedium),
			Message:      "not started: already_running (run " + result.RunID + ")",
		})
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"workflow_id": workflowID,
			"run_id":      result.RunID,
			"started":     false,
			"outcome":     result.Outcome,
			"status":      result.Status,
			"message":     "A DevLoopWorkflow is already running for this issue; nothing new was started. Check its progress with GET /api/v1/agents/dev-loop/{workflow_id}.",
		})
	case devLoopOutcomeAlreadyExists:
		h.logAudit(r, audit.Entry{
			UserID:       user.ID,
			Operation:    "dev-loop-start",
			Parameters:   auditParams,
			WorkflowName: workflowID,
			Status:       "succeeded",
			RiskLevel:    string(operations.RiskMedium),
			Message:      "not started: already_exists (run " + result.RunID + ", status " + result.Status + notRestartedSuffix(result.NotRestarted) + ")",
		})
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"workflow_id": workflowID,
			"run_id":      result.RunID,
			"started":     false,
			"outcome":     result.Outcome,
			"status":      result.Status,
			"message":     "A DevLoopWorkflow already ran for this issue and is not restarted; nothing new was started. Only a run abandoned before it reached the implement step is restarted.",
		})
	default: // devLoopOutcomeFailed
		if result.PreviousRunID != "" {
			// A failed restart: record which abandoned run it was replacing.
			auditParams["previous_run_id"] = result.PreviousRunID
		}
		h.logAudit(r, audit.Entry{
			UserID:     user.ID,
			Operation:  "dev-loop-start",
			Parameters: auditParams,
			Status:     "failed",
			RiskLevel:  string(operations.RiskMedium),
			Message:    "failed to start dev-loop workflow: " + result.Err.Error(),
		})
		if errors.Is(result.Err, temporalclient.ErrUnavailable) {
			writeError(w, http.StatusServiceUnavailable, msgTemporalUnreachable)
			return
		}
		writeError(w, http.StatusBadGateway, "failed to start dev-loop workflow: "+result.Err.Error())
	}
}

type approveDevLoopRequest struct {
	// Approver is accepted only so an explicit value can be REJECTED rather
	// than silently ignored. The approver is taken from the caller's verified
	// identity; see ApproveDevLoopWorkflow. Dropping the field instead would
	// let a caller that still sends one believe it was honoured.
	Approver string `json:"approver"`
	Reason   string `json:"reason"`
	// Binding names the grant, context and content the person was shown.
	Binding *decisionBinding `json:"binding,omitempty"`
}

// ApproveDevLoopWorkflow handles POST /api/v1/agents/dev-loop/{workflow_id}/approve
// — the durable "human flips it to accepted" step, expressed as a Temporal
// signal instead of a gitops .status.yaml edit. The optional JSON body
// {reason?} rides on the signal.
//
// This is the one place in the pipeline where a human actually performs the
// act of approving: an authenticated HTTP call. So the approver is taken from
// the caller's verified identity and nowhere else. It used to merely DEFAULT
// to that identity, which made `approved_by` in the gitops proposal a
// self-asserted string — any authenticated admin could record the approval
// under a colleague's name, and nothing downstream could tell the difference
// (gitops#986).
//
// A request that still carries an `approver` is rejected rather than having
// the field quietly ignored: a caller that believes it is setting the
// approver must be told it is not.
//
// Since the owner decision of 2026-11-18 a bearer-token call no longer
// decides: deciding a pending grant, or recording a legacy approval with no
// grant, is refused with 403 decide_page_required (and the decide_url of a
// pending grant) unless it comes from the decide page or
// DEVLOOP_BEARER_APPROVE_ENABLED is on; see mayDecideDevLoop. A grant a
// person already approved is still re-sent as its approval_ref: that call
// decides nothing, and it is the one way to deliver a decision whose signal
// was lost after the decide page recorded it (the page then reports the
// grant approved and offers nothing more, and the run parks on the signal).
// The generic decision route no longer approves an mctl-agents-approve
// grant from a bearer either (DecideActionApproval), so an approved grant
// was decided on the page, under the break-glass, or before this rule.
func (h *Handlers) ApproveDevLoopWorkflow(w http.ResponseWriter, r *http.Request) {
	user, ok := h.requireTemporalAdmin(w, r)
	if !ok {
		return
	}
	// Approving is the human act (mctl-api#571 R4). requireTemporalAdmin
	// admits the service principal, which carries the admins group and
	// legitimately reads and starts DevLoops; it must never approve one.
	if !isHumanAdmin(user) {
		h.logAudit(r, audit.Entry{
			UserID:       user.ID,
			Operation:    "dev-loop-approve",
			WorkflowName: chi.URLParam(r, "workflow_id"),
			Status:       "denied",
			RiskLevel:    string(operations.RiskMedium),
			Message:      aarCodeDeciderForbidden + ": not a human admin acting directly",
		})
		writeErrorCode(w, http.StatusForbidden, aarCodeDeciderForbidden,
			"approving a DevLoop is admin-only and must be done by a human acting directly", nil)
		return
	}

	workflowID := chi.URLParam(r, "workflow_id")
	if workflowID == "" {
		writeError(w, http.StatusBadRequest, "missing workflow_id path parameter")
		return
	}

	// Refuse a body naming who acted before decoding it (mctl-api#376 slice
	// B3): additive only, so the approver-equals-caller tolerance, the admin
	// check and the EOF-tolerant decode just below are unchanged -- those
	// belong to Slice C.
	if !refuseIdentityFields(w, r, maxExecutionRequestBodyBytes) {
		return
	}

	var body approveDevLoopRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if body.Approver != "" && body.Approver != user.ID {
		writeError(w, http.StatusBadRequest,
			"approver is not an input: it is taken from the authenticated caller. Remove the field from the request body.")
		return
	}
	// Deliberately not stamping an "approver_verified" flag onto the signal
	// yet: nothing downstream reads one, and a field no consumer checks is
	// documentation pretending to be enforcement. The remaining half of
	// gitops#986 — having the implement step enforce
	// control.requires_human_approval — is where that carrier belongs, added
	// together with the code that reads it.
	approver := user.ID
	auditParams := map[string]string{"approver": approver}
	ref, ok := h.decideDevLoopApproval(w, r, user, workflowID, body.Reason, auditParams, body.Binding)
	if !ok {
		return
	}
	// A decided grant travels as its id alone: the worker exercises it and
	// the recorded approver comes from the grant (mctl-api#571 R8). Without
	// one the legacy payload names the authenticated caller, as before.
	payload := map[string]string{}
	if ref != "" {
		payload["approval_ref"] = ref
		auditParams["approval_ref"] = ref
	} else {
		payload["approver"] = approver
	}
	if body.Reason != "" {
		payload["reason"] = body.Reason
		auditParams["reason"] = body.Reason
	}

	// The decision is already durable: a cancelled request must not drop the
	// signal, so it runs detached from the request with its own deadline.
	sigCtx, sigCancel := devLoopSignalContext(r.Context())
	signal := func() error { return h.opts.TemporalClient.SignalApprove(sigCtx, workflowID, payload) }
	var err error
	if h.opts.WorkItems != nil {
		err = h.opts.WorkItems.DispatchPublicApproval(sigCtx, workflowID, h.opts.SourceSchemaRequired || h.opts.SourcePolicyFile != "", signal)
	} else {
		err = signal()
	}
	sigCancel()
	if err != nil {
		if temporalclient.IsNotFound(err) {
			h.logAudit(r, audit.Entry{
				UserID:       user.ID,
				Operation:    "dev-loop-approve",
				Parameters:   auditParams,
				WorkflowName: workflowID,
				Status:       "failed",
				RiskLevel:    string(operations.RiskMedium),
				Message:      "workflow not found",
			})
			writeError(w, http.StatusNotFound, "workflow not found: "+workflowID)
			return
		}
		h.logAudit(r, audit.Entry{
			UserID:       user.ID,
			Operation:    "dev-loop-approve",
			Parameters:   auditParams,
			WorkflowName: workflowID,
			Status:       "failed",
			RiskLevel:    string(operations.RiskMedium),
			Message:      "signal failed: " + err.Error(),
		})
		if errors.Is(err, temporalclient.ErrUnavailable) {
			writeError(w, http.StatusServiceUnavailable, msgTemporalUnreachable)
			return
		}
		writeError(w, http.StatusBadGateway, "failed to signal approval: "+err.Error())
		return
	}

	h.logAudit(r, audit.Entry{
		UserID:       user.ID,
		Operation:    "dev-loop-approve",
		Parameters:   auditParams,
		WorkflowName: workflowID,
		Status:       "succeeded",
		RiskLevel:    string(operations.RiskMedium),
	})
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"workflow_id": workflowID,
		"signalled":   "approve",
	})
}

// Typed refusals of the grant path of ApproveDevLoopWorkflow (mctl-api#571).
const (
	devLoopCodeGrantMissing       = "approval_grant_missing"
	devLoopCodeExecutionAmbiguous = "execution_ambiguous"
	// devLoopCodeDecidePageRequired refuses a bearer-token decision of a
	// DevLoop approval: it is made on the decide page only (owner decision
	// 2026-11-18), unless DEVLOOP_BEARER_APPROVE_ENABLED is on.
	devLoopCodeDecidePageRequired = "decide_page_required"
)

// mayDecideDevLoop reports whether this request may DECIDE a DevLoop
// approval: approve a pending mctl-agents-approve grant, or record a legacy
// approval with no grant at all. The owner's identity token is also held by
// AI clients (the mctl CLI token Claude Code and Codex use, the claude.ai and
// ChatGPT MCP connectors), so a bearer call cannot be told apart from the
// owner's own click. Only the decide page's fresh second-factor sign-in can,
// and its approve runs ApproveDevLoopWorkflow in-process under
// withDecidePage. DEVLOOP_BEARER_APPROVE_ENABLED is the break-glass.
func (h *Handlers) mayDecideDevLoop(r *http.Request) bool {
	return fromDecidePage(r.Context()) || h.opts.DevLoopBearerApproveEnabled
}

// refuseDevLoopBearerDecision answers a bearer call that would decide a
// DevLoop approval: 403 decide_page_required, audited as denied, with the
// decide page link for the grant when there is a pending one and the page is
// enabled. ref is the grant, "" when there is none.
func (h *Handlers) refuseDevLoopBearerDecision(w http.ResponseWriter, r *http.Request, user *auth.User, workflowID, ref string, auditParams map[string]string, decideURL string) {
	params := map[string]string{}
	for k, v := range auditParams {
		params[k] = v
	}
	if ref != "" {
		params["approval_ref"] = ref
	}
	h.logAudit(r, audit.Entry{
		UserID:       user.ID,
		Operation:    "dev-loop-approve",
		Parameters:   params,
		WorkflowName: workflowID,
		Status:       "denied",
		RiskLevel:    string(operations.RiskMedium),
		Message:      devLoopCodeDecidePageRequired + ": a bearer-token caller may not decide a DevLoop approval",
	})
	msg := "a DevLoop approval is decided on the DevLoop decide page only, by a person signing in there with a second factor; " +
		"a bearer token cannot prove a person decided, because AI clients hold it too. "
	details := map[string]interface{}{"workflow_id": workflowID}
	if ref != "" {
		details["approval_ref"] = ref
	}
	switch {
	case decideURL != "":
		details["decide_url"] = decideURL
		msg += "Hand decide_url to the person who decides; do not open it on their behalf."
	case ref != "":
		msg += "Read decide_url with GET /api/v1/agents/dev-loop/{workflow_id}/approval and hand it to the person who decides."
	default:
		msg += "This DevLoop has no approval grant to decide, so there is nothing the decide page can offer; " +
			"the legacy approval without a grant needs DEVLOOP_BEARER_APPROVE_ENABLED (break-glass)."
	}
	writeErrorCode(w, http.StatusForbidden, devLoopCodeDecidePageRequired, msg, details)
}

// mayDirectApproveProposal reports whether a caller off the grant path may
// submit mctl-agents-approve itself. That operation flips a proposal's
// .status.yaml to accepted: it IS the decision, so it falls under the same
// decide-page-only rule as the DevLoop approve route (owner decision
// 2026-11-18). Without the break-glass nobody may; with it, a human admin
// acting directly only, never a service, agent, surface or relayed caller.
// isHumanAdmin alone does not exclude an agent run credential, so that is
// checked here too.
//
// The DevLoop worker never comes through here: after the decide page
// approves the grant, the worker's agent run exercises it as
// X-MCTL-On-Behalf-Of: aar_..., which ExecuteOperation authorizes from the
// grant (grantAuthorized) before this check is reached.
func (h *Handlers) mayDirectApproveProposal(r *http.Request, user *auth.User) bool {
	return h.mayDecideDevLoop(r) && isHumanAdmin(user) && !user.IsAgent()
}

// refuseDirectProposalApprove answers a direct mctl-agents-approve that
// mayDirectApproveProposal refused: 403 decide_page_required, audited as a
// denied mctl-agents-approve with that refusal code. When the proposal maps
// to a DevLoop whose newest grant is pending and the page is enabled, the
// refusal carries that grant's decide_url. The lookup is best effort: a read
// that fails only leaves the link out (and is logged), it never turns the
// refusal into anything else.
func (h *Handlers) refuseDirectProposalApprove(w http.ResponseWriter, r *http.Request, user *auth.User, op operations.Operation, input map[string]string) {
	params := legacyRelayParams(user, op.Name, input)
	details := map[string]interface{}{}
	// An error leaves workflowID "": the proposal names no DevLoop.
	workflowID, _ := temporalclient.WorkflowIDForProposalRef(input["service"] + "/" + input["slug"])
	var ref, decideURL string
	if workflowID != "" {
		params["workflow_id"] = workflowID
		details["workflow_id"] = workflowID
		ref, decideURL = h.pendingDevLoopDecideURL(r.Context(), user, workflowID)
	}
	if ref != "" {
		params["approval_ref"] = ref
		details["approval_ref"] = ref
	}
	h.logAudit(r, audit.Entry{
		UserID:       user.ID,
		Operation:    op.Name,
		Parameters:   params,
		WorkflowName: workflowID,
		Status:       "denied",
		RiskLevel:    string(op.RiskLevel),
		Message:      devLoopCodeDecidePageRequired + ": a bearer-token caller may not approve a proposal with " + op.Name,
		RefusalCode:  devLoopCodeDecidePageRequired,
	})
	msg := "a proposal is approved on the DevLoop decide page only, by a person signing in there with a second factor; " +
		"a bearer token cannot prove a person decided, because AI clients hold it too, so " + op.Name +
		" is not submitted from a bearer token. "
	switch {
	case decideURL != "":
		details["decide_url"] = decideURL
		msg += "Hand decide_url to the person who decides; do not open it on their behalf."
	case workflowID != "":
		msg += "Read decide_url with GET /api/v1/agents/dev-loop/" + workflowID + "/approval and hand it to the person who decides."
	default:
		msg += "Read decide_url with GET /api/v1/agents/dev-loop/{workflow_id}/approval for the proposal's DevLoop and hand it to the person who decides."
	}
	writeErrorCode(w, http.StatusForbidden, devLoopCodeDecidePageRequired, msg, details)
}

// pendingDevLoopDecideURL is the decide_url of workflowID's newest
// mctl-agents-approve grant when that grant is pending and the page is
// enabled and user may read that grant (canSeeActionApproval, the rule of
// GetDevLoopApproval); "" otherwise, including when the store could not be
// read.
func (h *Handlers) pendingDevLoopDecideURL(ctx context.Context, user *auth.User, workflowID string) (ref, decideURL string) {
	if h.opts.WorkItems == nil {
		return "", ""
	}
	execs, err := h.opts.WorkItems.OpenExecutionsOfEngineRun(ctx, workitems.EngineTemporal, workflowID)
	if err != nil {
		slog.Warn("direct approve refusal: decide_url lookup failed", "workflow_id", workflowID, "error", err)
		return "", ""
	}
	if len(execs) != 1 {
		return "", ""
	}
	list, err := h.opts.WorkItems.ActionApprovals(ctx, workitems.ActionApprovalFilter{
		ExecutionID: execs[0].ID, ActionKind: devLoopApprovalKind, Limit: 1,
	})
	if err != nil {
		slog.Warn("direct approve refusal: decide_url lookup failed", "workflow_id", workflowID, "error", err)
		return "", ""
	}
	if len(list) == 0 || list[0].State != workitems.ApprovalPending {
		return "", ""
	}
	newest := &list[0]
	if !canSeeActionApproval(user, newest) {
		return "", ""
	}
	dc := h.decisionContext(newest)
	u, _ := h.targetDecideURL(workflowID, newest.Target, decisionBinding{
		ApprovalRef: newest.ID, ContextDigest: dc.ContextDigest, ContentDigest: dc.ArtifactHash,
	})
	return newest.ID, u
}

// GetDevLoopApproval handles GET /api/v1/agents/dev-loop/{workflow_id}/approval
// (mctl-api#936): the grant a bound approve of this workflow would decide,
// with its decision context, so a reviewer can check what they are about to
// bind to. It resolves the grant as decideDevLoopApproval does and changes
// nothing.
//
// A human admin reads every grant and the requesting service its own; anyone
// else is refused before the store is asked. 404 is reported only when the
// store proved there is no open execution or no grant; a store that could not
// be read is a 503, never "no grant".
func (h *Handlers) GetDevLoopApproval(w http.ResponseWriter, r *http.Request) {
	user, ok := h.workItemsUser(w, r)
	if !ok {
		return
	}
	forbidden := func() {
		writeErrorCode(w, http.StatusForbidden, aarCodeReaderForbidden, "action approvals are read by admins and their requester", nil)
	}
	if !isHumanAdmin(user) && !isDirectService(user) {
		forbidden()
		return
	}
	workflowID := chi.URLParam(r, "workflow_id")
	if workflowID == "" {
		writeError(w, http.StatusBadRequest, "missing workflow_id path parameter")
		return
	}
	unavailable := func(err error) {
		slog.Error("dev-loop approval read: grant lookup failed", "workflow_id", workflowID, "error", err)
		writeErrorCode(w, http.StatusServiceUnavailable, wiCodeUnavailable, "could not read the DevLoop's approval grant", nil)
	}
	ctx := r.Context()
	execs, err := h.opts.WorkItems.OpenExecutionsOfEngineRun(ctx, workitems.EngineTemporal, workflowID)
	switch {
	case err != nil:
		unavailable(err)
		return
	case len(execs) == 0:
		writeErrorCode(w, http.StatusNotFound, devLoopCodeGrantMissing, "no open work-item execution is attached for this workflow", nil)
		return
	case len(execs) > 1:
		writeErrorCode(w, http.StatusConflict, devLoopCodeExecutionAmbiguous,
			fmt.Sprintf("%d open work-item executions are attached for this workflow; resolve them before approving", len(execs)), nil)
		return
	}
	list, err := h.opts.WorkItems.ActionApprovals(ctx, workitems.ActionApprovalFilter{
		ExecutionID: execs[0].ID, ActionKind: devLoopApprovalKind, Limit: 1,
	})
	if err != nil {
		unavailable(err)
		return
	}
	if len(list) == 0 {
		writeErrorCode(w, http.StatusNotFound, devLoopCodeGrantMissing, "no "+devLoopApprovalKind+" approval for execution "+execs[0].ID, nil)
		return
	}
	newest := &list[0]
	if !canSeeActionApproval(user, newest) {
		forbidden()
		return
	}
	dc := h.decisionContext(newest)
	out := map[string]any{
		"schema_version":   workitems.ActionApprovalSchemaVersion,
		"workflow_id":      workflowID,
		"approval":         newest,
		"decision_context": dc,
	}
	// decide_url is the DevLoop decide page for exactly this grant, offered
	// only while it is pending and only when the page is enabled. It is for
	// a person to open and sign in on with a second factor; an AI client
	// hands it over and does not decide in its place (mctl-api#964).
	if newest.State == workitems.ApprovalPending {
		if u, ok := h.targetDecideURL(workflowID, newest.Target, decisionBinding{
			ApprovalRef: newest.ID, ContextDigest: dc.ContextDigest, ContentDigest: dc.ArtifactHash,
		}); ok {
			out["decide_url"] = u
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// decideDevLoopApproval resolves workflowID to the run's one open we_
// execution (engine temporal, engine_ref the workflow id or, for a run
// dispatched from an execution request, "<workflow_id>#<request_id>"),
// and lets that execution's newest mctl-agents-approve grant, in any
// state, decide (mctl-api#571 R3): a pending one is approved as the caller
// and its id returned to signal; an approved, unconsumed one is returned as
// is, so a retry after a lost signal re-sends it instead of falling back to
// the legacy payload; a denied, consumed or expired one is refused.
//
// It returns "" with ok=true when there is no grant to decide and the
// legacy payload is still allowed; with the legacy payload disabled that is
// a 409. A store that cannot be read is a 503 and never "no grant": a read
// that failed is not evidence that nothing is pending.
func (h *Handlers) decideDevLoopApproval(w http.ResponseWriter, r *http.Request, user *auth.User, workflowID, reason string, auditParams map[string]string, bind *decisionBinding) (string, bool) {
	refuse := func(status int, code, msg string) (string, bool) {
		h.logAudit(r, audit.Entry{
			UserID:       user.ID,
			Operation:    "dev-loop-approve",
			Parameters:   auditParams,
			WorkflowName: workflowID,
			Status:       "failed",
			RiskLevel:    string(operations.RiskMedium),
			Message:      code + ": " + msg,
		})
		writeErrorCode(w, status, code, msg, nil)
		return "", false
	}
	if missing := h.bindingGate(r, user, bindingRouteDevLoop, workflowID, bind); missing != nil {
		h.auditActionApprovalRefusal(r, user, "action_approval.decision_refused", workflowID, aarCodeBindingMissing)
		writeActionApprovalError(w, &bindingMissingError{missing: missing})
		return "", false
	}
	noGrant := func(why string) (string, bool) {
		// A bound decision names a grant, so with none to match it there is
		// nothing to decide: it never falls back to the unbound legacy
		// payload, which would approve a made-up approval_ref (and satisfy
		// enforce) without binding to anything.
		if bind != nil {
			return refuse(http.StatusConflict, devLoopCodeGrantMissing,
				why+"; the decision names "+bind.ApprovalRef+" and there is no grant to bind it to")
		}
		if h.opts.LegacyApproverDisabled {
			return refuse(http.StatusConflict, devLoopCodeGrantMissing,
				why+"; the legacy approver payload is disabled (MCTL_AGENTS_APPROVE_LEGACY_APPROVER=false)")
		}
		// A legacy approval records the caller as the approver: it is a
		// decision, so it is the decide page's or the break-glass's alone.
		if !h.mayDecideDevLoop(r) {
			h.refuseDevLoopBearerDecision(w, r, user, workflowID, "", auditParams, "")
			return "", false
		}
		return "", true
	}
	unavailable := func(err error) (string, bool) {
		slog.Error("dev-loop approve: grant lookup failed", "workflow_id", workflowID, "error", err)
		return refuse(http.StatusServiceUnavailable, wiCodeUnavailable, "could not read the DevLoop's approval grant")
	}
	if h.opts.WorkItems == nil {
		if h.opts.SourceSchemaRequired || h.opts.SourcePolicyFile != "" || h.opts.LegacyApproverDisabled || bind != nil {
			return refuse(http.StatusServiceUnavailable, wiCodeUnavailable,
				"the work-item store is not configured, so the DevLoop's approval grant cannot be read")
		}
		if !h.mayDecideDevLoop(r) {
			h.refuseDevLoopBearerDecision(w, r, user, workflowID, "", auditParams, "")
			return "", false
		}
		return "", true
	}
	ctx := r.Context()
	execs, err := h.opts.WorkItems.OpenExecutionsOfEngineRun(ctx, workitems.EngineTemporal, workflowID)
	if err == nil && len(execs) <= 1 {
		var item, execution string
		if len(execs) == 1 {
			item, execution = execs[0].WorkItemID, execs[0].ID
		}
		if guardErr := h.opts.WorkItems.CheckPublicApproval(ctx, item, execution, workflowID, h.opts.SourceSchemaRequired || h.opts.SourcePolicyFile != ""); guardErr != nil {
			if errors.Is(guardErr, workitems.ErrSourceForbidden) {
				return refuse(http.StatusForbidden, "private_decision_required", "private approval requires the decide page")
			}
			return unavailable(guardErr)
		}
	}
	switch {
	case err != nil:
		return unavailable(err)
	case len(execs) == 0:
		return noGrant("no open work-item execution is attached for this workflow")
	case len(execs) > 1:
		return refuse(http.StatusConflict, devLoopCodeExecutionAmbiguous,
			fmt.Sprintf("%d open work-item executions are attached for this workflow; resolve them before approving", len(execs)))
	}
	exec := execs[0]
	auditParams["execution_id"] = exec.ID
	// The newest grant of this execution decides, whatever its state: an
	// older live grant must not outrank a newer recorded denial.
	list, err := h.opts.WorkItems.ActionApprovals(ctx, workitems.ActionApprovalFilter{
		ExecutionID: exec.ID, ActionKind: devLoopApprovalKind, Limit: 1,
	})
	if err != nil {
		return unavailable(err)
	}
	if len(list) == 0 {
		return noGrant("no " + devLoopApprovalKind + " approval for execution " + exec.ID)
	}
	newest := list[0]
	// A bound decision decides the named grant and never the newest one: a
	// card for a superseded grant must not approve its successor.
	if bind != nil && bind.ApprovalRef != newest.ID {
		h.auditActionApprovalRefusal(r, user, "action_approval.decision_refused", bind.ApprovalRef, aarCodeContextChanged,
			map[string]string{"current_approval_ref": newest.ID})
		writeErrorCode(w, http.StatusConflict, aarCodeContextChanged, governance.ErrContextChanged.Error(),
			map[string]interface{}{"current_approval_ref": newest.ID, "reapproval_required": true})
		return "", false
	}
	if workitems.IsSourceTarget(newest.Target) {
		return refuse(http.StatusForbidden, "private_decision_required", "private approval requires the decide page")
	}
	switch newest.State {
	case workitems.ApprovalApproved:
		if bind != nil && !bindingMatches(bind, &newest, newest.DecidedContextDigest) {
			h.auditActionApprovalRefusal(r, user, "action_approval.decision_refused", newest.ID, aarCodeContextChanged)
			writeActionApprovalError(w, governance.ErrContextChanged)
			return "", false
		}
		return newest.ID, true
	case workitems.ApprovalPending:
		// Deciding the grant is the human act; see mayDecideDevLoop.
		if !h.mayDecideDevLoop(r) {
			dc := h.decisionContext(&newest)
			u, _ := h.targetDecideURL(workflowID, newest.Target, decisionBinding{
				ApprovalRef: newest.ID, ContextDigest: dc.ContextDigest, ContentDigest: dc.ArtifactHash,
			})
			h.refuseDevLoopBearerDecision(w, r, user, workflowID, newest.ID, auditParams, u)
			return "", false
		}
		digest, ok := h.guardDecision(w, r, user, &newest, workitems.DecisionApprove, "", bind)
		if !ok {
			return "", false
		}
		decided, err := h.opts.WorkItems.DecideActionApproval(ctx, h.decisionCapture(workitems.ActionDecisionInput{
			ID: newest.ID, DecidedBy: principalOf(user), Decision: workitems.DecisionApprove, Reason: reason,
			DecidedByPrincipalID: user.PrincipalID(), DecidedViaPrincipalID: user.ViaPrincipalID(),
		}, digest))
		if err != nil {
			if code := actionApprovalRefusalCode(err); code != "" {
				h.auditActionApprovalRefusal(r, user, "action_approval.decision_refused", newest.ID, code)
			}
			writeActionApprovalError(w, err)
			return "", false
		}
		h.auditActionApproval(r, user, "action_approval.decision", decided, operations.RiskMedium)
		return decided.ID, true
	}
	// Denied, spent or let expire: a recorded outcome, not an absent gate.
	// Answering it with the legacy payload would approve past an explicit
	// human "no", so only an execution that never had a grant falls back.
	code, ok := closedApprovalCodes[newest.State]
	if !ok {
		code = aarCodeNotApproved
	}
	return refuse(http.StatusConflict, code,
		"the DevLoop's approval "+newest.ID+" is "+newest.State+"; it cannot be approved again")
}

// closedApprovalCodes are the typed refusals of an approve call whose
// DevLoop grant is no longer live.
var closedApprovalCodes = map[string]string{
	workitems.ApprovalDenied:   aarCodeDenied,
	workitems.ApprovalConsumed: aarCodeConsumed,
	workitems.ApprovalExecuted: aarCodeExecuted,
	workitems.ApprovalInFlight: aarCodeInFlight,
	workitems.ApprovalExpired:  aarCodeExpired,
}

type abandonDevLoopRequest struct {
	Reason string `json:"reason"`
}

// devLoopOutcomeSignalled and devLoopOutcomeAlreadyFinished are the two
// answers AbandonDevLoopWorkflow gives on success.
const (
	devLoopOutcomeSignalled       = "signalled"
	devLoopOutcomeAlreadyFinished = "already_finished"
)

// AbandonDevLoopWorkflow handles POST /api/v1/agents/dev-loop/{workflow_id}/abandon
// (mctl-api#392) — the MCP-reachable form of mctl-agents#420's
// `python -m orchestrator.temporal.cli abandon`. It sends the workflow's
// `abandon` signal rather than Temporal `terminate`, because terminate skips
// `_watch_pr`'s `finally`, where the lifecycle-ownership row is released.
//
// The body is {"reason": "<required>"}. Who ended the loop is the
// authenticated caller, recorded on the signal and in the audit log the same
// way ApproveDevLoopWorkflow records the approver, and never read from the
// body: unknown fields are rejected, so `abandoned_by` cannot be supplied.
//
// The execution is described first, so the answer is always an observation:
//   - no execution under this id: 404;
//   - an execution that already finished: 200 with its final status and
//     outcome already_finished, nothing signalled, so a retry is harmless;
//   - a running execution: signalled, 200 with outcome signalled. The
//     workflow ends at its next observation point, so the status reported is
//     still Running; mctl_get_dev_loop shows the terminal status after.
//
// Any Temporal error is a 502, never a success. The signal is pinned to the
// run the describe observed, so a run that closed in between -- even one
// already replaced by a new run under the same workflow id -- answers
// NotFound rather than abandoning a loop nobody looked at. That NotFound is
// answered from a second describe rather than assumed either way; a new
// run found there is reported as a 409, not abandoned.
func (h *Handlers) AbandonDevLoopWorkflow(w http.ResponseWriter, r *http.Request) {
	user, ok := h.requireTemporalAdmin(w, r)
	if !ok {
		return
	}

	workflowID := chi.URLParam(r, "workflow_id")
	if workflowID == "" {
		writeError(w, http.StatusBadRequest, "missing workflow_id path parameter")
		return
	}
	if !refuseIdentityFields(w, r, maxExecutionRequestBodyBytes) {
		return
	}

	var body abandonDevLoopRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest,
			"invalid JSON: "+err.Error()+" (the body is {\"reason\": ...}; who abandoned the loop is taken from the authenticated caller)")
		return
	}
	reason := strings.TrimSpace(body.Reason)
	if reason == "" {
		writeError(w, http.StatusBadRequest, "missing required field: reason")
		return
	}

	auditParams := map[string]string{"abandoned_by": user.ID, "reason": reason}
	fail := func(code int, message, clientMessage string) {
		h.logAudit(r, audit.Entry{
			UserID:       user.ID,
			Operation:    "dev-loop-abandon",
			Parameters:   auditParams,
			WorkflowName: workflowID,
			Status:       "failed",
			RiskLevel:    string(operations.RiskMedium),
			Message:      message,
		})
		writeError(w, code, clientMessage)
	}
	finished := func(exec *temporalclient.DevLoopExecution) {
		h.logAudit(r, audit.Entry{
			UserID:       user.ID,
			Operation:    "dev-loop-abandon",
			Parameters:   auditParams,
			WorkflowName: workflowID,
			Status:       "succeeded",
			RiskLevel:    string(operations.RiskMedium),
			Message:      "not signalled: already finished (run " + exec.RunID + ", status " + exec.Status + ")",
		})
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"workflow_id": workflowID,
			"run_id":      exec.RunID,
			"status":      exec.Status,
			"outcome":     devLoopOutcomeAlreadyFinished,
			"message":     "The DevLoopWorkflow already finished; nothing was signalled.",
		})
	}
	// describe answers with the execution, or writes the error response
	// itself and returns nil. notFoundAudit is the audit message for a
	// NotFound: on the second look the execution was observed moments ago,
	// so "workflow not found" would misreport what happened.
	describe := func(notFoundAudit string) *temporalclient.DevLoopExecution {
		dctx, cancel := context.WithTimeout(r.Context(), devLoopDescribeTimeout)
		defer cancel()
		exec, err := h.opts.TemporalClient.DescribeDevLoopExecution(dctx, workflowID)
		switch {
		case temporalclient.IsNotFound(err):
			fail(http.StatusNotFound, notFoundAudit, "workflow not found: "+workflowID)
			return nil
		case err != nil:
			fail(http.StatusBadGateway, "describe failed: "+err.Error(), "failed to describe workflow: "+err.Error())
			return nil
		case exec.Status == devLoopStatusUnknown:
			// Neither running nor finished as far as anyone can tell: not a
			// state to signal into, and not one to report as finished.
			fail(http.StatusBadGateway, "describe returned an unknown status",
				"workflow "+workflowID+" has an execution status this server could not determine")
			return nil
		}
		return exec
	}

	exec := describe("workflow not found")
	if exec == nil {
		return
	}
	if exec.Status != devLoopStatusRunning {
		finished(exec)
		return
	}

	payload := map[string]string{"reason": reason, "abandoned_by": user.ID}
	// Detached from request cancellation, with its own deadline, as
	// SignalApprove is in ApproveDevLoopWorkflow.
	sigCtx, sigCancel := devLoopSignalContext(r.Context())
	err := h.opts.TemporalClient.SignalAbandon(sigCtx, workflowID, exec.RunID, payload)
	sigCancel()
	if err != nil {
		if !temporalclient.IsNotFound(err) {
			fail(http.StatusBadGateway, "signal failed: "+err.Error(), "failed to signal abandon: "+err.Error())
			return
		}
		// Temporal answers NotFound for the described run once it has
		// completed, whether or not a new run has started since. Look again
		// instead of guessing.
		after := describe("execution vanished between describe and signal")
		if after == nil {
			return
		}
		if after.Status == devLoopStatusRunning {
			if after.RunID != exec.RunID {
				// A DevLoopWorkflow continue-as-new also lands here: the
				// described run closes as ContinuedAsNew, its successor is
				// Running under the same workflow id, and this second describe
				// sees the successor. The 409 is the intended answer, not
				// evidence of an unexpected restart; the caller only has to
				// re-issue the request.
				// The described run ended and a new one took the id. It was
				// not the run anyone looked at, so it is not abandoned here.
				fail(http.StatusConflict, "described run "+exec.RunID+" ended; new run "+after.RunID+" not signalled",
					"run "+exec.RunID+" ended before the signal and a new run "+after.RunID+
						" is running under the same workflow id; it was not abandoned. Re-issue the request to abandon it.")
				return
			}
			fail(http.StatusBadGateway, "signal answered not found for a running execution",
				"failed to signal abandon: "+err.Error())
			return
		}
		finished(after)
		return
	}

	// A separate map keeps the other paths' audit parameters unchanged.
	signalledParams := map[string]string{
		"abandoned_by": user.ID, "reason": reason, "run_id": exec.RunID,
	}
	h.logAudit(r, audit.Entry{
		UserID:       user.ID,
		Operation:    "dev-loop-abandon",
		Parameters:   signalledParams,
		WorkflowName: workflowID,
		Status:       "succeeded",
		Message:      "signalled: abandon (run " + exec.RunID + ")",
		RiskLevel:    string(operations.RiskMedium),
	})
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"workflow_id": workflowID,
		"run_id":      exec.RunID,
		"status":      exec.Status,
		"outcome":     devLoopOutcomeSignalled,
		"signalled":   "abandon",
		"message":     "Abandon signalled. The DevLoopWorkflow ends at its next observation point; check GET /api/v1/agents/dev-loop/{workflow_id} for the terminal status.",
	})
}

// GetDevLoopWorkflow handles GET /api/v1/agents/dev-loop/{workflow_id} —
// a liveness read: the shepherd cron's sweeper skips proposals whose
// DevLoopWorkflow is still Running (it drives its own review loop, see
// mctl-agents#213), and this is the only Temporal surface the sweeper —
// which deliberately holds no Temporal client — can reach.
func (h *Handlers) GetDevLoopWorkflow(w http.ResponseWriter, r *http.Request) {
	if !h.requireDevLoopRead(w, r) {
		return
	}

	workflowID := chi.URLParam(r, "workflow_id")
	if workflowID == "" {
		writeError(w, http.StatusBadRequest, "missing workflow_id path parameter")
		return
	}
	status, err := h.opts.TemporalClient.DescribeDevLoop(r.Context(), workflowID)
	if err != nil {
		if temporalclient.IsNotFound(err) {
			writeError(w, http.StatusNotFound, "workflow not found: "+workflowID)
			return
		}
		if errors.Is(err, temporalclient.ErrUnavailable) {
			writeError(w, http.StatusServiceUnavailable, msgTemporalUnreachable)
			return
		}
		writeError(w, http.StatusBadGateway, "failed to describe workflow: "+err.Error())
		return
	}
	// Only a Running execution can be shepherding anything, and a query
	// against a finished one would fail anyway. A query failure is not an
	// error for the caller: an old worker without the handler, or a
	// transient blip, both mean "assume it does not tick", which leaves the
	// shepherd cron responsible — the pre-#213 behaviour.
	// The query gets its own short deadline, not the request's: Temporal
	// blocks a QueryWorkflow until a worker on that task queue answers, so
	// during a worker outage the request context's only bound is the 30s
	// API timeout — the caller would be timing out (or already gone) before
	// the false fallback reached it, exactly when the cron most needs to
	// take over.
	//
	// `shepherd_in_loop_known` carries whether that false is an ANSWER or a
	// fallback. The two are the same value on the wire and mean opposite
	// things: a live execution declining to shepherd is a fact, while a failed
	// query is an absence. A caller deciding whether to sweep may treat them
	// alike -- that is the fail-open above -- but a caller COMPARING this
	// answer against the ownership store may not, because folding "could not
	// ask" into "nobody is driving it" manufactures exactly the divergence
	// class that licenses two machines to drive one pull request.
	shepherdInLoop := false
	// Known unless a query was put and failed. A finished execution is NOT an
	// unknown: false there is derived from the status -- a Completed workflow
	// definitively is not ticking a shepherd -- and reporting it as unknown
	// would make a consumer that follows this field report UNKNOWN for every
	// finished DevLoopWorkflow, which is the same absent/negative collapse
	// this field exists to remove.
	//
	// `status != devLoopStatusUnknown` rather than an unconditional true: DescribeDevLoop
	// returns "Unknown" from its own default arm of statusName for an execution status it
	// could not determine, so a read that determined nothing would otherwise
	// answer known=true about a false it derived from nothing. The old
	// `status == "Running"` covered that case by accident; this covers it on
	// purpose.
	shepherdInLoopKnown := status != devLoopStatusUnknown
	if status == devLoopStatusRunning {
		qctx, cancel := context.WithTimeout(r.Context(), shepherdQueryTimeout)
		inLoop, qerr := h.opts.TemporalClient.QueryShepherdInLoop(qctx, workflowID)
		cancel()
		if qerr != nil {
			slog.Debug("dev-loop shepherd_in_loop query failed; reporting false",
				"workflow_id", workflowID, "error", qerr)
			shepherdInLoopKnown = false
		}
		shepherdInLoop = inLoop
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"workflow_id": workflowID,
		"status":      status,
		// Unchanged in value and meaning for every existing caller: the
		// shepherd's own probe reads `is True` and nothing else.
		"shepherd_in_loop":       shepherdInLoop,
		"shepherd_in_loop_known": shepherdInLoopKnown,
	})
}

// notRestartedSuffix renders devLoopStartResult.NotRestarted for the
// already_exists audit message, or nothing when no result was read.
func notRestartedSuffix(reason string) string {
	if reason == "" {
		return ""
	}
	return ", not restarted: " + reason
}

// auditEndedMax caps how much of a workflow's own `ended` text goes into one
// audit message: it is cross-repo free text, quoted with %q.
const auditEndedMax = 120

// quoteForAudit quotes s with %q, cut after auditEndedMax runes. The cut is
// on the original bytes, so invalid UTF-8 is escaped the same way whether or
// not s is cut, and the marker sits outside the quotes, so a cut value never
// reads as one that ends in an ellipsis.
func quoteForAudit(s string) string {
	n := 0
	for i := range s {
		if n == auditEndedMax {
			return fmt.Sprintf("%q (truncated)", s[:i])
		}
		n++
	}
	return fmt.Sprintf("%q", s)
}
