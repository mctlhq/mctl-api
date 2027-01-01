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

// Package temporalclient wires mctl-api into the dev-workflow control
// plane's Temporal deployment (plan phase 4) — a thin client to start and
// signal DevLoopWorkflow, whose definition and worker live in mctl-agents
// (orchestrator/temporal/). Temporal's default data converter is
// cross-language JSON, so nothing here needs to import Python types; it
// just has to encode/name things exactly the way the Python side expects.
package temporalclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/mctlhq/mctl-api/internal/bridge"
	enumspb "go.temporal.io/api/enums/v1"
	"go.temporal.io/api/serviceerror"
	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/converter"
)

// ErrInvalidIssueURL marks a caller-input validation failure (malformed
// issue_url), as opposed to a Temporal RPC/connectivity failure — callers
// use errors.Is against this to pick an HTTP status: 400 for this, 502/503
// for everything else StartDevLoopWorkflow can return.
var ErrInvalidIssueURL = errors.New("temporalclient: not a well-formed mctlhq GitHub issue URL")

// ErrNoDevLoopForProposalRef marks a well-formed proposal_ref whose slug
// carries no `issue-<N>-` prefix — incident-*, and everything from before the
// Temporal migration. Those proposals NEVER had a DevLoopWorkflow, so this is
// an ANSWER: a caller comparing mechanisms may record "no live DevLoop" on it.
var ErrNoDevLoopForProposalRef = errors.New("temporalclient: proposal ref names no DevLoopWorkflow")

// ErrMalformedProposalRef marks a proposal_ref this code could not read at all
// — no service part, an empty service, an empty slug.
//
// Separate from the sentinel above, and the separation is the point: both
// mean "no workflow id", but only one of them means "no workflow". Reporting
// an unreadable ref as "nobody is driving this entity" is the fold this whole
// contract exists to undo, and it fails in the unsafe direction.
var ErrMalformedProposalRef = errors.New("temporalclient: malformed proposal ref")

const (
	// TaskQueue must match orchestrator/temporal/worker.py's TASK_QUEUE.
	TaskQueue = "mctl-dev-loop"
	// DevLoopWorkflowType is the workflow type name Temporal registers
	// orchestrator/temporal/workflows/dev_loop.py's DevLoopWorkflow under —
	// the class name, since that module's @workflow.defn does not override
	// it with an explicit name.
	DevLoopWorkflowType = "DevLoopWorkflow" //nolint:gosec // a Temporal workflow type name, not a credential
	// ApproveSignalName matches DevLoopWorkflow's @workflow.signal method
	// name (also un-overridden, so it's the method name "approve").
	ApproveSignalName = "approve"
	// AbandonSignalName matches DevLoopWorkflow's `abandon` signal
	// (mctl-agents#420), likewise un-overridden. Unlike Temporal `terminate`
	// it lets the workflow run `_watch_pr`'s `finally`, which releases the
	// lifecycle-ownership row.
	AbandonSignalName = "abandon"
)

var issueURLPattern = regexp.MustCompile(`^https://github\.com/mctlhq/([A-Za-z0-9_.-]+)/issues/([0-9]+)$`)

// proposalSlugPattern mirrors run_shepherd.py's `re.match(r"issue-(\d+)-", slug)`
// — a PREFIX match, trailing hyphen included, so `issue-42-add-a-thing` matches
// and `issue-42` alone does not.
var proposalSlugPattern = regexp.MustCompile(`^issue-([0-9]+)-`)

// Client wraps the Temporal SDK client with just the operations mctl-api
// needs: start a DevLoopWorkflow, signal its approval.
type Client struct {
	temporal  client.Client
	namespace string
}

// New connects to the Temporal frontend. Mirrors the other optional-store
// init pattern in cmd/api/main.go (agentregistry.NewStore etc.) — callers
// are expected to log and continue with a nil *Client on error rather than
// fail startup, since the dev-loop trigger path is opt-in (use_temporal).
func New(hostPort, namespace string) (*Client, error) {
	c, err := client.Dial(client.Options{HostPort: hostPort, Namespace: namespace})
	if err != nil {
		return nil, fmt.Errorf("temporalclient: dial %s (namespace %s): %w", hostPort, namespace, err)
	}
	return &Client{temporal: c, namespace: namespace}, nil
}

func (c *Client) Close() {
	c.temporal.Close()
}

// issueRef mirrors orchestrator/temporal/workflows/dev_loop.py's IssueRef
// dataclass exactly — field name and JSON shape both matter, since the
// Python worker decodes this payload by field name.
type issueRef struct {
	IssueURL string `json:"issue_url"`
}

// WorkflowIDForIssueURL mirrors orchestrator/temporal/cli.py's
// _workflow_id_for: "dev-loop-{owner}-{repo}-{issue}", the format
// DevLoopWorkflow's own dedup relies on regardless of which side (this Go
// client or the Python CLI) started the run. Returns an error for anything
// that isn't a well-formed mctlhq GitHub issue URL — same validation the
// Python CLI applies before ever calling Temporal.
func WorkflowIDForIssueURL(issueURL string) (string, error) {
	m := issueURLPattern.FindStringSubmatch(issueURL)
	if m == nil {
		return "", fmt.Errorf("%w: %q", ErrInvalidIssueURL, issueURL)
	}
	repo, issueNumber := m[1], m[2]
	return fmt.Sprintf("dev-loop-mctlhq-%s-%s", repo, issueNumber), nil
}

// RepoForIssueURL returns the repository name (under mctlhq) of an issue URL
// WorkflowIDForIssueURL accepts, so a caller can judge the repository the
// workflow id is derived from.
func RepoForIssueURL(issueURL string) (string, error) {
	m := issueURLPattern.FindStringSubmatch(issueURL)
	if m == nil {
		return "", fmt.Errorf("%w: %q", ErrInvalidIssueURL, issueURL)
	}
	return m[1], nil
}

// WorkflowIDForProposalRef derives a DevLoopWorkflow id from the
// `proposal_ref` a lifecycle ownership record carries.
//
// DevLoopWorkflow writes `proposal_ref = f"{service}/{slug}"` on every acquire
// (orchestrator/temporal/workflows/dev_loop.py), which is the whole reason the
// legacy answer needs no extra input: the workflow id is reconstructible from
// the stored record alone, with no GitHub call and no second index.
//
// The owner is hardcoded `mctlhq` for the same reason run_shepherd.py hardcodes
// it: a proposal ref carries no repo owner, every proposal lives under this org
// today, and a wrong owner would only produce a NotFound — which this caller
// already reads as "no live DevLoop".
//
// The two failure sentinels are NOT interchangeable and callers must tell them
// apart: ErrNoDevLoopForProposalRef is an answer ("this proposal never had
// one"), ErrMalformedProposalRef is an absence ("this ref could not be read").
func WorkflowIDForProposalRef(proposalRef string) (string, error) {
	service, slug, ok := strings.Cut(proposalRef, "/")
	if !ok || service == "" || slug == "" {
		return "", fmt.Errorf("%w: %q", ErrMalformedProposalRef, proposalRef)
	}
	m := proposalSlugPattern.FindStringSubmatch(slug)
	if m == nil {
		return "", fmt.Errorf("%w: %q", ErrNoDevLoopForProposalRef, proposalRef)
	}
	return fmt.Sprintf("dev-loop-mctlhq-%s-%s", service, m[1]), nil
}

// StartDevLoopWorkflow starts a DevLoopWorkflow run for one issue, or on a
// matching workflow ID, truly no-ops: WorkflowIDReusePolicy REJECT_DUPLICATE
// plus WorkflowIDConflictPolicy USE_EXISTING mean a closed prior run is not
// restarted and a running prior run is not errored on — both return that
// same run's ID/run ID instead. (The Temporal default policies would
// otherwise start a fresh run once the prior one closes, or error while one
// is still running.) This route is stricter than mctl-agents'
// orchestrator/temporal/start.py, whose CLI and intake-poller starts use
// ALLOW_DUPLICATE_FAILED_ONLY so a Failed run stays restartable there; the
// abandoned-run exception below is the same rule on both sides
// (mctl-api#640). Returns the workflow ID and run ID.
func (c *Client) StartDevLoopWorkflow(ctx context.Context, issueURL string) (workflowID, runID string, err error) {
	return c.startDevLoop(ctx, issueURL, enumspb.WORKFLOW_ID_REUSE_POLICY_REJECT_DUPLICATE)
}

// RestartAbandonedDevLoopWorkflow starts a new DevLoopWorkflow run on an
// issue whose latest run closed — the caller has already established, via
// DevLoopEnded, that the run was abandoned (mctl-api#640). It differs from
// StartDevLoopWorkflow only in WorkflowIDReusePolicy ALLOW_DUPLICATE, which
// is what lets a closed id start again; USE_EXISTING still absorbs a start
// that races with a run already in progress instead of erroring.
//
// Temporal cannot make the reuse conditional on WHICH run closed, so this
// method itself would restart any closed run: it must only ever be called
// right after the caller observed an abandoned one.
func (c *Client) RestartAbandonedDevLoopWorkflow(ctx context.Context, issueURL string) (workflowID, runID string, err error) {
	return c.startDevLoop(ctx, issueURL, enumspb.WORKFLOW_ID_REUSE_POLICY_ALLOW_DUPLICATE)
}

type devLoopStartMarkerKey struct{}

const devLoopStartMarkerMemo = "mctl_api_proposal_review_start"

func WithDevLoopStartMarker(ctx context.Context, marker string) context.Context {
	return context.WithValue(ctx, devLoopStartMarkerKey{}, marker)
}

func (c *Client) startDevLoop(ctx context.Context, issueURL string, reuse enumspb.WorkflowIdReusePolicy) (workflowID, runID string, err error) {
	workflowID, err = WorkflowIDForIssueURL(issueURL)
	if err != nil {
		return "", "", err
	}
	options := client.StartWorkflowOptions{
		ID:                       workflowID,
		TaskQueue:                TaskQueue,
		WorkflowIDReusePolicy:    reuse,
		WorkflowIDConflictPolicy: enumspb.WORKFLOW_ID_CONFLICT_POLICY_USE_EXISTING,
	}
	if marker, ok := ctx.Value(devLoopStartMarkerKey{}).(string); ok && marker != "" {
		options.Memo = map[string]interface{}{devLoopStartMarkerMemo: marker}
	}
	run, err := c.temporal.ExecuteWorkflow(ctx, options, DevLoopWorkflowType, issueRef{IssueURL: issueURL})
	if err != nil {
		return "", "", fmt.Errorf("temporalclient: start workflow: %w", err)
	}
	return run.GetID(), run.GetRunID(), nil
}

// AbandonedEndedPrefix starts DevLoopResult.ended on every path where a run
// ends because an operator abandoned it: mctl-agents'
// orchestrator/temporal/workflows/dev_loop.py builds it as
// f"{ABANDONED_ENDED_PREFIX}{reason}", with a non-empty fallback reason.
// Keep the two byte-for-byte identical.
const AbandonedEndedPrefix = "abandoned: "

// DevLoopRunEnd is what a closed DevLoopWorkflow run's result says about how
// it ended — the two DevLoopResult fields a restart decision needs.
type DevLoopRunEnd struct {
	// Ended is why the run ended, when it ended for a reason other than
	// running the pipeline to the end ("abandoned: ...", "approval wait
	// expired", ...). Empty on the full-pipeline path and on results
	// recorded before mctl-agents#420 added the field.
	Ended string
	// Implemented is whether the run reached the implement step: the
	// result's `implement` is present and not null. An abandon can arrive
	// during or after implement (the merge watch), so "abandoned" alone does
	// not mean nothing was done.
	Implemented bool
}

// devLoopResultEnd decodes only the DevLoopResult fields DevLoopRunEnd
// carries; Implement stays raw because only its presence matters.
type devLoopResultEnd struct {
	Ended     string          `json:"ended"`
	Implement json.RawMessage `json:"implement"`
}

// DevLoopEnded reads how a closed DevLoopWorkflow run ended, from its result.
// runID pins the read to the run the caller described, so a run started in
// between cannot answer for it.
//
// Call it only on a run described as Completed: for any other closed status
// there is no result, and Get returns the failure instead. A failed read or
// an undecodable result is an error, never a zero DevLoopRunEnd.
func (c *Client) DevLoopEnded(ctx context.Context, workflowID, runID string) (DevLoopRunEnd, error) {
	var res devLoopResultEnd
	if err := c.temporal.GetWorkflow(ctx, workflowID, runID).Get(ctx, &res); err != nil {
		return DevLoopRunEnd{}, fmt.Errorf("temporalclient: read result of %s run %s: %w", workflowID, runID, err)
	}
	implemented := len(res.Implement) > 0 && string(res.Implement) != "null"
	return DevLoopRunEnd{Ended: res.Ended, Implemented: implemented}, nil
}

// SignalApprove signals an already-running DevLoopWorkflow's approve
// handler — the durable "human flips it to accepted" step the plan
// describes, expressed as a Temporal signal instead of a gitops
// .status.yaml edit. payload carries approver provenance
// ({"approver": ..., "reason": ...}); nil/empty sends a bare signal,
// which the workflow's defensive approve() parser also accepts.
func (c *Client) SignalApprove(ctx context.Context, workflowID string, payload map[string]string) error {
	var arg interface{}
	if len(payload) > 0 {
		arg = payload
	}
	if err := c.temporal.SignalWorkflow(ctx, workflowID, "", ApproveSignalName, arg); err != nil {
		return fmt.Errorf("temporalclient: signal approve on %s: %w", workflowID, err)
	}
	return nil
}

// SignalAbandon signals a running DevLoopWorkflow's abandon handler, which
// ends the execution gracefully at its next observation point (the approval
// park among them). runID pins the signal to the run the caller observed:
// if that run closed and a new one started under the same workflow id,
// Temporal answers NotFound instead of delivering to the new run. payload carries {"reason": ..., "abandoned_by": ...};
// the workflow's defensive parser reads "reason" and falls back to a generic
// one for any other shape, so the payload is always sent.
func (c *Client) SignalAbandon(ctx context.Context, workflowID, runID string, payload map[string]string) error {
	if err := c.temporal.SignalWorkflow(ctx, workflowID, runID, AbandonSignalName, payload); err != nil {
		return fmt.Errorf("temporalclient: signal %s on %s: %w", AbandonSignalName, workflowID, err)
	}
	return nil
}

// BridgeResultSignalName is the signal the bridge dispatcher sends to the
// workflow that enqueued a command, once its result is durably recorded
// (mctl-api#962). The payload carries only the command id and the result
// digest, so the workflow can dedupe and then read the outcome back.
const BridgeResultSignalName = "bridge-result"

// SignalBridgeResult delivers a recorded bridge result to the stored
// workflow/run only. A Temporal NotFound is returned wrapped in
// bridge.ErrSignalTargetNotFound so the dispatcher records it as terminal
// "unknown" rather than success.
func (c *Client) SignalBridgeResult(ctx context.Context, workflowID, runID, commandID, resultDigest string) error {
	payload := map[string]string{"command_id": commandID, "result_digest": resultDigest}
	if err := c.temporal.SignalWorkflow(ctx, workflowID, runID, BridgeResultSignalName, payload); err != nil {
		if IsNotFound(err) {
			return fmt.Errorf("temporalclient: signal %s on %s: %w", BridgeResultSignalName, workflowID, bridge.ErrSignalTargetNotFound)
		}
		return fmt.Errorf("temporalclient: signal %s on %s: %w", BridgeResultSignalName, workflowID, err)
	}
	return nil
}

// statusName maps a Temporal workflow execution status to the short name
// DescribeDevLoop has always returned, e.g. "Running", "Completed",
// "Failed", "TimedOut", "Terminated". Unrecognized values map to "Unknown" —
// GetDevLoopWorkflow's shepherd_in_loop_known derivation reads that default
// arm as "nothing was determined", so this default must stay as-is.
func statusName(status enumspb.WorkflowExecutionStatus) string {
	switch status {
	case enumspb.WORKFLOW_EXECUTION_STATUS_RUNNING:
		return "Running"
	case enumspb.WORKFLOW_EXECUTION_STATUS_COMPLETED:
		return "Completed"
	case enumspb.WORKFLOW_EXECUTION_STATUS_FAILED:
		return "Failed"
	case enumspb.WORKFLOW_EXECUTION_STATUS_CANCELED:
		return "Canceled"
	case enumspb.WORKFLOW_EXECUTION_STATUS_TERMINATED:
		return "Terminated"
	case enumspb.WORKFLOW_EXECUTION_STATUS_CONTINUED_AS_NEW:
		return "ContinuedAsNew"
	case enumspb.WORKFLOW_EXECUTION_STATUS_TIMED_OUT:
		return "TimedOut"
	default:
		return "Unknown"
	}
}

// DevLoopExecution is the richer describe answer DescribeDevLoopExecution
// returns — status plus the run id and start time DescribeDevLoop's plain
// string discards. startDevLoop (internal/api) uses RunID to report an
// already-existing execution's identity instead of stamping a fresh "started"
// message on it (issue #287).
type DevLoopExecution struct {
	StartMarker string
	Status      string
	RunID       string
	StartTime   time.Time
}

// DescribeDevLoopExecution returns the status, run id and start time of the
// DevLoopWorkflow with the given workflow ID.
func (c *Client) DescribeDevLoopExecution(ctx context.Context, workflowID string) (*DevLoopExecution, error) {
	resp, err := c.temporal.DescribeWorkflowExecution(ctx, workflowID, "")
	if err != nil {
		return nil, fmt.Errorf("temporalclient: describe %s: %w", workflowID, err)
	}
	info := resp.GetWorkflowExecutionInfo()
	return &DevLoopExecution{
		Status:    statusName(info.GetStatus()),
		RunID:     info.GetExecution().GetRunId(),
		StartTime: info.GetStartTime().AsTime(),
	}, nil
}

// ErrRunNotFound is DescribeDevLoopRun's answer when Temporal has no such
// run (a typed, matchable fault, never folded into a status).
var ErrRunNotFound = errors.New("temporalclient: workflow run not found")

// DescribeDevLoopRun describes one specific run of a workflow (runID "" is
// the latest). Unlike DescribeDevLoopExecution it can answer for a run that
// is no longer the latest.
func (c *Client) DescribeDevLoopRun(ctx context.Context, workflowID, runID string) (*DevLoopExecution, error) {
	resp, err := c.temporal.DescribeWorkflowExecution(ctx, workflowID, runID)
	if err != nil {
		var nf *serviceerror.NotFound
		if errors.As(err, &nf) {
			return nil, fmt.Errorf("%w: %s run %q", ErrRunNotFound, workflowID, runID)
		}
		return nil, fmt.Errorf("temporalclient: describe %s run %q: %w", workflowID, runID, err)
	}
	info := resp.GetWorkflowExecutionInfo()
	var marker string
	if p := info.GetMemo().GetFields()[devLoopStartMarkerMemo]; p != nil {
		if err := converter.GetDefaultDataConverter().FromPayload(p, &marker); err != nil {
			marker = ""
		}
	}
	return &DevLoopExecution{
		StartMarker: marker,
		Status:      statusName(info.GetStatus()),
		RunID:       info.GetExecution().GetRunId(),
		StartTime:   info.GetStartTime().AsTime(),
	}, nil
}

// DescribeDevLoop returns the execution status of the DevLoopWorkflow with
// the given workflow ID — the liveness read the shepherd sweeper uses to
// skip proposals a live DevLoop already drives (mctl-agents#213). The
// status string is Temporal's WORKFLOW_EXECUTION_STATUS_* short name, e.g.
// "Running", "Completed", "Failed", "TimedOut", "Terminated". A thin wrapper
// over DescribeDevLoopExecution — kept as its own method because the
// shepherd sweeper and GetDevLoopWorkflow depend on this exact signature.
func (c *Client) DescribeDevLoop(ctx context.Context, workflowID string) (string, error) {
	exec, err := c.DescribeDevLoopExecution(ctx, workflowID)
	if err != nil {
		return "", err
	}
	return exec.Status, nil
}

// ShepherdInLoopQueryName is DevLoopWorkflow's query handler reporting
// whether THIS execution runs its own in-loop shepherd ticks. It answers
// false on an execution that started before mctl-agents shipped the
// `shepherd-in-loop` patch: such a run is Running but will never tick, so
// the shepherd cron must keep sweeping its proposal (mctl-agents#213).
const ShepherdInLoopQueryName = "shepherd_in_loop"

// QueryShepherdInLoop asks the workflow itself rather than inferring from
// its status. A worker too old to define the handler fails the query; the
// caller treats any failure as false, which degrades to "the cron keeps
// shepherding this proposal" — the pre-#213 behaviour.
func (c *Client) QueryShepherdInLoop(ctx context.Context, workflowID string) (bool, error) {
	value, err := c.temporal.QueryWorkflow(ctx, workflowID, "", ShepherdInLoopQueryName)
	if err != nil {
		return false, fmt.Errorf("temporalclient: query %s on %s: %w", ShepherdInLoopQueryName, workflowID, err)
	}
	var inLoop bool
	if err := value.Get(&inLoop); err != nil {
		return false, fmt.Errorf("temporalclient: decode %s on %s: %w", ShepherdInLoopQueryName, workflowID, err)
	}
	return inLoop, nil
}

// HumanInputStateQueryName is DevLoopWorkflow's query handler for the
// durable clarification gate (mctl-agents#333, ADR 013). It never returns
// the question, reason or answer -- only ids, hashes, timestamps and
// counters -- and is served on closed executions too.
const HumanInputStateQueryName = "human_input_state"

// DevLoop human-input states (dev_loop.py). RUNNING also covers "never
// waited" and "answered and resumed"; RequestID tells them apart.
const (
	HumanInputRunning         = "RUNNING"
	HumanInputWaitingForInput = "WAITING_FOR_INPUT"
	HumanInputTimedOut        = "INPUT_TIMED_OUT"
)

// HumanInputState is the workflow's own view of its clarification gate,
// decoded from the HumanInputState dataclass. It is the ONLY source of
// truth for whether a request is still waiting: mctl-api keeps no copy of
// that state machine.
type HumanInputState struct {
	State             string `json:"state"`
	RequestID         string `json:"request_id"`
	RequestHash       string `json:"request_hash"`
	QuestionHash      string `json:"question_hash"`
	ExpiresAt         string `json:"expires_at"`
	Round             int    `json:"round"`
	ResumeCount       int    `json:"resume_count"`
	RejectedCount     int    `json:"rejected_count"`
	EffectiveDeadline string `json:"effective_deadline"`
}

// QueryHumanInputState asks the workflow for its clarification state.
// runID may be empty (the latest run of workflowID).
func (c *Client) QueryHumanInputState(ctx context.Context, workflowID, runID string) (*HumanInputState, error) {
	value, err := c.temporal.QueryWorkflow(ctx, workflowID, runID, HumanInputStateQueryName)
	if err != nil {
		return nil, fmt.Errorf("temporalclient: query %s on %s: %w", HumanInputStateQueryName, workflowID, err)
	}
	var st HumanInputState
	if err := value.Get(&st); err != nil {
		return nil, fmt.Errorf("temporalclient: decode %s on %s: %w", HumanInputStateQueryName, workflowID, err)
	}
	return &st, nil
}

// HumanInputResponseSignalName is DevLoopWorkflow's human_input_response
// signal. Its handler only queues the payload; the workflow validates it
// (request id and hash, expiry, respondent, typed value) when it drains the
// queue, and the first valid response wins. It never touches the approval
// gate: an answer is data with provenance, not an authorization.
const HumanInputResponseSignalName = "human_input_response"

// SignalHumanInputResponse delivers one HumanInputResponse document to the
// workflow execution that sealed the request. runID pins the execution the
// request belongs to, so a response can never land on a later run of the
// same workflow id.
func (c *Client) SignalHumanInputResponse(ctx context.Context, workflowID, runID string, response map[string]any) error {
	if err := c.temporal.SignalWorkflow(ctx, workflowID, runID, HumanInputResponseSignalName, response); err != nil {
		return fmt.Errorf("temporalclient: signal %s on %s: %w", HumanInputResponseSignalName, workflowID, err)
	}
	return nil
}

// IsNotFound reports whether err is (or wraps) Temporal's NotFound service
// error — the case SignalApprove hits when workflowID doesn't correspond to
// any workflow (never started, or already past retention). Callers use this
// to map that specific case to HTTP 404 instead of a generic 502.
func IsNotFound(err error) bool {
	var notFound *serviceerror.NotFound
	return errors.As(err, &notFound)
}
