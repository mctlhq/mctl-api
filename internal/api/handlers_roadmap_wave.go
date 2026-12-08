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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/operations"
	"github.com/mctlhq/mctl-api/internal/roadmap"
	"github.com/mctlhq/mctl-api/internal/temporalclient"
)

// Governed wave start (mctl-api#334). A plan is selected from the verified
// RoadmapPublication; executing it reloads the latest verified publication
// and starts DevLoops only if that is the very publication the plan was made
// from and it is fresh enough. mctl-api evaluates nothing, reads nothing
// from GitHub and dispatches no publisher: anything that does not match
// fails closed, and never as a subset.

// waveNow is the clock freshness is judged by; tests pin it.
var waveNow = time.Now

// DefaultRoadmapWaveMaxAge is how old the latest publication's observation
// may be when a wave executes, unless ROADMAP_WAVE_MAX_AGE says otherwise.
const DefaultRoadmapWaveMaxAge = 30 * time.Minute

const (
	roadmapCodePlanStale        = "plan_stale"
	roadmapCodeTooOld           = "publication_too_old"
	roadmapCodeInvalidSelection = "invalid_selection"
	roadmapCodeWaveDisabled     = "wave_execution_disabled"

	roadmapCodeWaveTooLarge        = "wave_too_large"
	roadmapCodeWaveBudgetExhausted = "wave_budget_exhausted"

	roadmapWaveMaxBody = 64 << 10
)

// Wave execution is synchronous and must answer before the server's
// ServerWriteTimeout: a response written later is dropped while the DevLoops
// it started keep running. So:
//
//	budget = ServerWriteTimeout - roadmapWaveResponseMargin
//	cap    = (budget - roadmapWavePreambleReserve) / (2 * roadmapWaveCallTimeout)
//
// (Describe + Start per item). The reserve covers the work before the loop
// (body read, publication load, planning), which also counts against the
// budget, so a plan the plan endpoint calls executable always fits.
// ROADMAP_WAVE_CALL_TIMEOUT (a Go duration, 500ms..10s) trades the cap
// against tolerance for a slow Temporal frontend.
//
// and a plan with more items than the cap is refused (wave_too_large) rather
// than started in part. Each Temporal call gets its own bound so one slow
// item cannot eat another's. Vars for tests.
const roadmapWaveResponseMargin = 3 * time.Second

var (
	roadmapWaveCallTimeout = DefaultRoadmapWaveCallTimeout
	roadmapWaveBudget      = ServerWriteTimeout - roadmapWaveResponseMargin

	roadmapWavePreambleReserve = 3 * time.Second
)

// DefaultRoadmapWaveCallTimeout is the per-Temporal-call bound when
// ROADMAP_WAVE_CALL_TIMEOUT is unset.
const DefaultRoadmapWaveCallTimeout = 3 * time.Second

// Bounds accepted for ROADMAP_WAVE_CALL_TIMEOUT.
const (
	MinRoadmapWaveCallTimeout = 500 * time.Millisecond
	MaxRoadmapWaveCallTimeout = 10 * time.Second
)

// SetRoadmapWaveCallTimeout sets the per-call bound at startup. The caller
// (cmd/api) validates the range.
func SetRoadmapWaveCallTimeout(d time.Duration) { roadmapWaveCallTimeout = d }

// roadmapWaveMaxItems is the most items one execute may start.
func roadmapWaveMaxItems() int {
	return int((roadmapWaveBudget - roadmapWavePreambleReserve) / (2 * roadmapWaveCallTimeout))
}

// Per-item execution outcomes — aliases of the shared devLoopOutcome*
// vocabulary (handlers_dev_loop.go) so this route and
// POST /api/v1/agents/dev-loop/start cannot drift on what "already_running"
// means (issue #287).
const (
	waveOutcomeStarted        = devLoopOutcomeStarted
	waveOutcomeAlreadyRunning = devLoopOutcomeAlreadyRunning
	waveOutcomeAlreadyExists  = devLoopOutcomeAlreadyExists
	waveOutcomeFailed         = devLoopOutcomeFailed
)

// waveMaxAge is the configured freshness bound. A negative value means the
// configuration was invalid: execution is then refused rather than run
// against an unintended bound.
func (h *Handlers) waveMaxAge() time.Duration {
	if h.opts.RoadmapWaveMaxAge == 0 {
		return DefaultRoadmapWaveMaxAge
	}
	return h.opts.RoadmapWaveMaxAge
}

// waveDisabledReason says which setting turned wave execution off.
func (h *Handlers) waveDisabledReason() string {
	if h.opts.RoadmapWaveDisabledReason != "" {
		return h.opts.RoadmapWaveDisabledReason
	}
	return "ROADMAP_WAVE_MAX_AGE is invalid"
}

type wavePlanRequest struct {
	Epic         string   `json:"epic"`
	RequiredOnly *bool    `json:"required_only"`
	Items        []string `json:"items"`
}

type waveExecuteRequest struct {
	Epic          string   `json:"epic"`
	RequiredOnly  *bool    `json:"required_only"`
	Items         []string `json:"items"`
	PlanHash      string   `json:"plan_hash"`
	StateRevision string   `json:"state_revision"`
}

// decodeWaveBody reads one strict JSON object.
func decodeWaveBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, roadmapWaveMaxBody))
	if err != nil {
		writeErrorCode(w, http.StatusBadRequest, roadmapCodeInvalid, "could not read the body", nil)
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeErrorCode(w, http.StatusBadRequest, roadmapCodeInvalid, "invalid JSON body: "+err.Error(), nil)
		return false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		writeErrorCode(w, http.StatusBadRequest, roadmapCodeInvalid, "invalid JSON body: trailing data", nil)
		return false
	}
	return true
}

// waveFreshness reports whether the publication is fresh enough to execute
// from, and how old it is. A publication without a capture time (a
// synthetic observation) is never fresh.
func waveFreshness(prov roadmap.Provenance, maxAge time.Duration) (fresh bool, reason string) {
	if prov.AgeSeconds == nil {
		return false, "the publication carries no observation time"
	}
	if maxAge <= 0 {
		return false, "wave execution is disabled by server configuration"
	}
	if *prov.AgeSeconds < 0 {
		// Captured "in the future": the clocks disagree, so the age is
		// unknown. Fail closed rather than read it as fresh.
		return false, "the publication's observation time is ahead of this server's clock"
	}
	if time.Duration(*prov.AgeSeconds)*time.Second > maxAge {
		return false, "the publication's observation is " + strconv.FormatInt(*prov.AgeSeconds, 10) +
			"s old; the maximum is " + strconv.FormatInt(int64(maxAge/time.Second), 10) + "s"
	}
	return true, ""
}

// wavePlanErrorCode is the typed code writeWavePlanError answers err with.
func wavePlanErrorCode(err error) string {
	var sel *roadmap.SelectionError
	var inactive *roadmap.EpicNotActiveError
	switch {
	case errors.As(err, &sel):
		return roadmapCodeInvalidSelection
	case errors.Is(err, roadmap.ErrEpicNotFound):
		return roadmapCodeEpicNotFound
	case errors.As(err, &inactive):
		return inactive.Reason()
	case errors.Is(err, roadmap.ErrUnavailable):
		return roadmapCodeUnavailable
	}
	return "internal_error"
}

// writeWavePlanError answers err with the code wavePlanErrorCode names, so
// the audited reason and the HTTP answer cannot diverge.
func writeWavePlanError(w http.ResponseWriter, err error) {
	code := wavePlanErrorCode(err)
	switch code {
	case roadmapCodeInvalidSelection:
		var details map[string]any
		if sel := (*roadmap.SelectionError)(nil); errors.As(err, &sel) {
			details = map[string]any{"refused": sel.Refused}
		}
		writeErrorCode(w, http.StatusConflict, roadmapCodeInvalidSelection, err.Error(), details)
	case roadmapCodeEpicNotFound:
		writeErrorCode(w, http.StatusNotFound, roadmapCodeEpicNotFound, err.Error(), nil)
	case roadmap.EpicRefusalPaused, roadmap.EpicRefusalCompleted, roadmap.EpicRefusalInactive:
		var details map[string]any
		if inactive := (*roadmap.EpicNotActiveError)(nil); errors.As(err, &inactive) {
			details = map[string]any{"epic": inactive.Epic, "lifecycle": inactive.Lifecycle}
		}
		writeErrorCode(w, http.StatusConflict, code, err.Error(), details)
	case roadmapCodeUnavailable:
		slog.Warn("roadmap wave: publication unusable", "error", err)
		writeErrorCode(w, http.StatusServiceUnavailable, roadmapCodeUnavailable,
			"no verified roadmap publication: readiness is unknown, not empty", nil)
	default:
		writeError(w, http.StatusInternalServerError, "roadmap wave planning failed")
	}
}

// PlanRoadmapWave handles POST /api/v1/roadmap/waves/plan: the dry run. It
// starts nothing and needs no Temporal client.
func (h *Handlers) PlanRoadmapWave(w http.ResponseWriter, r *http.Request) {
	if auth.UserFromContext(r.Context()) == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var body wavePlanRequest
	if !decodeWaveBody(w, r, &body) {
		return
	}
	req, ok := waveRequest(w, body.Epic, body.RequiredOnly, body.Items)
	if !ok {
		return
	}
	pub, ok := h.roadmapPublication(w)
	if !ok {
		return
	}
	plan, err := pub.PlanWave(req, temporalclient.WorkflowIDForIssueURL, waveNow())
	if err != nil {
		writeWavePlanError(w, err)
		return
	}
	maxAge := h.waveMaxAge()
	fresh, why := waveFreshness(plan.Provenance, maxAge)
	resp := map[string]any{
		"plan":            plan,
		"max_age_seconds": max(int64(maxAge/time.Second), 0),
		"executable":      fresh && len(plan.Selected) > 0 && len(plan.Selected) <= roadmapWaveMaxItems(),

		"max_items_per_execute": roadmapWaveMaxItems(),
	}
	switch {
	case maxAge < 0:
		// The same terminal answer execute gives: no publication fixes it.
		resp["not_executable_reason"] = roadmapCodeWaveDisabled + ": " + h.waveDisabledReason()
	case !fresh:
		resp["not_executable_reason"] = roadmapCodeTooOld + ": " + why
	case len(plan.Selected) == 0:
		resp["not_executable_reason"] = roadmapCodeInvalidSelection + ": nothing to start"
	case len(plan.Selected) > roadmapWaveMaxItems():
		resp["not_executable_reason"] = fmt.Sprintf("%s: %d items selected; at most %d per execute: plan again with explicit items",
			roadmapCodeWaveTooLarge, len(plan.Selected), roadmapWaveMaxItems())
	}
	writeJSON(w, http.StatusOK, resp)
}

func waveRequest(w http.ResponseWriter, epic string, requiredOnly *bool, items []string) (roadmap.WaveRequest, bool) {
	epic = strings.TrimSpace(epic)
	if epic == "" {
		writeErrorCode(w, http.StatusBadRequest, roadmapCodeInvalid, "epic is required: a name or a root issue such as mctlhq/.github#57", nil)
		return roadmap.WaveRequest{}, false
	}
	req := roadmap.WaveRequest{Epic: epic, RequiredOnly: true, Items: items}
	if requiredOnly != nil {
		req.RequiredOnly = *requiredOnly
	}
	for _, id := range items {
		if strings.TrimSpace(id) == "" || id != strings.TrimSpace(id) {
			writeErrorCode(w, http.StatusBadRequest, roadmapCodeInvalid, "items must be exact work-item ids", nil)
			return roadmap.WaveRequest{}, false
		}
	}
	return req, true
}

// ExecuteRoadmapWave handles POST /api/v1/roadmap/waves/execute. The body
// names the plan (its hash, its state_revision and its exact selected ids);
// the plan is re-derived from the latest verified publication and must come
// out identical. Admin-only, like POST /api/v1/agents/dev-loop/start, whose
// idempotent start it uses per item. It never approves a proposal.
func (h *Handlers) ExecuteRoadmapWave(w http.ResponseWriter, r *http.Request) {
	user, ok := h.requireTemporalAdmin(w, r)
	if !ok {
		return
	}
	deadline := time.Now().Add(roadmapWaveBudget)
	var body waveExecuteRequest
	// Every refusal from here on is audited, including a malformed body.
	auditRefusal := func(code, msg string) {
		h.logAudit(r, audit.Entry{
			UserID: user.ID, Operation: "roadmap-wave-execute", Status: "failed",
			RiskLevel: string(operations.RiskMedium),
			Parameters: map[string]string{
				"epic": body.Epic, "plan_hash": body.PlanHash, "state_revision": body.StateRevision,
				"items": strings.Join(body.Items, ","), "reason": code,
			},
			Message: msg,
		})
	}
	refuse := func(status int, code, msg string, details map[string]any) {
		auditRefusal(code, msg)
		writeErrorCode(w, status, code, msg, details)
	}
	if !decodeWaveBody(w, r, &body) {
		auditRefusal(roadmapCodeInvalid, "malformed request body")
		return
	}
	if body.PlanHash == "" || body.StateRevision == "" || len(body.Items) == 0 {
		refuse(http.StatusBadRequest, roadmapCodeInvalid,
			"plan_hash, state_revision and the plan's exact items are required: plan first with POST /api/v1/roadmap/waves/plan", nil)
		return
	}
	req, ok := waveRequest(w, body.Epic, body.RequiredOnly, body.Items)
	if !ok {
		auditRefusal(roadmapCodeInvalid, "invalid epic or items")
		return
	}
	if h.waveMaxAge() < 0 {
		refuse(http.StatusServiceUnavailable, roadmapCodeWaveDisabled, h.waveDisabledReason()+"; wave execution is off", nil)
		return
	}

	// 1. The latest verified publication.
	pub, err := h.opts.Roadmap.Current()
	if err != nil {
		slog.Warn("roadmap wave: publication unavailable", "error", err)
		refuse(http.StatusServiceUnavailable, roadmapCodeUnavailable,
			"no verified roadmap publication: readiness is unknown, not empty", nil)
		return
	}
	prov := pub.Provenance(waveNow())
	// 2. The very publication the plan was made from.
	if prov.StateRevision != body.StateRevision {
		refuse(http.StatusConflict, roadmapCodePlanStale,
			"the roadmap publication changed since the plan was made; plan again",
			map[string]any{"plan_state_revision": body.StateRevision, "current_state_revision": prov.StateRevision})
		return
	}
	// 3. Fresh enough.
	if fresh, why := waveFreshness(prov, h.waveMaxAge()); !fresh {
		refuse(http.StatusConflict, roadmapCodeTooOld, why, map[string]any{"age_seconds": prov.AgeSeconds})
		return
	}
	// 4. Exactly the planned selection and provenance.
	plan, err := pub.PlanWave(req, temporalclient.WorkflowIDForIssueURL, waveNow())
	if err != nil {
		// Every refused execution is audited, whatever the planning error.
		auditRefusal(wavePlanErrorCode(err), err.Error())
		writeWavePlanError(w, err)
		return
	}
	if plan.PlanHash != body.PlanHash {
		refuse(http.StatusConflict, roadmapCodeInvalidSelection,
			"the request does not match the plan it names: epic, required_only, items and state_revision must be the plan's own", nil)
		return
	}

	if n, maxItems := len(plan.Selected), roadmapWaveMaxItems(); n > maxItems {
		refuse(http.StatusUnprocessableEntity, roadmapCodeWaveTooLarge,
			fmt.Sprintf("the plan selects %d items; at most %d per execute: plan again with explicit items", n, maxItems),
			map[string]any{"selected": n, "max_items": maxItems})
		return
	}
	if time.Until(deadline) < time.Duration(len(plan.Selected))*2*roadmapWaveCallTimeout {
		refuse(http.StatusServiceUnavailable, roadmapCodeWaveBudgetExhausted,
			"not enough time left to start the whole plan; nothing was started, retry the same plan", nil)
		return
	}

	// 5. Start each item through the idempotent DevLoop start.
	type outcome struct {
		roadmap.WaveItem
		Outcome string `json:"outcome"`
		Status  string `json:"status,omitempty"`
		RunID   string `json:"run_id,omitempty"`
		Error   string `json:"error,omitempty"`
	}
	// A client that disconnects mid-wave must not abort it part-way: the
	// loop finishes what it began, each item bounded by its own timeout.
	wave, waveCancel := context.WithDeadline(context.WithoutCancel(r.Context()), deadline)
	defer waveCancel()
	call := func(fn func(ctx context.Context)) {
		ctx, cancel := context.WithTimeout(wave, roadmapWaveCallTimeout)
		defer cancel()
		fn(ctx)
	}
	outcomes := make([]outcome, 0, len(plan.Selected))
	for _, it := range plan.Selected {
		o := outcome{WaveItem: it}
		// classifyDevLoop and startDevLoopAfterNotFound (handlers_dev_loop.go)
		// are the same shared decision startDevLoop composes for the
		// single-issue route; kept as two separate call() invocations here so
		// one item's slow describe cannot eat its own start's budget (or
		// another item's) — each Temporal call still gets its own fresh
		// roadmapWaveCallTimeout.
		var result devLoopStartResult
		call(func(ctx context.Context) { result = classifyDevLoop(ctx, h.opts.TemporalClient, it.WorkflowID) })
		if result.Outcome == "" {
			call(func(ctx context.Context) {
				user := auth.UserFromContext(r.Context())
				startCtx, marker := h.proposalReviewStartContext(ctx, user)
				result = startDevLoopAfterNotFound(startCtx, h.opts.TemporalClient, it.IssueURL, it.WorkflowID)
				h.recordProposalReviewStart(ctx, user, marker, it.WorkflowID, result)
			})
		}
		o.Outcome, o.Status, o.RunID = result.Outcome, result.Status, result.RunID
		if result.Err != nil {
			o.Error = result.Err.Error()
		}
		outcomes = append(outcomes, o)
	}

	ids := make([]string, 0, len(outcomes))
	refs := make([]string, 0, len(outcomes))
	wfs := make([]string, 0, len(outcomes))
	results := make([]string, 0, len(outcomes))
	status := "succeeded"
	for i := range outcomes {
		o := &outcomes[i]
		ids = append(ids, o.ID)
		refs = append(refs, o.Issue.String())
		wfs = append(wfs, o.WorkflowID)
		results = append(results, o.ID+"="+o.Outcome)
		if o.Outcome == waveOutcomeFailed {
			status = "failed"
		}
	}
	captured := ""
	if at := prov.Observation.CapturedAt; at != nil {
		captured = at.UTC().Format(time.RFC3339)
	}
	params := map[string]string{
		"operation_id":            plan.OperationID,
		"plan_hash":               plan.PlanHash,
		"epic":                    plan.Epic.Name,
		"manifest_path":           plan.Epic.Manifest.Path,
		"manifest_sha256":         plan.Epic.Manifest.SHA256,
		"manifest_revision":       prov.Source.Revision,
		"state_revision":          prov.StateRevision,
		"evaluator_revision":      prov.EvaluatorRevision,
		"observation_captured_at": captured,
		"required_only":           strconv.FormatBool(plan.RequiredOnly),
		"items":                   strings.Join(ids, ","),
		"issue_refs":              strings.Join(refs, ","),
		"workflow_ids":            strings.Join(wfs, ","),
		"outcomes":                strings.Join(results, ","),
	}
	if plan.Epic.Issue != nil {
		params["root_issue"] = plan.Epic.Issue.String()
	}
	h.logAudit(r, audit.Entry{
		UserID: user.ID, Operation: "roadmap-wave-execute", Status: status,
		RiskLevel: string(operations.RiskMedium), Parameters: params,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"operation_id": plan.OperationID,
		"plan_hash":    plan.PlanHash,
		"epic":         plan.Epic,
		"provenance":   prov,
		"outcomes":     outcomes,
		"message":      "Starting a wave never approves a proposal: each DevLoop still waits for its human approval.",
	})
}

// ServerWriteTimeout is the http.Server WriteTimeout cmd/api/main.go uses.
// Handlers doing bounded synchronous work derive their budget from it.
const ServerWriteTimeout = 30 * time.Second
