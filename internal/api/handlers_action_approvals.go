package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/glovo"
	"github.com/mctlhq/mctl-api/internal/governance"
	"github.com/mctlhq/mctl-api/internal/operations"
	"github.com/mctlhq/mctl-api/internal/workitems"
)

// Action approval requests (mctl-api#366): the durable, single-use human
// approval of one hashed side effect of a runtime execution. mctl-api is the
// approval authority; a Temporal workflow only waits on it and re-reads it.
//
// Who may do what, always from authentication:
//   - create, consume and mark executed: a service principal acting
//     directly (never a relayed surface). requested_by is the authenticated
//     principal; consume and mark executed act on its own requests only.
//   - the same for an agent run token bound to an execution
//     (mctlhq/mctl-agents#717 S4), but only for that execution: it creates
//     requests only for its own execution_id (and its own work item, when
//     one is named), and reads, consumes and marks executed only requests
//     it made for that execution. It never creates a DevLoop approval
//     (devLoopApprovalKind): that gate is the control worker's. The one
//     request it did not make that it may touch is the DevLoop grant of its
//     own execution, which it may read and mark executed, never consume.
//   - decide: a human admin acting directly: never a service principal,
//     never an agent, never a relayed surface, never the requester of the
//     request.
//   - read: a human admin reads every request; a service principal reads
//     the requests it made; an agent run as above. Anyone else is refused. A
//     request the caller may not read answers 404, so its existence does
//     not leak.

// maxActionApprovalBodyBytes bounds a request body: the bound fields are at
// most a few KiB together.
const maxActionApprovalBodyBytes = 16 << 10

// Typed error codes a client can branch on.
const (
	aarCodeNotFound            = "approval_not_found"
	aarCodeIdempotencyConflict = "approval_idempotency_conflict"
	aarCodeIntentHashInvalid   = "intent_hash_mismatch"
	aarCodeAlreadyDecided      = "approval_already_decided"
	aarCodeSelfDecision        = "approval_self_decision"
	aarCodeDeciderUnresolved   = "approval_decider_unresolved"
	aarCodeNotApproved         = "approval_not_approved"
	aarCodeDenied              = "approval_denied"
	aarCodeExpired             = "approval_expired"
	aarCodeIntentMismatch      = "approval_intent_mismatch"
	aarCodeConsumed            = "approval_consumed"
	aarCodeNotConsumed         = "approval_not_consumed"
	aarCodeExecuted            = "approval_executed"
	aarCodeKindNotSpendable    = "approval_kind_not_spendable_here"
	aarCodeKindNotCreatable    = "approval_kind_not_creatable_here"
	aarCodeInFlight            = "approval_in_flight"
	aarCodeTargetMismatch      = "approval_target_mismatch"
	aarCodeRequesterForbidden  = "approval_requester_forbidden"
	aarCodeDeciderForbidden    = "approval_decider_forbidden"
	aarCodeReaderForbidden     = "approval_reader_forbidden"
	aarCodeExecutionInvalid    = "approval_execution_invalid"
	aarCodeExecutionNotOpen    = "approval_execution_not_open"

	// Decision context and revalidation (mctl-api#700).
	aarCodeContextIncomplete    = "approval_context_incomplete"
	aarCodeContextInvalid       = "approval_context_invalid"
	aarCodeContextChanged       = "approval_context_changed"
	aarCodeStale                = "approval_stale"
	aarCodeAuthorityRevoked     = "approval_authority_revoked"
	aarCodeDeciderDisabled      = "approval_decider_disabled"
	aarCodeAuthorityUnavailable = "approval_authority_unavailable"
	aarCodePolicyDrift          = "approval_policy_drift"

	// Hardening (mctl-api#721).
	aarCodePolicyUnregistered = "approval_policy_unregistered"
	aarCodePolicyUnavailable  = "approval_policy_unavailable"
)

// devLoopApprovalKind is the action kind of a DevLoop's human approval gate
// (mctl-api#571): the grant later exercised on mctl-agents-approve.
const devLoopApprovalKind = "mctl-agents-approve"

// isDirectService is the service principal acting for itself.
func isDirectService(u *auth.User) bool {
	_, relayed := u.RelaySurface()
	return u.IsService() && !relayed
}

// isHumanAdmin is an admin person acting directly. The service principal
// carries the admins group, so IsAdmin alone would let it decide.
func isHumanAdmin(u *auth.User) bool {
	_, relayed := u.RelaySurface()
	_, surface := u.Surface()
	return u.IsAdmin() && !u.IsService() && !relayed && !surface
}

// boundAgentExecution is the execution a directly acting, scoped agent run
// token is bound to (mctlhq/mctl-agents#717 S4). False for every other
// principal, for a relayed request, for a run token bound to no execution
// (an agent's approvals are always one execution's), and for an unscoped
// run token: the agent scope gate passes those through unchecked, so only
// a scope's route list may decide which runs reach these routes at all.
func boundAgentExecution(u *auth.User) (string, bool) {
	if u == nil || !u.IsAgent() {
		return "", false
	}
	if _, relayed := u.RelaySurface(); relayed {
		return "", false
	}
	if _, scoped := u.AgentScope(); !scoped {
		return "", false
	}
	exec := u.ExecutionID()
	return exec, exec != ""
}

// isApprovalRequester is a principal that may request, consume and mark
// executed its own approvals: the direct service, or an execution-bound
// agent run.
func isApprovalRequester(u *auth.User) bool {
	_, agent := boundAgentExecution(u)
	return isDirectService(u) || agent
}

// isAgentOwnApproval: an execution-bound agent run made a for its own
// execution.
func isAgentOwnApproval(u *auth.User, a *workitems.ActionApprovalRequest) bool {
	exec, ok := boundAgentExecution(u)
	return ok && a.ExecutionID == exec && a.RequestedBy == principalOf(u)
}

// isAgentExecutionGrant: a is the DevLoop grant of the agent run's own
// execution, which the run reads and marks executed (never consumes)
// although the control worker requested it.
func isAgentExecutionGrant(u *auth.User, a *workitems.ActionApprovalRequest) bool {
	exec, ok := boundAgentExecution(u)
	return ok && a.ExecutionID == exec && a.ActionKind == devLoopApprovalKind &&
		a.RequestedBy == principalOf(auth.NewServiceUser())
}

// pinnedAgentGrant is the DevLoop grant a directly acting agent run token of
// a PinnedGrant scope is pinned to (mctlhq/mctl-gitops#1980). Deliberately not
// part of isApprovalRequester: such a run reads and marks executed that one
// grant, and never requests or spends anything.
func pinnedAgentGrant(u *auth.User) (string, bool) {
	if u == nil || !u.IsAgent() {
		return "", false
	}
	if _, relayed := u.RelaySurface(); relayed {
		return "", false
	}
	scope, scoped := u.AgentScope()
	if !scoped || !scope.PinnedGrant {
		return "", false
	}
	id := u.PinnedGrantID()
	return id, id != ""
}

// isPinnedAgentGrant: a is the DevLoop grant the agent run's token is pinned
// to, requested by the control worker.
func isPinnedAgentGrant(u *auth.User, a *workitems.ActionApprovalRequest) bool {
	id, ok := pinnedAgentGrant(u)
	return ok && a.ID == id && a.ActionKind == devLoopApprovalKind &&
		a.RequestedBy == principalOf(auth.NewServiceUser())
}

// canSeeActionApproval: a human admin sees every request, the requesting
// service its own, an agent run its own execution's own and that
// execution's DevLoop grant, and a grant-pinned run that one grant.
func canSeeActionApproval(u *auth.User, a *workitems.ActionApprovalRequest) bool {
	if isHumanAdmin(u) {
		return true
	}
	if isAgentOwnApproval(u, a) || isAgentExecutionGrant(u, a) || isPinnedAgentGrant(u, a) {
		return true
	}
	return isDirectService(u) && a.RequestedBy == principalOf(u)
}

// glovoOwnerSees is the read rule for a Glovo order approval: its bound owner
// sees it. The binding is read on the Glovo pool; any failure reads as not
// visible.
func (h *Handlers) glovoOwnerSees(ctx context.Context, u *auth.User, a *workitems.ActionApprovalRequest) bool {
	if !workitems.IsGlovoKind(a.ActionKind) || !isGlovoOwnerCandidate(u) {
		return false
	}
	d := h.glovoDecisionsFor(a.ActionKind)
	if d == nil {
		return false
	}
	_, b, err := d.ForDecision(ctx, a.ID)
	return err == nil && isGlovoOwnerDecider(u, b)
}

// actionApprovalRefusals maps each store refusal to its status and typed
// code, in match order.
//
// reapproval marks a refusal no retry can cure: the approval can never be
// spent, and details.reapproval_required=true tells the caller to ask for a
// new one. Callers should key on that flag, not on the code text.
var actionApprovalRefusals = []struct {
	err        error
	status     int
	code       string
	reapproval bool
}{
	{workitems.ErrApprovalNotFound, http.StatusNotFound, aarCodeNotFound, false},
	{workitems.ErrApprovalIdempotencyConflict, http.StatusConflict, aarCodeIdempotencyConflict, false},
	{workitems.ErrApprovalIntentHash, http.StatusBadRequest, aarCodeIntentHashInvalid, false},
	{workitems.ErrApprovalAlreadyDecided, http.StatusConflict, aarCodeAlreadyDecided, false},
	{workitems.ErrApprovalSelfDecision, http.StatusForbidden, aarCodeSelfDecision, false},
	{workitems.ErrApprovalDeciderUnresolved, http.StatusForbidden, aarCodeDeciderUnresolved, false},
	{workitems.ErrApprovalNotApproved, http.StatusConflict, aarCodeNotApproved, false},
	{workitems.ErrApprovalDenied, http.StatusConflict, aarCodeDenied, false},
	{workitems.ErrApprovalExpired, http.StatusConflict, aarCodeExpired, true},
	{workitems.ErrApprovalIntentMismatch, http.StatusConflict, aarCodeIntentMismatch, false},
	{workitems.ErrApprovalConsumed, http.StatusConflict, aarCodeConsumed, false},
	{governance.ErrSpendContextIncomplete, http.StatusConflict, aarCodeContextIncomplete, true},
	{governance.ErrContextIncomplete, http.StatusUnprocessableEntity, aarCodeContextIncomplete, false},
	{errBindingMissing, http.StatusUnprocessableEntity, aarCodeBindingMissing, false},
	{governance.ErrContextInvalid, http.StatusBadRequest, aarCodeContextInvalid, false},
	{governance.ErrContextChanged, http.StatusConflict, aarCodeContextChanged, true},
	{governance.ErrApprovalStale, http.StatusConflict, aarCodeStale, true},
	{governance.ErrAuthorityRevoked, http.StatusConflict, aarCodeAuthorityRevoked, true},
	{governance.ErrDeciderDisabled, http.StatusConflict, aarCodeDeciderDisabled, true},
	{governance.ErrAuthorityUnavailable, http.StatusServiceUnavailable, aarCodeAuthorityUnavailable, false},
	{governance.ErrPolicyDrift, http.StatusConflict, aarCodePolicyDrift, true},
	{errCreatePolicyUnregistered, http.StatusUnprocessableEntity, aarCodePolicyUnregistered, false},
	{governance.ErrPolicyUnregistered, http.StatusConflict, aarCodePolicyUnregistered, true},
	{governance.ErrPolicyUnavailable, http.StatusServiceUnavailable, aarCodePolicyUnavailable, false},
	{workitems.ErrApprovalNotConsumed, http.StatusConflict, aarCodeNotConsumed, false},
	{workitems.ErrApprovalExecuted, http.StatusConflict, aarCodeExecuted, false},
	{workitems.ErrApprovalInFlight, http.StatusConflict, aarCodeInFlight, false},
	{workitems.ErrApprovalTargetMismatch, http.StatusConflict, aarCodeTargetMismatch, false},
	{workitems.ErrApprovalKindNotSpendable, http.StatusConflict, aarCodeKindNotSpendable, false},
	{workitems.ErrSourceConflict, http.StatusConflict, "proposal_conflict", false},
	{workitems.ErrSourceForbidden, http.StatusForbidden, "source_binding_forbidden", false},
	{workitems.ErrSourceUnknown, http.StatusServiceUnavailable, "source_unknown", false},
	{workitems.ErrApprovalKindNotCreatable, http.StatusBadRequest, aarCodeKindNotCreatable, false},
}

// actionApprovalRefusalCode is the typed code of a store refusal, or "" for
// any other error.
func actionApprovalRefusalCode(err error) string {
	for _, r := range actionApprovalRefusals {
		if errors.Is(err, r.err) {
			return r.code
		}
	}
	return ""
}

func writeActionApprovalError(w http.ResponseWriter, err error) {
	for _, r := range actionApprovalRefusals {
		if errors.Is(err, r.err) {
			msg := err.Error()
			if r.code == aarCodeNotFound {
				msg = "action approval request not found"
			}
			var details map[string]interface{}
			if r.reapproval {
				details = map[string]interface{}{"reapproval_required": true}
			}
			var inc *incompleteContextError
			if errors.As(err, &inc) {
				details = map[string]interface{}{"missing_fields": inc.missing}
			}
			var bm *bindingMissingError
			if errors.As(err, &bm) {
				details = map[string]interface{}{"missing_fields": bm.missing}
			}
			var spend *governance.SpendContextIncompleteError
			if errors.As(err, &spend) {
				details = map[string]interface{}{"missing_fields": spend.Missing, "reapproval_required": true}
			}
			writeErrorCode(w, r.status, r.code, msg, details)
			return
		}
	}
	writeWorkItemError(w, err)
}

// visibleActionApproval loads {id} and answers 404 unless the caller may
// read it.
func (h *Handlers) visibleActionApproval(w http.ResponseWriter, r *http.Request, user *auth.User) (*workitems.ActionApprovalRequest, bool) {
	a, err := h.opts.WorkItems.ActionApproval(r.Context(), chi.URLParam(r, "id"))
	if err == nil && !canSeeActionApproval(user, a) && !h.glovoOwnerSees(r.Context(), user, a) {
		err = workitems.ErrApprovalNotFound
	}
	if err != nil {
		writeActionApprovalError(w, err)
		return nil, false
	}
	return a, true
}

// auditActionApproval records ids, hashes and the decision: never args or
// the reason text.
func (h *Handlers) auditActionApproval(r *http.Request, user *auth.User, op string, a *workitems.ActionApprovalRequest, risk operations.RiskLevel, extra ...map[string]string) {
	// The classified risk beats the call site's default once the row has one.
	if stored := governance.RiskOf(h.opts.Registry, a.ActionKind, a.RiskLevel); stored != "" {
		risk = operations.RiskLevel(stored)
	}
	params := map[string]string{
		"approval_id":    a.ID,
		"execution_id":   a.ExecutionID,
		"action_kind":    a.ActionKind,
		"target":         a.Target,
		"policy_rule_id": a.PolicyRuleID,
		"intent_hash":    a.IntentHash,
		"state":          a.State,
		"requested_by":   a.RequestedBy,
		"actor":          principalOf(user),
	}
	if a.WorkItemID != "" {
		params["work_item_id"] = a.WorkItemID
	}
	// The bound artifact -- for a DevLoop approval the proposal content
	// digest (mctl-agents#681) -- so what was decided is answerable from the
	// audit alone.
	if a.ArtifactHash != "" {
		params["artifact_hash"] = a.ArtifactHash
	}
	if a.DecidedBy != "" {
		params["decided_by"] = a.DecidedBy
	}
	params["policy_version"] = a.PolicyVersion
	if a.AuthorityBasis != "" {
		params["authority_basis"] = a.AuthorityBasis
	}
	if a.DecidedContextDigest != "" {
		params["context_digest"] = a.DecidedContextDigest
	}
	if a.FreshUntil != nil {
		params["fresh_until"] = a.FreshUntil.Format(time.RFC3339)
	}
	for _, m := range extra {
		for k, v := range m {
			params[k] = v
		}
	}
	h.logAudit(r, audit.Entry{
		UserID:     user.ID,
		Operation:  op,
		Parameters: params,
		Status:     "succeeded",
		RiskLevel:  string(risk),
	})
}

// auditActionApprovalRefusal records a refused decision, consume or
// execution mark: the
// signatures of a replay, an intent swap or a confused deputy. Ids and the
// typed code only, never the reason text or a presented hash.
func (h *Handlers) auditActionApprovalRefusal(r *http.Request, user *auth.User, op, id, code string, extra ...map[string]string) {
	params := map[string]string{
		"approval_id": id,
		"reason":      code,
		"actor":       principalOf(user),
	}
	for _, m := range extra {
		for k, v := range m {
			params[k] = v
		}
	}
	h.logAudit(r, audit.Entry{
		UserID:     user.ID,
		Operation:  op,
		Parameters: params,
		Status:     "failed",
		RiskLevel:  string(operations.RiskMedium),
	})
}

// errCreatePolicyUnregistered is the create-side refusal of an unregistered
// policy rule in strict mode: a 422 the client can fix, unlike the spend-side
// refusal, which requires a new approval.
var errCreatePolicyUnregistered = errors.New("the policy rule is not registered")

type actionApprovalBody struct {
	ExecutionID    string    `json:"execution_id"`
	ActionKind     string    `json:"action_kind"`
	Target         string    `json:"target"`
	ArgsDigest     string    `json:"args_digest"`
	PolicyRuleID   string    `json:"policy_rule_id"`
	PolicyVersion  string    `json:"policy_version"`
	ArtifactHash   string    `json:"artifact_hash,omitempty"`
	WorkItemID     string    `json:"work_item_id,omitempty"`
	IdempotencyKey string    `json:"idempotency_key,omitempty"`
	ExpiresAt      time.Time `json:"expires_at"`
	IntentHash     string    `json:"intent_hash,omitempty"`

	// Decision context (mctl-api#700). All optional: risk_level is derived
	// from the operation registry for a registered action_kind, and the rest
	// default from the registered policy and the intent.
	RiskLevel      string   `json:"risk_level,omitempty"`
	SideEffect     string   `json:"side_effect,omitempty"`
	IntentSource   string   `json:"intent_source,omitempty"`
	PolicyDecision string   `json:"policy_decision,omitempty"`
	PolicyReasons  []string `json:"policy_reasons,omitempty"`
}

// CreateActionApproval handles POST /api/v1/action-approvals. 201 stores a
// new pending request; 200 returns the one this requester's idempotency key
// already names with the same intent; 409 approval_idempotency_conflict
// refuses the same key with a different intent.
func (h *Handlers) CreateActionApproval(w http.ResponseWriter, r *http.Request) {
	user, ok := h.workItemsUser(w, r)
	if !ok {
		return
	}
	if !isApprovalRequester(user) {
		h.auditActionApprovalRefusal(r, user, "action_approval.create_refused", "", aarCodeRequesterForbidden)
		writeErrorCode(w, http.StatusForbidden, aarCodeRequesterForbidden,
			"only a service principal acting directly, or an agent run for its own execution, may request an action approval", nil)
		return
	}
	var body actionApprovalBody
	if !decodeWorkItemBodyLimit(w, r, &body, maxActionApprovalBodyBytes) {
		return
	}
	if !h.admitAgentApprovalCreate(w, r, user, body) {
		return
	}
	key := r.Header.Get("Idempotency-Key")
	switch {
	case body.IdempotencyKey == "":
		body.IdempotencyKey = key
	case key != "" && key != body.IdempotencyKey:
		writeErrorCode(w, http.StatusBadRequest, wiCodeInvalid, "Idempotency-Key header and idempotency_key differ", nil)
		return
	}
	if body.ActionKind == devLoopApprovalKind && !h.requireOpenExecution(w, r, user, body.ExecutionID) {
		return
	}
	actor, subject := actorAndSubject(user)
	intent := workitems.ActionIntent{
		ExecutionID:   body.ExecutionID,
		ActionKind:    body.ActionKind,
		Target:        body.Target,
		ArgsDigest:    body.ArgsDigest,
		PolicyRuleID:  body.PolicyRuleID,
		PolicyVersion: body.PolicyVersion,
		ArtifactHash:  body.ArtifactHash,
		WorkItemID:    body.WorkItemID,
	}
	in := workitems.ActionApprovalInput{
		ActionIntent:   intent,
		RiskLevel:      body.RiskLevel,
		SideEffect:     body.SideEffect,
		IntentSource:   body.IntentSource,
		PolicyDecision: body.PolicyDecision,
		PolicyReasons:  body.PolicyReasons,
		RequestedBy:    principalOf(user),
		// Recorded only (mctl-api#373 phase 1).
		RequestedByPrincipalID: user.PrincipalID(),
		ViaPrincipalID:         user.ViaPrincipalID(),
		// The requester as actor and subject (mctl-api#376 D2). An agent run
		// records its run token id as agent_run_id; its execution is the
		// request's execution_id, which admitAgentApprovalCreate held to the
		// token's. A run token carries no subject, so an agent's request has
		// none: it is not acting for anyone.
		ActorKind:      actor.Kind,
		ActorName:      actor.Name,
		AgentRunID:     user.AgentRunID(),
		IdempotencyKey: body.IdempotencyKey,
		ExpiresAt:      body.ExpiresAt,
		IntentHash:     body.IntentHash,
	}
	// Precedence (mctl-api#721): structural and secret validation (400)
	// before governance completeness (422).
	if err := in.ValidateStructure(); err != nil {
		writeActionApprovalError(w, err)
		return
	}
	cc, err := governance.FillCreateContext(governance.CreateContext{
		RiskLevel: body.RiskLevel, SideEffect: body.SideEffect, IntentSource: body.IntentSource,
		PolicyDecision: body.PolicyDecision, PolicyReasons: body.PolicyReasons,
	}, intent, h.opts.Registry, h.approvalPolicies())
	if err != nil {
		h.auditActionApprovalRefusal(r, user, "action_approval.create_refused", "", aarCodeContextInvalid)
		writeActionApprovalError(w, err)
		return
	}
	// Refused here, where the client can still supply what is missing:
	// created incomplete, the request would only fail later at approve.
	if missing := cc.Missing(); len(missing) > 0 {
		h.auditActionApprovalRefusal(r, user, "action_approval.create_refused", "", aarCodeContextIncomplete)
		writeActionApprovalError(w, &incompleteContextError{missing: missing})
		return
	}
	policyStatus, perr := h.approvalPolicies().Admit(intent.PolicyRuleID, intent.PolicyVersion, h.opts.RequireRegisteredPolicy)
	if perr != nil {
		code := actionApprovalRefusalCode(perr)
		if errors.Is(perr, governance.ErrPolicyUnregistered) {
			perr = fmt.Errorf("%w: %q", errCreatePolicyUnregistered, intent.PolicyRuleID)
			code = aarCodePolicyUnregistered
		}
		h.auditActionApprovalRefusal(r, user, "action_approval.create_refused", "", code,
			map[string]string{"policy_status": policyStatus})
		writeActionApprovalError(w, perr)
		return
	}
	in.RiskLevel, in.SideEffect, in.IntentSource = cc.RiskLevel, cc.SideEffect, cc.IntentSource
	in.PolicyDecision, in.PolicyReasons = cc.PolicyDecision, cc.PolicyReasons
	if subject != nil {
		in.SubjectPrincipalID = subject.PrincipalID
		in.SubjectKind = subject.Kind
	}
	in.RequireSourceSchema = h.opts.SourcePolicyFile != ""
	if workitems.IsSourceTarget(in.Target) {
		in.AllowSource = func(spec workitems.SourceSpec) bool {
			policy, err := loadSourcePolicy(h.opts.SourcePolicyFile)
			if err != nil {
				return false
			}
			entry, ok := policy.entry(spec.Item)
			return ok && entry.Spec == spec
		}
	}
	a, created, err := h.opts.WorkItems.CreateActionApproval(r.Context(), in)
	if err != nil {
		// Every run of one agent shares its principal, so an agent's key can
		// collide with another run's request; the store's message names
		// that request, which this run may not read.
		if _, agent := boundAgentExecution(user); agent && errors.Is(err, workitems.ErrApprovalIdempotencyConflict) {
			writeErrorCode(w, http.StatusConflict, aarCodeIdempotencyConflict,
				"this idempotency key is already used for a different intent; include the execution in the key", nil)
			return
		}
		writeActionApprovalError(w, err)
		return
	}
	if created {
		h.auditActionApproval(r, user, "action_approval.create", a, operations.RiskLow,
			map[string]string{"policy_status": policyStatus})
	}
	h.writeApproval(w, createdStatus(created), a)
}

// admitAgentApprovalCreate holds an agent run's request to its own
// execution and work item (mctlhq/mctl-agents#717 S4). It admits every
// other requester unchanged. A refusal is audited and answered here.
func (h *Handlers) admitAgentApprovalCreate(w http.ResponseWriter, r *http.Request, user *auth.User, body actionApprovalBody) bool {
	exec, ok := boundAgentExecution(user)
	if !ok {
		return true
	}
	refuse := func(msg string) bool {
		h.auditActionApprovalRefusal(r, user, "action_approval.create_refused", "", aarCodeRequesterForbidden,
			map[string]string{"bound_execution_id": exec})
		writeErrorCode(w, http.StatusForbidden, aarCodeRequesterForbidden, msg, nil)
		return false
	}
	switch {
	case body.ExecutionID != exec:
		return refuse("an agent run may request an action approval only for its own execution")
	case body.WorkItemID != "" && body.WorkItemID != user.WorkItemID():
		return refuse("an agent run may request an action approval only for its own work item")
	case body.ActionKind == devLoopApprovalKind:
		return refuse("the " + devLoopApprovalKind + " approval is requested by the control worker, never by an agent run")
	}
	return true
}

// requireOpenExecution admits a DevLoop approval only for an existing,
// non-terminal we_ execution (mctl-api#571 R2): the grant is bound to that
// execution later, so a free-form workflow id or a finished run would make
// a grant nothing can legitimately exercise. A failed read is a 503, never
// "no such execution".
func (h *Handlers) requireOpenExecution(w http.ResponseWriter, r *http.Request, user *auth.User, executionID string) bool {
	refuse := func(status int, code, msg string) bool {
		h.auditActionApprovalRefusal(r, user, "action_approval.create_refused", "", code)
		writeErrorCode(w, status, code, msg, nil)
		return false
	}
	exec, err := h.opts.WorkItems.ExecutionByID(r.Context(), executionID)
	switch {
	case errors.Is(err, workitems.ErrNotFound):
		return refuse(http.StatusBadRequest, aarCodeExecutionInvalid,
			"a "+devLoopApprovalKind+" approval must name an existing "+workitems.ExecutionIDPrefix+" execution")
	case err != nil:
		slog.Error("action approval: execution lookup failed", "error", err)
		writeErrorCode(w, http.StatusServiceUnavailable, wiCodeUnavailable, "execution lookup failed", nil)
		return false
	case workitems.IsTerminalPhase(exec.Phase):
		return refuse(http.StatusConflict, aarCodeExecutionNotOpen, "execution "+exec.ID+" has finished ("+exec.Phase+")")
	}
	return true
}

// GetActionApproval handles GET /api/v1/action-approvals/{id}. The state is
// the effective one: a pending or approved request past expires_at reads as
// expired.
func (h *Handlers) GetActionApproval(w http.ResponseWriter, r *http.Request) {
	user, ok := h.workItemsUser(w, r)
	if !ok {
		return
	}
	_, pinned := pinnedAgentGrant(user)
	if !isHumanAdmin(user) && !isApprovalRequester(user) && !pinned {
		// The one other reader: the bound owner of a Glovo order approval.
		// Everything else is the 403 it always was.
		if a, err := h.opts.WorkItems.ActionApproval(r.Context(), chi.URLParam(r, "id")); err == nil && h.glovoOwnerSees(r.Context(), user, a) {
			h.writeApproval(w, http.StatusOK, a)
			return
		}
		writeErrorCode(w, http.StatusForbidden, aarCodeReaderForbidden, "action approvals are read by admins and their requester", nil)
		return
	}
	a, ok := h.visibleActionApproval(w, r, user)
	if !ok {
		return
	}
	h.writeApproval(w, http.StatusOK, a)
}

// ListActionApprovals handles
// GET /api/v1/action-approvals?state=&execution_id=&limit=, newest first.
func (h *Handlers) ListActionApprovals(w http.ResponseWriter, r *http.Request) {
	user, ok := h.workItemsUser(w, r)
	if !ok {
		return
	}
	f := workitems.ActionApprovalFilter{}
	q := r.URL.Query()
	f.State, f.ExecutionID = q.Get("state"), q.Get("execution_id")
	exec, agent := boundAgentExecution(user)
	switch {
	case isHumanAdmin(user):
	case agent:
		// Its own requests for its own execution only. The DevLoop grant it
		// may read is not listed: it is read by id.
		if f.ExecutionID != "" && f.ExecutionID != exec {
			writeErrorCode(w, http.StatusForbidden, aarCodeReaderForbidden, "an agent run lists only its own execution's action approvals", nil)
			return
		}
		f.RequestedBy, f.ExecutionID = principalOf(user), exec
	case isDirectService(user):
		f.RequestedBy = principalOf(user)
	default:
		writeErrorCode(w, http.StatusForbidden, aarCodeReaderForbidden, "action approvals are read by admins and their requester", nil)
		return
	}
	if f.State != "" && !workitems.ValidApprovalState(f.State) {
		writeErrorCode(w, http.StatusBadRequest, wiCodeInvalid, "state must be one of pending, approved, denied, consumed, in_flight, executed, expired", nil)
		return
	}
	if limit := q.Get("limit"); limit != "" {
		n, err := strconv.Atoi(limit)
		if err != nil || n <= 0 || n > workitems.MaxApprovalList {
			writeErrorCode(w, http.StatusBadRequest, wiCodeInvalid, "limit must be an integer from 1 to 500", nil)
			return
		}
		f.Limit = n
	}
	list, err := h.opts.WorkItems.ActionApprovals(r.Context(), f)
	if err != nil {
		writeActionApprovalError(w, err)
		return
	}
	out := make([]approvalWithContext, len(list))
	for i := range list {
		out[i] = approvalWithContext{ActionApprovalRequest: &list[i], DecisionContext: h.decisionContext(&list[i])}
	}
	writeJSON(w, http.StatusOK, map[string]any{"schema_version": workitems.ActionApprovalSchemaVersion, "approvals": out})
}

type actionDecisionBody struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
	// ContextDigest, when sent, must equal the digest of the decision context
	// as it stands now (GET decision_context.context_digest): it proves the
	// reviewer approved what they were shown (mctl-api#700).
	ContextDigest string `json:"context_digest,omitempty"`
	// Binding names the grant, context and content the person was shown.
	Binding *decisionBinding `json:"binding,omitempty"`
}

// GlovoApprovalDecisions is the ledger side of an owner decision
// (workitems.GlovoDecisions is the production implementation).
type GlovoApprovalDecisions interface {
	Ready(ctx context.Context) error
	ForDecision(ctx context.Context, id string) (*workitems.ActionApprovalRequest, *workitems.GlovoBinding, error)
	Decide(ctx context.Context, in workitems.ActionDecisionInput) (*workitems.ActionApprovalRequest, error)
}

// glovoMinDeciderRole is the minimum live tenant role of an order's owner
// (OPEN-989-3 in the pull request).
const glovoMinDeciderRole = operations.RoleDeveloper

// isGlovoOwnerCandidate is the part of the owner rule that needs no binding: a
// human with a resolved principal, acting directly, who is not a Glovo
// audience token (the facade and the model never decide).
func isGlovoOwnerCandidate(u *auth.User) bool {
	if u == nil {
		return false
	}
	id, human := u.Identity()
	_, relayed := u.RelaySurface()
	_, surface := u.Surface()
	prn := u.PrincipalID()
	return human && id.Kind == auth.KindHuman && prn != "" && auth.ValidPrincipalID(prn) && !u.PrincipalUnresolved() &&
		!u.IsAgent() && !u.IsService() && !u.IsCI() && !relayed && !surface && !u.IsGlovoAudience() && !u.IsGlovoWorker() && !u.IsGlovoFacade()
}

// isGlovoOwnerDecider is isGlovoOwnerCandidate plus the binding's owner.
func isGlovoOwnerDecider(u *auth.User, b *workitems.GlovoBinding) bool {
	return b != nil && isGlovoOwnerCandidate(u) && b.OwnerPrincipalID == u.PrincipalID()
}

// deciderForbidden is the one answer for every caller who may not decide:
// unknown id, non-Glovo, someone else's order, undecidable. No oracle.
func (h *Handlers) deciderForbidden(w http.ResponseWriter, r *http.Request, user *auth.User, id, msg string) {
	h.auditActionApprovalRefusal(r, user, "action_approval.decision_refused", id, aarCodeDeciderForbidden)
	writeErrorCode(w, http.StatusForbidden, aarCodeDeciderForbidden, msg, nil)
}

const deciderForbiddenMsg = "only a human admin acting directly may decide an action approval"

// glovoOwnerCheck runs the checks of design section 5 for a Glovo-kind row,
// for an admin and a non-admin alike: the caller must be the bound owner with
// live membership of the binding's tenant, and the Glovo approvals must be
// ready. It answers the refusal itself and returns false.
func (h *Handlers) glovoOwnerCheck(w http.ResponseWriter, r *http.Request, user *auth.User, cur *workitems.ActionApprovalRequest) (*workitems.GlovoBinding, bool) {
	forbid := func() (*workitems.GlovoBinding, bool) {
		h.deciderForbidden(w, r, user, cur.ID, deciderForbiddenMsg)
		return nil, false
	}
	unavailable := func(detail string) (*workitems.GlovoBinding, bool) {
		h.auditActionApprovalRefusal(r, user, "action_approval.decision_refused", cur.ID, "unavailable", map[string]string{"detail": detail})
		writeErrorCode(w, http.StatusServiceUnavailable, "unavailable", "cannot decide this approval right now; try again later", nil)
		return nil, false
	}
	d := h.glovoDecisionsFor(cur.ActionKind)
	if d == nil || !isGlovoOwnerCandidate(user) {
		return forbid()
	}
	_, binding, err := d.ForDecision(r.Context(), cur.ID)
	switch {
	case errors.Is(err, workitems.ErrApprovalNotFound):
		return forbid()
	case err != nil:
		var ge *glovo.Error
		if errors.As(err, &ge) && ge.Code == glovo.CodeNotReady {
			return h.glovoNotReady(w, r, user, cur.ID)
		}
		return unavailable("binding read failed")
	}
	if !isGlovoOwnerDecider(user, binding) {
		return forbid()
	}
	var read func() ([][]string, error)
	if h.opts.TenantAuthzMode == TenantAuthzPrincipal && h.opts.PrincipalMembership != nil {
		prn := user.PrincipalID()
		read = func() ([][]string, error) {
			return h.opts.PrincipalMembership.MemberRolesForPrincipal(binding.Tenant, prn)
		}
	}
	// decideWrittenRole, not roleGate: an admin gets no pass here.
	if ref := decideWrittenRole(user.PrincipalID(), "principal membership reader", binding.Tenant, glovoMinDeciderRole,
		"deciding a Glovo order approval", read); ref.refused() {
		if ref.status == http.StatusForbidden {
			return forbid()
		}
		return unavailable(ref.detail)
	}
	if !glovoKindOpen(cur.ActionKind) || d.Ready(r.Context()) != nil {
		return h.glovoNotReady(w, r, user, cur.ID)
	}
	return binding, true
}

func (h *Handlers) glovoNotReady(w http.ResponseWriter, r *http.Request, user *auth.User, id string) (*workitems.GlovoBinding, bool) {
	h.auditActionApprovalRefusal(r, user, "action_approval.decision_refused", id, string(glovo.CodeNotReady))
	writeErrorCode(w, http.StatusServiceUnavailable, string(glovo.CodeNotReady), "the glovo facade is not ready", nil)
	return nil, false
}

// writeGlovoDecideError answers a refusal of DecideGlovoApprovalTx.
func writeGlovoDecideError(w http.ResponseWriter, err error) {
	var ge *glovo.Error
	switch {
	case errors.Is(err, workitems.ErrNotGlovoOwner):
		writeErrorCode(w, http.StatusForbidden, aarCodeDeciderForbidden, deciderForbiddenMsg, nil)
	case errors.As(err, &ge) && ge.Code == glovo.CodeNotReady:
		writeErrorCode(w, http.StatusServiceUnavailable, string(glovo.CodeNotReady), "the glovo facade is not ready", nil)
	case errors.As(err, &ge) && ge.Code == glovo.CodeTenantBusy:
		writeErrorCode(w, http.StatusConflict, string(glovo.CodeTenantBusy), "the team is busy", nil)
	case actionApprovalRefusalCode(err) != "":
		writeActionApprovalError(w, err)
	default:
		writeErrorCode(w, http.StatusServiceUnavailable, "unavailable", "cannot decide this approval right now; try again later", nil)
	}
}

// DecideActionApproval handles POST /api/v1/action-approvals/{id}/decision.
// Only a human admin acting directly decides a generic request, never the
// requester, and only a pending, unexpired one. A Glovo order approval is
// decided only by the order's owner (mctl-api#989 design section 5), an admin
// included.
func (h *Handlers) DecideActionApproval(w http.ResponseWriter, r *http.Request) {
	user, ok := h.workItemsUser(w, r)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	var (
		cur     *workitems.ActionApprovalRequest
		binding *workitems.GlovoBinding
	)
	if !isHumanAdmin(user) {
		// Advisory pre-read: kind and state only. Anything but a Glovo row
		// is the 403 a non-admin always got.
		a, err := h.opts.WorkItems.ActionApproval(r.Context(), id)
		if err != nil || !workitems.IsGlovoKind(a.ActionKind) {
			h.deciderForbidden(w, r, user, id, deciderForbiddenMsg)
			return
		}
		if binding, ok = h.glovoOwnerCheck(w, r, user, a); !ok {
			return
		}
		cur = a
	}
	var body actionDecisionBody
	if !decodeWorkItemBodyLimit(w, r, &body, maxActionApprovalBodyBytes) {
		return
	}
	// Precedence (mctl-api#721): a malformed decision is a 400 before any
	// governance refusal.
	if err := workitems.ValidateDecisionInput(body.Decision, body.Reason); err != nil {
		writeActionApprovalError(w, err)
		return
	}
	if cur == nil {
		var err error
		cur, err = h.opts.WorkItems.ActionApproval(r.Context(), id)
		if err != nil {
			// The pre-read refuses what the decide itself used to: audit it the
			// same way, so an unknown id still leaves a decision_refused entry.
			if code := actionApprovalRefusalCode(err); code != "" {
				h.auditActionApprovalRefusal(r, user, "action_approval.decision_refused", id, code)
			}
			writeActionApprovalError(w, err)
			return
		}
		if workitems.IsGlovoKind(cur.ActionKind) {
			if binding, ok = h.glovoOwnerCheck(w, r, user, cur); !ok {
				return
			}
		}
	}
	// An mctl-agents-approve grant is approved on the DevLoop decide page
	// only (owner decision 2026-11-18): the page approves through
	// ApproveDevLoopWorkflow, never through this route, so a bearer approve
	// here would be the way around it. A deny stays open, and is what the
	// page's reject uses: refusing a DevLoop needs no proof of a person.
	// Only a pending grant can be approved, so only that is refused here; a
	// closed one keeps its typed state refusal, since the page has nothing
	// to offer for it either.
	if cur.ActionKind == devLoopApprovalKind && cur.State == workitems.ApprovalPending &&
		body.Decision == workitems.DecisionApprove && !h.mayDecideDevLoop(r) {
		h.auditActionApprovalRefusal(r, user, "action_approval.decision_refused", cur.ID, devLoopCodeDecidePageRequired)
		writeErrorCode(w, http.StatusForbidden, devLoopCodeDecidePageRequired,
			"an "+devLoopApprovalKind+" approval is approved on the DevLoop decide page only, by a person signing in there with a second factor; "+
				"read decide_url with GET /api/v1/agents/dev-loop/{workflow_id}/approval and hand it to the person who decides",
			map[string]interface{}{"approval_ref": cur.ID})
		return
	}
	// A decision that is not an approve is never bound.
	bind := body.Binding
	if body.Decision != workitems.DecisionApprove {
		bind = nil
	} else {
		if missing := h.bindingGate(r, user, bindingRouteActionApproval, id, bind); missing != nil {
			err := &bindingMissingError{missing: missing}
			h.auditActionApprovalRefusal(r, user, "action_approval.decision_refused", id, aarCodeBindingMissing)
			writeActionApprovalError(w, err)
			return
		}
		if bind != nil && bind.ApprovalRef != cur.ID {
			h.auditActionApprovalRefusal(r, user, "action_approval.decision_refused", cur.ID, aarCodeContextChanged)
			writeActionApprovalError(w, governance.ErrContextChanged)
			return
		}
	}
	// Same binding on an already approved grant: the existing decision.
	if bind != nil && cur.State == workitems.ApprovalApproved && bindingMatches(bind, cur, cur.DecidedContextDigest) {
		h.writeApproval(w, http.StatusOK, cur)
		return
	}
	// The completeness gate applies only to a decision that could succeed;
	// terminal-state and self-decision refusals keep precedence.
	digest := ""
	if cur.State == workitems.ApprovalPending && workitems.CheckSelfDecision(cur, principalOf(user), user.PrincipalID()) == nil {
		var ok bool
		digest, ok = h.guardDecision(w, r, user, cur, body.Decision, body.ContextDigest, bind)
		if !ok {
			return
		}
	}
	in := h.decisionCaptureFor(cur.ActionKind, workitems.ActionDecisionInput{
		ID: cur.ID, DecidedBy: principalOf(user), Decision: body.Decision, Reason: body.Reason,
		DecidedByPrincipalID: user.PrincipalID(), DecidedViaPrincipalID: user.ViaPrincipalID(),
	}, digest)
	var (
		a   *workitems.ActionApprovalRequest
		err error
	)
	if binding != nil {
		a, err = h.glovoDecisionsFor(cur.ActionKind).Decide(r.Context(), in)
	} else {
		a, err = h.opts.WorkItems.DecideActionApproval(r.Context(), in)
	}
	if err != nil {
		if code := actionApprovalRefusalCode(err); code != "" {
			h.auditActionApprovalRefusal(r, user, "action_approval.decision_refused", id, code)
		}
		if binding != nil {
			writeGlovoDecideError(w, err)
			return
		}
		writeActionApprovalError(w, err)
		return
	}
	extra := map[string]string{"policy_status": h.policyStatusOf(a)}
	if binding != nil {
		// Ids and enums only: no args_digest, no basket.
		if binding.BasketID != "" {
			extra["basket_ref"] = binding.BasketID + "@" + strconv.FormatInt(binding.BasketRevision, 10)
		} else {
			extra["order_ref"] = binding.OrderRef
		}
	}
	h.auditActionApproval(r, user, "action_approval.decision", a, operations.RiskMedium, extra)
	h.writeApproval(w, http.StatusOK, a)
}

type actionConsumeBody struct {
	IntentHash string `json:"intent_hash"`
}

// ConsumeActionApproval handles POST /api/v1/action-approvals/{id}/consume:
// spend an approved request exactly once, for exactly the approved intent.
func (h *Handlers) ConsumeActionApproval(w http.ResponseWriter, r *http.Request) {
	user, ok := h.workItemsUser(w, r)
	if !ok {
		return
	}
	if !isApprovalRequester(user) {
		h.auditActionApprovalRefusal(r, user, "action_approval.consume_refused", chi.URLParam(r, "id"), aarCodeRequesterForbidden)
		writeErrorCode(w, http.StatusForbidden, aarCodeRequesterForbidden,
			"only the requester may consume an action approval", nil)
		return
	}
	// Only the requester's own request: another's answers 404. An agent run
	// may read its execution's DevLoop grant, but never spend it.
	cur, ok := h.visibleActionApproval(w, r, user)
	if !ok {
		return
	}
	if _, agent := boundAgentExecution(user); agent && !isAgentOwnApproval(user, cur) {
		writeActionApprovalError(w, workitems.ErrApprovalNotFound)
		return
	}
	var body actionConsumeBody
	if !decodeWorkItemBodyLimit(w, r, &body, maxActionApprovalBodyBytes) {
		return
	}
	// The state refusal comes first: a pending or spent request is not an
	// authority question, and answering one as approval_authority_revoked
	// (reapproval_required) would make a caller discard a live request.
	if err := workitems.ConsumeStateRefusal(cur); err != nil {
		h.auditActionApprovalRefusal(r, user, "action_approval.consume_refused", cur.ID, actionApprovalRefusalCode(err))
		writeActionApprovalError(w, err)
		return
	}
	reval, ok := h.revalidateApproval(w, r, user, cur)
	if !ok {
		return
	}
	a, err := h.opts.WorkItems.ConsumeActionApproval(r.Context(), cur.ID, body.IntentHash)
	if err != nil {
		if code := actionApprovalRefusalCode(err); code != "" {
			h.auditActionApprovalRefusal(r, user, "action_approval.consume_refused", cur.ID, code)
		}
		writeActionApprovalError(w, err)
		return
	}
	h.auditActionApproval(r, user, "action_approval.consume", a, operations.RiskMedium,
		map[string]string{"revalidation": reval.Revalidation, "policy_status": reval.PolicyStatus})
	h.writeApproval(w, http.StatusOK, a)
}

type actionExecuteBody struct {
	Target       string `json:"target"`
	ArtifactHash string `json:"artifact_hash"`
}

// MarkActionApprovalExecuted handles
// POST /api/v1/action-approvals/{id}/execute: mark a consumed request
// executed exactly once, for exactly its bound target and artifact. Only
// the requester on its own request, as for consume, and the agent run of
// the execution a DevLoop grant names.
func (h *Handlers) MarkActionApprovalExecuted(w http.ResponseWriter, r *http.Request) {
	user, ok := h.workItemsUser(w, r)
	if !ok {
		return
	}
	_, pinned := pinnedAgentGrant(user)
	if !isApprovalRequester(user) && !pinned {
		h.auditActionApprovalRefusal(r, user, "action_approval.execute_refused", chi.URLParam(r, "id"), aarCodeRequesterForbidden)
		writeErrorCode(w, http.StatusForbidden, aarCodeRequesterForbidden,
			"only the requester, or the agent run of the execution a DevLoop grant names, may mark an action approval executed", nil)
		return
	}
	// Only the requester's own request: another's answers 404.
	cur, ok := h.visibleActionApproval(w, r, user)
	if !ok {
		return
	}
	var body actionExecuteBody
	if !decodeWorkItemBodyLimit(w, r, &body, maxActionApprovalBodyBytes) {
		return
	}
	if body.Target == "" {
		writeErrorCode(w, http.StatusBadRequest, wiCodeInvalid, "target is required", nil)
		return
	}
	// Any non-empty value: the store compares it with the stored hash,
	// which must itself be non-empty, and bounds its length.
	if body.ArtifactHash == "" {
		writeErrorCode(w, http.StatusBadRequest, wiCodeInvalid, "artifact_hash is required", nil)
		return
	}
	// The store's compare-and-set holds the request to its requester. For
	// the DevLoop grant of an agent run's own execution, which the control
	// worker requested, visibleActionApproval above is what admitted the
	// run, so the requester the store checks is the grant's own; the run
	// is recorded as the executor in the audit row.
	requester := principalOf(user)
	if (isAgentExecutionGrant(user, cur) && !isAgentOwnApproval(user, cur)) || isPinnedAgentGrant(user, cur) {
		requester = cur.RequestedBy
	}
	a, err := h.opts.WorkItems.MarkActionApprovalExecuted(r.Context(), cur.ID, body.Target, body.ArtifactHash, requester)
	if err != nil {
		if code := actionApprovalRefusalCode(err); code != "" {
			h.auditActionApprovalRefusal(r, user, "action_approval.execute_refused", cur.ID, code)
		}
		writeActionApprovalError(w, err)
		return
	}
	var extra []map[string]string
	if exec, agent := boundAgentExecution(user); agent {
		extra = append(extra, map[string]string{"bound_execution_id": exec, "agent_run_id": user.AgentRunID()})
	}
	if id, agent := pinnedAgentGrant(user); agent {
		extra = append(extra, map[string]string{"pinned_grant_id": id, "agent_run_id": user.AgentRunID()})
	}
	h.auditActionApproval(r, user, "action_approval.execute", a, operations.RiskMedium, extra...)
	h.writeApproval(w, http.StatusOK, a)
}
