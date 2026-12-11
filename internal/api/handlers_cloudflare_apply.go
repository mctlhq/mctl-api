package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/ghactions"
	"github.com/mctlhq/mctl-api/internal/operations"
	"github.com/mctlhq/mctl-api/internal/portalallowlist"
	"github.com/mctlhq/mctl-api/internal/workitems"
)

// Cloudflare-apply grants for a portal allowlist change.
//
//	POST /api/v1/release/grants
//	  {"kind":"cloudflare-apply","enable":["mctl_list_tenants"],"disable":[],"reason":"..."}
//	POST /api/v1/release/grants/{approval_id}/execute
//
// POST with kind cloudflare-apply is the same route a release grant uses.
// The body is a different one: repository and version are refused, and root
// and allow_destroy are not fields. They are the constants below, the same
// pin as the portal server-auth dispatch. A release-grant body (repository
// and version, no kind) is unchanged.
//
// Ordering. The call opens a pull request for docs/portal-allowlist.json in
// mctl-api and stores a pending grant of the exact bytes. Merging that pull
// request is what publishes the file: .github/workflows/portal-allowlist-dispatch.yml
// sends it to mctl-gitops, which opens its own vendor pull request.
// cloudflare-apply.yml applies whatever is on gitops main, so dispatching
// before the vendored file matches would apply the previous allowlist.
// Approving the grant records the owner's intent. The dispatch runs only
// when infrastructure/cloudflare/portal/allowlists/api.json on gitops main
// hashes to the approved bytes, sources.json names an mctl-api commit that
// carries those same bytes, and baseline.json accepts every tool they
// enable. Until then execute answers cloudflare_apply_not_vendored,
// cloudflare_apply_provenance or cloudflare_apply_baseline and the grant
// stays approved, so the same decision is spent later without asking the
// owner again. There is no
// background poller: a poller would dispatch from a timer with no request
// to attribute it to. The approval page tries once, and execute (the tool's
// second call) tries again.
//
// The apply job still waits for the cloudflare-apply environment reviewer.
// The dispatch returns no run id; the response links to the workflow's run
// list and does not guess which run is this one.

const (
	codeCloudflareApplyInvalid      = "cloudflare_apply_invalid_input"
	codeCloudflareApplyForbidden    = "cloudflare_apply_forbidden"
	codeCloudflareApplyUnavailable  = "cloudflare_apply_unavailable"
	codeCloudflareApplyMutating     = "cloudflare_apply_mutating_tool"
	codeCloudflareApplyNotVendored  = "cloudflare_apply_not_vendored"
	codeCloudflareApplyProvenance   = "cloudflare_apply_provenance"
	codeCloudflareApplyBaseline     = "cloudflare_apply_baseline"
	codeCloudflareApplyNotDecided   = "cloudflare_apply_not_decided"
	codeCloudflareApplyNotEnabled   = "cloudflare_apply_not_enabled"
	codeCloudflareApplyDispatch     = "cloudflare_apply_dispatch_failed"
	codeCloudflareApplyNoDispatch   = "cloudflare_apply_dispatch_unavailable"
	codeCloudflareApplyInconsistent = "cloudflare_apply_record_inconsistent"
	codeCloudflareApplyBranch       = "cloudflare_apply_branch_conflict"
	// codeGitHubAppPermission: creating the allowlist pull request was refused
	// because the GitHub App lacks contents:write or pull-requests:write on
	// mctlhq/mctl-api. GitHub answers 404, not only 403, for a missing grant.
	codeGitHubAppPermission = "github_app_missing_permission"

	cloudflareApplyKind          = "cloudflare-apply"
	cloudflareApplyAllowDestroy  = "false"
	cloudflareApplySettleTimeout = 15 * time.Second
)

// AllowlistGit reads the source allowlist, opens its pull request, and reads
// the vendored copy with its provenance and baseline. *portalallowlist.Client implements it.
type AllowlistGit interface {
	Current(ctx context.Context) (portalallowlist.Snapshot, error)
	OpenPullRequest(ctx context.Context, snap portalallowlist.Snapshot, content []byte, title, body string) (string, error)
	Vendored(ctx context.Context) (portalallowlist.Vendored, error)
	SourceAt(ctx context.Context, commit string) ([]byte, error)
}

// CloudflareApplyOptions configures the cloudflare-apply grant. Nil leaves
// the kind unmounted even though POST /api/v1/release/grants may exist for
// release grants.
type CloudflareApplyOptions struct {
	Git             AllowlistGit
	ReadOnly        map[string]struct{}
	VouchedMutating map[string]struct{}
	TTL             time.Duration
	SettleTimeout   time.Duration
}

func (o *CloudflareApplyOptions) enabled() bool {
	return o != nil && o.Git != nil && o.ReadOnly != nil && o.VouchedMutating != nil
}

func (o *CloudflareApplyOptions) ttl() time.Duration {
	if o != nil && o.TTL > 0 {
		return o.TTL
	}
	return defaultReleaseGrantTTL
}

func (o *CloudflareApplyOptions) settleContext(parent context.Context) (context.Context, context.CancelFunc) {
	d := cloudflareApplySettleTimeout
	if o != nil && o.SettleTimeout > 0 {
		d = o.SettleTimeout
	}
	return context.WithTimeout(context.WithoutCancel(parent), d)
}

type cloudflareApplyRequest struct {
	Enable  []string
	Disable []string
	Reason  string
}

// requestCloudflareApplyGrant is the kind=cloudflare-apply branch of
// POST /api/v1/release/grants. The caller has already required an admin who
// is not CI.
func (h *Handlers) requestCloudflareApplyGrant(w http.ResponseWriter, r *http.Request, user *auth.User, body cloudflareApplyRequest, kind string) {
	o := h.opts.CloudflareApply
	params := map[string]string{"kind": truncate256(kind)}
	refuse := func(status int, code, msg string) {
		h.releaseGrantAudit(r, user, "cloudflare.apply.request", "denied", code+": "+msg, params)
		writeErrorCode(w, status, code, msg, nil)
	}
	if kind != cloudflareApplyKind {
		refuse(http.StatusBadRequest, codeCloudflareApplyInvalid, "kind must be "+cloudflareApplyKind)
		return
	}
	if !o.enabled() {
		refuse(http.StatusNotFound, codeCloudflareApplyNotEnabled, "cloudflare-apply grants are not enabled on this server")
		return
	}
	snap, err := o.Git.Current(r.Context())
	if err != nil {
		if errors.Is(err, portalallowlist.ErrAppPermission) {
			refuse(http.StatusForbidden, codeGitHubAppPermission, err.Error())
			return
		}
		slog.Warn("cloudflare apply: allowlist unreadable", "error", err)
		refuse(http.StatusServiceUnavailable, codeCloudflareApplyUnavailable, "the current allowlist could not be read")
		return
	}
	next, diff, err := portalallowlist.Apply(snap.Content, portalallowlist.Change{
		Enable: body.Enable, Disable: body.Disable, Reason: body.Reason,
	}, o.ReadOnly, o.VouchedMutating)
	switch {
	case err == nil:
	case errors.Is(err, portalallowlist.ErrMutatingEnable), errors.Is(err, portalallowlist.ErrVouchedDisable):
		refuse(http.StatusConflict, codeCloudflareApplyMutating, err.Error())
		return
	case errors.Is(err, portalallowlist.ErrUnchanged), errors.Is(err, portalallowlist.ErrInvalid):
		refuse(http.StatusBadRequest, codeCloudflareApplyInvalid, err.Error())
		return
	default:
		slog.Warn("cloudflare apply: edit failed", "error", err)
		refuse(http.StatusBadRequest, codeCloudflareApplyInvalid, "the allowlist change was refused")
		return
	}
	title := fmt.Sprintf("portal(api): allowlist enable %d, disable %d", len(diff.Enable), len(diff.Disable))
	prBody := allowlistPRBody(diff, portalallowlist.ContentSHA256(next))
	prURL, err := o.Git.OpenPullRequest(r.Context(), snap, next, title, prBody)
	switch {
	case err == nil:
	case errors.Is(err, portalallowlist.ErrBranchConflict):
		refuse(http.StatusConflict, codeCloudflareApplyBranch, err.Error())
		return
	case errors.Is(err, portalallowlist.ErrAppPermission):
		refuse(http.StatusForbidden, codeGitHubAppPermission, err.Error())
		return
	default:
		slog.Warn("cloudflare apply: pull request", "error", err)
		refuse(http.StatusBadGateway, codeCloudflareApplyUnavailable, "the allowlist pull request could not be opened")
		return
	}
	grant := workitems.CloudflareApply{
		Root: workitems.CloudflareApplyRoot, AllowDestroy: false,
		ContentSHA256: portalallowlist.ContentSHA256(next), BaseSHA: snap.Commit,
		Enable: diff.Enable, Disable: diff.Disable, Reason: diff.Reason, PullRequest: prURL,
	}
	intent, err := workitems.CloudflareApplyIntent(grant)
	if err != nil {
		refuse(http.StatusBadRequest, codeCloudflareApplyInvalid, err.Error())
		return
	}
	key, err := workitems.CloudflareApplyIdempotencyKey(grant)
	if err != nil {
		refuse(http.StatusBadRequest, codeCloudflareApplyInvalid, err.Error())
		return
	}
	actor, subject := actorAndSubject(user)
	in := workitems.ActionApprovalInput{
		ActionIntent: intent, RequestedBy: principalOf(user), RequestedByPrincipalID: user.PrincipalID(),
		ViaPrincipalID: user.ViaPrincipalID(), ActorKind: actor.Kind, ActorName: actor.Name, AgentRunID: user.AgentRunID(),
		IdempotencyKey: key, ExpiresAt: h.deployPlanNow().Add(o.ttl()), RiskLevel: string(operations.RiskHigh),
		IntentSource: "cloudflare-apply:" + grant.ContentSHA256,
	}
	if subject != nil {
		in.SubjectPrincipalID, in.SubjectKind = subject.PrincipalID, subject.Kind
	}
	pol := h.approvalPolicies()[workitems.CloudflareApplyPolicyRuleID]
	in.SideEffect, in.PolicyDecision = pol.SideEffect, pol.Decision
	in.PolicyReasons = append([]string(nil), pol.Reasons...)
	approval, created, err := h.opts.WorkItems.CreateCloudflareApplyApproval(r.Context(), grant, in)
	if err != nil {
		if code := actionApprovalRefusalCode(err); code != "" {
			h.releaseGrantAudit(r, user, "cloudflare.apply.request", "denied", code, params)
		} else {
			slog.Error("cloudflare apply: create", "error", err)
			h.releaseGrantAudit(r, user, "cloudflare.apply.request", "error", "create_failed", params)
		}
		writeActionApprovalError(w, err)
		return
	}
	stored, err := workitems.CloudflareApplyOf(approval)
	if err != nil {
		slog.Error("cloudflare apply: stored grant does not reproduce", "approval", approval.ID, "error", err)
		refuse(http.StatusInternalServerError, codeCloudflareApplyInconsistent, "the grant record does not reproduce its digests")
		return
	}
	params["approval_id"] = approval.ID
	params["pull_request"] = stored.PullRequest
	params["content_sha256"] = stored.ContentSHA256
	if created {
		h.auditActionApproval(r, user, "action_approval.create", approval, operations.RiskHigh, nil)
	}
	h.releaseGrantAudit(r, user, "cloudflare.apply.request", "succeeded", map[bool]string{true: "succeeded", false: "replayed"}[created], params)
	h.writeCloudflareApplyGrant(w, r, user, approval, stored, created)
}

func (h *Handlers) writeCloudflareApplyGrant(w http.ResponseWriter, r *http.Request, user *auth.User, approval *workitems.ActionApprovalRequest, grant workitems.CloudflareApply, created bool) {
	out := map[string]any{
		"schema_version":   workitems.ActionApprovalSchemaVersion,
		"grant_id":         approval.ID,
		"pull_request_url": grant.PullRequest,
		"content_sha256":   grant.ContentSHA256,
		"base_sha":         grant.BaseSHA,
		"enable":           grant.Enable,
		"disable":          grant.Disable,
		"root":             portalServerAuthRoot,
		"allow_destroy":    false,
		"workflow":         portalServerAuthWorkflow,
		"state":            approval.State,
		"decided_by":       "the owner, signed in fresh with a second factor on the cloudflare-apply approval page; a bearer token cannot decide it",
		"ordering": "Approval records the decision. cloudflare-apply.yml is dispatched only when " +
			portalallowlist.VendoredPath + " on " + portalallowlist.GitOpsRepository +
			" main hashes to content_sha256, sources.json names the mctl-api commit those bytes came from, and baseline.json accepts them. Until the vendor pull request has merged, the grant stays approved and nothing is dispatched. " +
			"Call again with the grant id to dispatch once it matches. The apply job still waits for the cloudflare-apply environment reviewer.",
	}
	if h.cloudflareApplyApproval != nil {
		out["decide_url"] = h.cloudflareApplyApproval.decideURL(approval.ID)
	} else {
		out["decide_unavailable"] = "the cloudflare-apply approval page is not enabled on this server, so this grant cannot be decided"
	}
	if approval.State == workitems.ApprovalApproved || approval.State == workitems.ApprovalInFlight {
		// The row belongs to this caller (idempotency is per requester). Spend
		// it as them, not as whatever RequestedBy the row happens to carry, so
		// a replay cannot move a grant this caller does not hold.
		outcome := h.spendCloudflareApply(r.Context(), r, user, approval.ID, principalOf(user))
		out["dispatch_status"] = outcome.Status
		out["dispatch_message"] = outcome.Message
		if outcome.RunsURL != "" {
			out["runs_url"] = outcome.RunsURL
		}
		if outcome.Status == "dispatched" {
			out["state"] = workitems.ApprovalExecuted
		}
	}
	if approval.State == workitems.ApprovalExecuted {
		out["dispatch_status"] = "already_dispatched"
		out["runs_url"] = portalServerAuthRunsURL
		out["dispatch_message"] = "this grant was already spent on a dispatch; the run list is " + portalServerAuthRunsURL
	}
	writeJSON(w, createdStatus(created), out)
}

func allowlistPRBody(diff portalallowlist.Diff, hash string) string {
	var b strings.Builder
	b.WriteString("Enables:\n")
	writeTools(&b, diff.Enable)
	b.WriteString("\nDisables:\n")
	writeTools(&b, diff.Disable)
	fmt.Fprintf(&b, "\nContent sha256 %s.\n\nOpened by mctl_propose_allowlist_change. Merging publishes docs/portal-allowlist.json through portal-allowlist-dispatch.yml. The portal changes only after the gitops vendor pull request merges and an approved cloudflare-apply runs for %s with allow_destroy false.\n", hash, portalServerAuthRoot)
	return b.String()
}

func writeTools(b *strings.Builder, names []string) {
	if len(names) == 0 {
		b.WriteString("- (none)\n")
		return
	}
	for _, n := range names {
		b.WriteString("- ")
		b.WriteString(n)
		b.WriteByte('\n')
	}
}

// ExecuteCloudflareApplyGrant answers
// POST /api/v1/release/grants/{approval_id}/execute.
func (h *Handlers) ExecuteCloudflareApplyGrant(w http.ResponseWriter, r *http.Request) {
	user := auth.UserFromContext(r.Context())
	if user == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if !user.IsAdmin() || user.IsCI() {
		h.releaseGrantAudit(r, user, "cloudflare.apply.execute", "denied", codeCloudflareApplyForbidden, nil)
		writeErrorCode(w, http.StatusForbidden, codeCloudflareApplyForbidden, "only an admin may dispatch a cloudflare-apply grant", nil)
		return
	}
	id := chi.URLParam(r, "approval_id")
	if !basketApprovalRefRe.MatchString(id) {
		writeErrorCode(w, http.StatusBadRequest, codeCloudflareApplyInvalid, "the approval id is malformed", nil)
		return
	}
	outcome := h.spendCloudflareApply(r.Context(), r, user, id, principalOf(user))
	if outcome.HTTP >= 400 {
		writeErrorCode(w, outcome.HTTP, outcome.Code, outcome.Message, nil)
		return
	}
	writeJSON(w, outcome.HTTP, map[string]any{
		"schema_version": workitems.ActionApprovalSchemaVersion,
		"status":         outcome.Status,
		"grant_id":       id,
		"root":           portalServerAuthRoot,
		"allow_destroy":  false,
		"workflow":       portalServerAuthWorkflow,
		"runs_url":       outcome.RunsURL,
		"message":        outcome.Message,
	})
}

type cloudflareSpend struct {
	Status  string
	Message string
	RunsURL string
	HTTP    int
	Code    string
}

// spendCloudflareApply claims, dispatches and settles one approved grant.
// caller is the principal the claim is held to: the requester. A mismatch
// reads as not found. A vendored file that does not yet match is refused
// before the claim, so the owner's decision is not burned.
func (h *Handlers) spendCloudflareApply(ctx context.Context, r *http.Request, user *auth.User, id, caller string) cloudflareSpend {
	o := h.opts.CloudflareApply
	params := map[string]string{"approval_id": truncate256(id)}
	fail := func(status int, code, msg string) cloudflareSpend {
		h.releaseGrantAudit(r, user, "cloudflare.apply.execute", "denied", code+": "+msg, params)
		return cloudflareSpend{Status: "refused", HTTP: status, Code: code, Message: msg}
	}
	if !o.enabled() {
		return fail(http.StatusNotFound, codeCloudflareApplyNotEnabled, "cloudflare-apply grants are not enabled on this server")
	}
	a, err := h.opts.WorkItems.ActionApproval(ctx, id)
	switch {
	case errors.Is(err, workitems.ErrApprovalNotFound):
		return fail(http.StatusNotFound, codeCloudflareApplyForbidden, "no such cloudflare-apply grant")
	case err != nil:
		slog.Error("cloudflare apply: read", "approval", id, "error", err)
		return fail(http.StatusServiceUnavailable, codeCloudflareApplyUnavailable, "the grant could not be read right now")
	case a.ActionKind != workitems.ActionKindCloudflareApply || a.RequestedBy != caller:
		return fail(http.StatusNotFound, codeCloudflareApplyForbidden, "no such cloudflare-apply grant")
	}
	grant, err := workitems.CloudflareApplyOf(a)
	if err != nil {
		slog.Error("cloudflare apply: inconsistent record", "approval", id, "error", err)
		return fail(http.StatusInternalServerError, codeCloudflareApplyInconsistent, "a cloudflare-apply record does not reproduce its digests")
	}
	// The row already refuses any other root. Check the dispatch constants
	// as well: the workflow applies whichever root it is handed, and that
	// value is not read from the row.
	if grant.Root != portalServerAuthRoot || grant.AllowDestroy || portalServerAuthRoot != workitems.CloudflareApplyRoot {
		return fail(http.StatusInternalServerError, codeCloudflareApplyInconsistent, "the grant is not the pinned portal apply")
	}
	params["content_sha256"] = grant.ContentSHA256
	params["pull_request"] = grant.PullRequest
	if a.State == workitems.ApprovalPending {
		msg := "the owner has not decided this grant yet"
		if h.cloudflareApplyApproval != nil {
			msg += "; the decide page is " + h.cloudflareApplyApproval.decideURL(a.ID)
		}
		return fail(http.StatusConflict, codeCloudflareApplyNotDecided, msg)
	}
	if a.State == workitems.ApprovalExecuted {
		return fail(http.StatusConflict, codeCloudflareApplyDispatch, "this grant was already dispatched")
	}
	if a.State != workitems.ApprovalApproved && a.State != workitems.ApprovalInFlight {
		return fail(http.StatusConflict, codeCloudflareApplyNotDecided, "this grant is "+a.State+" and cannot be dispatched")
	}
	if ev, err := workitems.CloudflareApplyDecisionOf(a); err != nil || ev == nil {
		slog.Error("cloudflare apply: decision does not reproduce its record", "approval", id, "error", err)
		return fail(http.StatusInternalServerError, codeCloudflareApplyInconsistent, "the decision on this grant does not reproduce its record")
	}
	if h.opts.WorkflowDispatcher == nil {
		return fail(http.StatusServiceUnavailable, codeCloudflareApplyNoDispatch, "GitHub workflow dispatch is not configured on this server")
	}
	vendored, err := o.Git.Vendored(ctx)
	if err != nil {
		slog.Warn("cloudflare apply: vendored allowlist unreadable", "approval", id, "error", err)
		return fail(http.StatusServiceUnavailable, codeCloudflareApplyUnavailable, "the vendored allowlist on gitops main could not be read")
	}
	// No reconciler scans approved grants. Until the requester calls execute
	// again, a file that is not on gitops main yet stays approved
	// (cloudflare_apply_not_vendored). A dispatch GitHub accepted whose
	// settle did not land is claimable again after CloudflareApplyReclaimAfter
	// and can start a second run; the environment reviewer is the backstop.
	// The dispatch API returns no run id, so a run is not correlated by
	// request id. The trade-off is written up on the pull request.
	if portalallowlist.ContentSHA256(vendored.Content) != grant.ContentSHA256 {
		return fail(http.StatusConflict, codeCloudflareApplyNotVendored,
			"gitops main does not yet carry this allowlist ("+portalallowlist.VendoredPath+" hash does not match "+grant.ContentSHA256+"). The grant stays approved; dispatch once the vendor pull request has merged")
	}
	params["gitops_commit"] = vendored.Commit
	if status, code, msg := checkVendored(ctx, o.Git, vendored, grant.ContentSHA256); code != "" {
		return fail(status, code, msg+". The grant stays approved")
	}
	claim, err := h.opts.WorkItems.ClaimCloudflareApplyApproval(ctx, id, caller, a.IntentHash, workitems.CloudflareApplyReclaimAfter)
	if err != nil {
		if code := actionApprovalRefusalCode(err); code != "" {
			h.releaseGrantAudit(r, user, "cloudflare.apply.execute", "denied", code, params)
			return cloudflareSpend{Status: "refused", HTTP: http.StatusConflict, Code: code, Message: err.Error()}
		}
		slog.Error("cloudflare apply: claim", "approval", id, "error", err)
		return fail(http.StatusServiceUnavailable, codeCloudflareApplyUnavailable, "the grant could not be claimed right now")
	}
	inputs := map[string]string{"root": portalServerAuthRoot, "allow_destroy": cloudflareApplyAllowDestroy}
	dispatchErr := h.opts.WorkflowDispatcher.Dispatch(ctx, portalServerAuthOwner, portalServerAuthRepo, portalServerAuthWorkflow, portalServerAuthRef, inputs)
	if err := dispatchErr; err != nil {
		settleCtx, cancel := o.settleContext(ctx)
		defer cancel()
		if _, serr := h.opts.WorkItems.SettleCloudflareApplyApproval(settleCtx, claim, false); serr != nil {
			slog.Error("cloudflare apply: could not return the claim after a failed dispatch", "approval", id, "error", serr)
		}
		status := http.StatusBadGateway
		if errors.Is(err, ghactions.ErrNotConfigured) || errors.Is(err, ghactions.ErrCredentialUnavailable) {
			status = http.StatusServiceUnavailable
		}
		slog.Error("cloudflare apply: dispatch failed", "approval", id, "error", err)
		h.releaseGrantAudit(r, user, "cloudflare.apply.execute", "failed", codeCloudflareApplyDispatch, params)
		return cloudflareSpend{Status: "failed", HTTP: status, Code: codeCloudflareApplyDispatch,
			Message: "the workflow could not be dispatched; the approval is intact and the call can be repeated"}
	}
	settleCtx, cancel := o.settleContext(ctx)
	defer cancel()
	if _, serr := h.opts.WorkItems.SettleCloudflareApplyApproval(settleCtx, claim, true); serr != nil && !errors.Is(serr, workitems.ErrApprovalExecuted) {
		slog.Error("cloudflare apply: dispatched but the claim could not be settled", "approval", id, "error", serr)
	}
	h.releaseGrantAudit(r, user, "cloudflare.apply.execute", "succeeded", "dispatched", params)
	h.auditActionApproval(r, user, "action_approval.execute", claim, operations.RiskHigh, map[string]string{"surface": "cloudflare-apply-execute"})
	return cloudflareSpend{
		Status: "dispatched", HTTP: http.StatusOK, RunsURL: portalServerAuthRunsURL,
		Message: "Dispatched " + portalServerAuthWorkflow + " on main for " + portalServerAuthRoot +
			" with allow_destroy false. Nothing has been written to Cloudflare yet: the apply job waits for a required reviewer on the cloudflare-apply environment. " +
			"The workflow only runs on main, so the reviewer should confirm that commit still carries allowlist sha256 " + grant.ContentSHA256 +
			" (checked at mctl-gitops " + vendored.Commit + ") — main can move while the job waits. The dispatch returns no run id; this is the workflow's run list, not a guess at the newest run.",
	}
}

// checkVendored holds gitops main, whose allowlist already hashes to want,
// to the two other things the apply relies on: sources.json names an
// mctl-api commit carrying the same bytes, and baseline.json accepts every
// tool they enable. Current mctl-api main is not compared, so a later change
// there does not strand an approved grant. An empty code means it holds.
func checkVendored(ctx context.Context, git AllowlistGit, v portalallowlist.Vendored, want string) (status int, code, msg string) {
	commit, err := v.ProducingCommit()
	if err != nil {
		return http.StatusConflict, codeCloudflareApplyProvenance, err.Error()
	}
	source, err := git.SourceAt(ctx, commit)
	if err != nil {
		slog.Warn("cloudflare apply: source allowlist unreadable", "commit", commit, "error", err)
		return http.StatusServiceUnavailable, codeCloudflareApplyUnavailable,
			"the allowlist at mctl-api " + commit + ", which sources.json names, could not be read"
	}
	if portalallowlist.ContentSHA256(source) != want {
		return http.StatusConflict, codeCloudflareApplyProvenance,
			"sources.json names mctl-api " + commit + ", whose allowlist is not the vendored one"
	}
	if err := v.CheckBaseline(); err != nil {
		return http.StatusConflict, codeCloudflareApplyBaseline, err.Error()
	}
	return 0, "", ""
}

// compile-time check that the concrete client is the interface.
var _ AllowlistGit = (*portalallowlist.Client)(nil)
