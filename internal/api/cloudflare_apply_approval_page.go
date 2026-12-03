package api

import (
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-chi/chi/v5"
	"golang.org/x/oauth2"

	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/operations"
	"github.com/mctlhq/mctl-api/internal/workitems"
)

// Cloudflare-apply approval page. The only place a release.cloudflare_apply
// grant is decided.
//
// POST /api/v1/release/grants with kind cloudflare-apply answers a link to
// /release/cloudflare-apply-approvals/{aar_id}. The page asks the person to
// sign in to ZITADEL in this browser, fresh (prompt=login, max_age=0, PKCE
// S256, a nonce), through the release approval page's ZITADEL client, and
// holds the sign-in to the same bar: a resolved human admin acting directly
// and one of the configured deciders, an ID token issued to this client, an
// amr naming a required second factor, and a fresh auth_time.
//
// It has its own callback, cookie and flow-store kinds, so a challenge from
// the release grant page or the window page cannot be spent here. The
// ZITADEL client needs this redirect URI as well:
// <SELF_URL>/release/cloudflare-apply-approvals/callback.
//
// What the person is shown is the diff: every tool being enabled, every tool
// being disabled, the reason, the allowlist hash, the pull request, and the
// pinned root and allow_destroy false. Approving records that decision and
// then tries the dispatch. If gitops main does not yet have those bytes, the
// grant stays approved and the page says so. The apply job, when it does
// run, still waits for the cloudflare-apply environment reviewer.

const (
	// CloudflareApplyCallbackPath is the ZITADEL redirect for this page.
	// The release approval client's redirect URIs must include SELF_URL plus
	// this path. mctl-gitops registers that URI. This process only builds it
	// from ReleaseApprovalPageOptions.BaseURL, which cmd sets from SELF_URL.
	CloudflareApplyCallbackPath = "/release/cloudflare-apply-approvals/callback"

	cloudflareApplyPageCookie   = "__Host-mctl_cloudflare_apply_approval"
	cloudflareApplyPagePrefix   = "/release/cloudflare-apply-approvals/"
	cloudflareApplyStartPath    = "/release/cloudflare-apply-approvals/start"
	cloudflareApplyCallbackPath = CloudflareApplyCallbackPath
	cloudflareApplyConfirmPath  = "/release/cloudflare-apply-approvals/confirm"
	cloudflareApplyPageAuditOp  = "cloudflare-apply-approval-page"
	cloudflareApplyNotFoundMsg  = "There is no cloudflare-apply grant with this reference waiting for you."
	cloudflareApplyKindStart    = "cloudflare-apply-approval-start"
	cloudflareApplyKindDecide   = "cloudflare-apply-approval-decide"
)

type cloudflareApplyDecider struct {
	*releaseDecider
}

func newCloudflareApplyDecider(opts *ReleaseApprovalPageOptions) *cloudflareApplyDecider {
	return &cloudflareApplyDecider{newReleaseDecider(opts)}
}

func (d *cloudflareApplyDecider) oauthConfig(p *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID: d.opts.ClientID, ClientSecret: d.opts.ClientSecret, Endpoint: p.Endpoint(),
		RedirectURL: d.opts.BaseURL + cloudflareApplyCallbackPath, Scopes: []string{oidc.ScopeOpenID, "profile"},
	}
}

func (d *cloudflareApplyDecider) decideURL(approvalRef string) string {
	return d.opts.BaseURL + cloudflareApplyPagePrefix + approvalRef
}

func cloudflareApplyBrowser(r *http.Request) string {
	ck, err := r.Cookie(cloudflareApplyPageCookie)
	if err != nil {
		return ""
	}
	return ck.Value
}

func setCloudflareApplyCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: cloudflareApplyPageCookie, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
}

var cloudflareApplyPage = shellPage("cloudflare-apply-approval", `{{if .SignIn}}<form class="actions" method="post" action="{{.SignIn.Action}}">
<input type="hidden" name="approval_ref" value="{{.SignIn.ApprovalRef}}">
<button type="submit">Sign in to review this allowlist change</button></form>{{end}}
{{if .Decide}}<form class="actions" method="post" action="{{.Decide.Action}}">
<input type="hidden" name="challenge" value="{{.Decide.Challenge}}">
<input type="hidden" name="csrf" value="{{.Decide.CSRF}}">
<button type="submit" name="decision" value="approve">Approve this allowlist change</button>
<button type="submit" name="decision" value="reject" class="secondary">Reject</button></form>{{end}}`)

func (d *cloudflareApplyDecider) renderPage(w http.ResponseWriter, status int, title string, lines []string, p releasePageData) {
	formAction := "'self'"
	if d != nil {
		if u, err := url.Parse(d.opts.Issuer); err == nil && u.Scheme == "https" && u.Host != "" {
			formAction += " https://" + u.Host
		}
	}
	renderShellPage(w, status, "default-src 'none'; style-src 'unsafe-inline'; form-action "+formAction+"; frame-ancestors 'none'; base-uri 'none'",
		cloudflareApplyPage, shellData{Title: title, Lines: lines, Links: p.Links, Wide: true, Page: p})
}

func (d *cloudflareApplyDecider) failed(w http.ResponseWriter, status int, msg string) {
	d.renderPage(w, status, "Cannot decide this allowlist change", []string{msg, "Open the approval link again to start over."}, releasePageData{})
}

func (d *cloudflareApplyDecider) storeDown(w http.ResponseWriter, err error) {
	slog.Warn("cloudflare apply approval: flow store unavailable", "error", err)
	d.failed(w, http.StatusServiceUnavailable, "The approval page cannot reach its store right now; nothing was decided. Try again in a few minutes.")
}

func (h *Handlers) cloudflareApplyPageDecider(w http.ResponseWriter) (*cloudflareApplyDecider, bool) {
	d := h.cloudflareApplyApproval
	if d == nil || !d.opts.enabled() || h.opts.WorkItems == nil || !h.opts.CloudflareApply.enabled() {
		var none *cloudflareApplyDecider
		none.failed(w, http.StatusServiceUnavailable, "The cloudflare-apply approval page is not enabled on this server.")
		return nil, false
	}
	return d, true
}

type applyShown struct {
	approval *workitems.ActionApprovalRequest
	grant    workitems.CloudflareApply
}

func (s *applyShown) decidable(now time.Time) bool {
	return s.approval.State == workitems.ApprovalPending && now.Before(s.approval.ExpiresAt)
}

func (s *applyShown) binding() decisionBinding {
	return decisionBinding{ApprovalRef: s.approval.ID, ContextDigest: s.approval.ArgsDigest, ContentDigest: s.approval.ArtifactHash}
}

func (s *applyShown) lines(display string) []string {
	g := s.grant
	out := []string{
		"Signed in as " + display + ".",
		"Root: " + g.Root + " (pinned; not taken from the request)",
		"allow_destroy: false (pinned; a destroy plan is refused)",
		"Pull request: " + g.PullRequest,
		"Allowlist sha256: " + g.ContentSHA256,
		"Base commit: " + g.BaseSHA,
		"Reason on each changed tool: " + g.Reason,
		"Enable (" + strconv.Itoa(len(g.Enable)) + "):",
	}
	out = append(out, toolLines(g.Enable, "disabled -> enabled")...)
	out = append(out, "Disable ("+strconv.Itoa(len(g.Disable))+"):")
	out = append(out, toolLines(g.Disable, "enabled -> disabled")...)
	return append(out,
		"Requested by: "+s.approval.RequestedBy,
		"Approval: "+s.approval.ID+" ("+basketStateWord(s.approval.State)+"), expires "+s.approval.ExpiresAt.UTC().Format(time.RFC3339),
	)
}

func toolLines(names []string, direction string) []string {
	if len(names) == 0 {
		return []string{"  (none)"}
	}
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = "  " + n + "  " + direction
	}
	return out
}

func (s *applyShown) links() []shellLink {
	if !cloudflareApplyPullLink.MatchString(s.grant.PullRequest) {
		return nil
	}
	return []shellLink{{Text: s.grant.PullRequest, URL: s.grant.PullRequest}}
}

var cloudflareApplyPullLink = regexp.MustCompile(`^https://github\.com/mctlhq/mctl-api/pull/[1-9][0-9]*$`)

func (h *Handlers) readCloudflareApplyApproval(r *http.Request, d *cloudflareApplyDecider, user *auth.User, ref string) (*applyShown, *releasePageRefusal) {
	if !d.isDecider(user) {
		return nil, &releasePageRefusal{status: http.StatusNotFound, msg: cloudflareApplyNotFoundMsg, audit: "not a decider"}
	}
	a, err := h.opts.WorkItems.ActionApproval(r.Context(), ref)
	switch {
	case errors.Is(err, workitems.ErrApprovalNotFound):
		return nil, &releasePageRefusal{status: http.StatusNotFound, msg: cloudflareApplyNotFoundMsg, audit: "no such approval"}
	case err != nil:
		return nil, &releasePageRefusal{status: http.StatusServiceUnavailable, msg: "The approval cannot be read right now; try again later.", audit: "approval read failed"}
	case a.ActionKind != workitems.ActionKindCloudflareApply:
		return nil, &releasePageRefusal{status: http.StatusNotFound, msg: cloudflareApplyNotFoundMsg, audit: "not a cloudflare-apply grant"}
	}
	grant, err := workitems.CloudflareApplyOf(a)
	if err != nil {
		return nil, &releasePageRefusal{status: http.StatusConflict, msg: "This approval record is inconsistent; nothing can be decided on it.", audit: "inconsistent record"}
	}
	return &applyShown{approval: a, grant: grant}, nil
}

func (h *Handlers) handleCloudflareApplyApprovalPage(w http.ResponseWriter, r *http.Request) {
	d, ok := h.cloudflareApplyPageDecider(w)
	if !ok {
		return
	}
	ref := chi.URLParam(r, "approval_ref")
	if !basketApprovalRefRe.MatchString(ref) {
		d.failed(w, http.StatusBadRequest, "This approval link is malformed.")
		return
	}
	d.renderPage(w, http.StatusOK, "Review an allowlist change", []string{
		"Approval: " + ref,
		"Sign in to ZITADEL as yourself, with your second factor, to see the tools being enabled and disabled and approve or reject them. Only the release owner can see or decide it.",
		"Approving records your decision. cloudflare-apply.yml is dispatched only once the vendored allowlist on gitops main matches, and its apply job still waits for the cloudflare-apply environment reviewer.",
	}, releasePageData{SignIn: &struct{ Action, ApprovalRef string }{Action: cloudflareApplyStartPath, ApprovalRef: ref}})
}

func (h *Handlers) handleCloudflareApplyApprovalStart(w http.ResponseWriter, r *http.Request) {
	d, ok := h.cloudflareApplyPageDecider(w)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		d.failed(w, http.StatusBadRequest, "The request could not be read.")
		return
	}
	ref := r.PostForm.Get("approval_ref")
	if !basketApprovalRefRe.MatchString(ref) {
		d.failed(w, http.StatusBadRequest, "This approval link is malformed.")
		return
	}
	prov, err := d.oidcProvider(r.Context())
	if err != nil {
		slog.Warn("cloudflare apply approval: ZITADEL discovery failed", "issuer", d.opts.Issuer, "error", err)
		d.failed(w, http.StatusBadGateway, "ZITADEL is not reachable right now.")
		return
	}
	browser, err1 := randomLinkToken()
	state, err2 := randomLinkToken()
	nonce, err3 := randomLinkToken()
	if err := errors.Join(err1, err2, err3); err != nil {
		d.failed(w, http.StatusInternalServerError, "Internal error.")
		return
	}
	entry := releaseStartEntry{ApprovalRef: ref, StartedAt: d.now(), Nonce: nonce, Verifier: oauth2.GenerateVerifier()}
	if err := d.put(r.Context(), cloudflareApplyKindStart, basketStartKey(state, browser), entry, releaseChallengeTTL); err != nil {
		d.storeDown(w, err)
		return
	}
	setCloudflareApplyCookie(w, browser, int(releaseChallengeTTL.Seconds()))
	authURL := d.oauthConfig(prov).AuthCodeURL(state, oauth2.S256ChallengeOption(entry.Verifier), oidc.Nonce(nonce),
		oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"))
	http.Redirect(w, r, authURL, http.StatusSeeOther)
}

func (h *Handlers) handleCloudflareApplyApprovalCallback(w http.ResponseWriter, r *http.Request) {
	d, ok := h.cloudflareApplyPageDecider(w)
	if !ok {
		return
	}
	q := r.URL.Query()
	state, browser := q.Get("state"), cloudflareApplyBrowser(r)
	if state == "" || browser == "" {
		d.failed(w, http.StatusBadRequest, releaseUnknownSignIn)
		return
	}
	var c releaseStartEntry
	found, err := d.take(r.Context(), cloudflareApplyKindStart, basketStartKey(state, browser), &c)
	if err != nil {
		d.storeDown(w, err)
		return
	}
	if !found || d.remaining(c.StartedAt) <= 0 {
		d.failed(w, http.StatusBadRequest, releaseUnknownSignIn)
		return
	}
	if q.Get("error") != "" {
		d.failed(w, http.StatusBadRequest, "ZITADEL refused the sign-in.")
		return
	}
	code := q.Get("code")
	if code == "" {
		d.failed(w, http.StatusBadRequest, "ZITADEL returned no code.")
		return
	}
	prov, err := d.oidcProvider(r.Context())
	if err != nil {
		d.failed(w, http.StatusBadGateway, "ZITADEL is not reachable right now.")
		return
	}
	tok, err := d.oauthConfig(prov).Exchange(r.Context(), code, oauth2.VerifierOption(c.Verifier))
	if err != nil {
		slog.Warn("cloudflare apply approval: ZITADEL code exchange failed", "error", err)
		d.failed(w, http.StatusBadGateway, "Could not complete the ZITADEL sign-in.")
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	idt, err := prov.Verifier(&oidc.Config{ClientID: d.opts.ClientID}).Verify(r.Context(), raw)
	if err != nil {
		slog.Warn("cloudflare apply approval: ZITADEL ID token refused", "error", err)
		d.failed(w, http.StatusBadRequest, "The ZITADEL ID token was not valid.")
		return
	}
	var claims releaseClaims
	if err := idt.Claims(&claims); err != nil || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(c.Nonce)) != 1 {
		d.failed(w, http.StatusBadRequest, "The ZITADEL sign-in does not belong to this approval.")
		return
	}
	if claims.AuthTime == 0 || time.Unix(claims.AuthTime, 0).Before(c.StartedAt.Add(-time.Minute)) {
		d.failed(w, http.StatusBadRequest, "ZITADEL did not report a fresh sign-in for this approval.")
		return
	}
	if !issuedToClient(claims.Aud, claims.AZP, d.opts.ClientID) {
		d.failed(w, http.StatusBadRequest, "The ZITADEL ID token was not issued to the release approval page.")
		return
	}
	display := claims.PreferredUsername
	if display == "" {
		display = idt.Subject
	}
	stored := basketIdentity{Provider: d.opts.ProviderName, Issuer: idt.Issuer, Subject: idt.Subject, Display: display}
	id := stored.identity()
	user, err := auth.UserForSignIn(r.Context(), id, d.opts.Principals, d.opts.Authz)
	if err != nil || !d.isDecider(user) {
		h.auditCloudflareApplyPage(r, user, id, c.ApprovalRef, "denied", "not a decider")
		d.failed(w, http.StatusNotFound, cloudflareApplyNotFoundMsg)
		return
	}
	amr := workitems.NormalizeAMR(claims.AMR)
	if !slices.ContainsFunc(d.opts.RequiredAMR, func(m string) bool { return slices.Contains(amr, m) }) {
		got := strings.Join(amr, ", ")
		if got == "" {
			got = "none"
		}
		h.auditCloudflareApplyPage(r, user, id, c.ApprovalRef, "denied", "amr without a required method: "+got)
		d.failed(w, http.StatusForbidden, "This sign-in did not report a second factor. ZITADEL reported amr: "+got+
			"; required: one of "+strings.Join(d.opts.RequiredAMR, ", ")+".")
		return
	}
	shown, refusal := h.readCloudflareApplyApproval(r, d, user, c.ApprovalRef)
	if refusal != nil {
		h.auditCloudflareApplyPage(r, user, id, c.ApprovalRef, "denied", refusal.audit)
		d.failed(w, refusal.status, refusal.msg)
		return
	}
	if !shown.decidable(d.now()) {
		d.renderPage(w, http.StatusOK, "This allowlist grant is "+basketStateWord(shown.approval.State),
			append(shown.lines(display), "There is nothing to decide here."), releasePageData{Links: shown.links()})
		return
	}
	evidence := workitems.ReleaseEvidence{Schema: workitems.ReleaseEvidenceSchema, ArgsDigest: shown.approval.ArgsDigest,
		Issuer: idt.Issuer, Subject: idt.Subject, ClientID: d.opts.ClientID, AuthTime: claims.AuthTime, AMR: amr}
	if err := evidence.Validate(); err != nil {
		h.auditCloudflareApplyPage(r, user, id, c.ApprovalRef, "denied", "evidence incomplete")
		d.failed(w, http.StatusBadRequest, "The ZITADEL sign-in is missing what this decision records.")
		return
	}
	left := d.remaining(c.StartedAt)
	challenge, err1 := randomLinkToken()
	csrf, err2 := randomLinkToken()
	if err := errors.Join(err1, err2); err != nil {
		d.failed(w, http.StatusInternalServerError, "Internal error.")
		return
	}
	if left <= 0 {
		d.failed(w, http.StatusBadRequest, "This approval page expired while ZITADEL was being verified.")
		return
	}
	entry := releaseDecideEntry{ApprovalRef: c.ApprovalRef, StartedAt: c.StartedAt, Identity: stored, Evidence: evidence, Shown: shown.binding()}
	if err := d.put(r.Context(), cloudflareApplyKindDecide, basketDecideKey(challenge, csrf, browser), entry, left); err != nil {
		d.storeDown(w, err)
		return
	}
	d.renderPage(w, http.StatusOK, "Approve or reject this allowlist change", append(shown.lines(display),
		"Approving is your decision that exactly these tools change on the portal allowlist, and that cloudflare-apply.yml may be dispatched for "+shown.grant.Root+" with allow_destroy false once gitops main carries this content. The apply job still waits for the cloudflare-apply environment reviewer. Rejecting records a no."),
		releasePageData{Links: shown.links(), Decide: &struct{ Action, Challenge, CSRF string }{Action: cloudflareApplyConfirmPath, Challenge: challenge, CSRF: csrf}})
}

func (h *Handlers) handleCloudflareApplyApprovalConfirm(w http.ResponseWriter, r *http.Request) {
	d, ok := h.cloudflareApplyPageDecider(w)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		d.failed(w, http.StatusBadRequest, "The request could not be read.")
		return
	}
	decision := r.PostForm.Get("decision")
	if decision != "approve" && decision != "reject" {
		d.failed(w, http.StatusBadRequest, "Choose Approve or Reject.")
		return
	}
	challenge, csrf, browser := r.PostForm.Get("challenge"), r.PostForm.Get("csrf"), cloudflareApplyBrowser(r)
	if challenge == "" || csrf == "" || browser == "" {
		d.failed(w, http.StatusBadRequest, releaseUnknownConfirm)
		return
	}
	var c releaseDecideEntry
	found, err := d.take(r.Context(), cloudflareApplyKindDecide, basketDecideKey(challenge, csrf, browser), &c)
	if err != nil {
		d.storeDown(w, err)
		return
	}
	if !found || d.remaining(c.StartedAt) <= 0 {
		d.failed(w, http.StatusBadRequest, releaseUnknownConfirm)
		return
	}
	setCloudflareApplyCookie(w, "", -1)
	id := c.Identity.identity()
	user, err := auth.UserForSignIn(r.Context(), id, d.opts.Principals, d.opts.Authz)
	if err != nil {
		h.auditCloudflareApplyPage(r, nil, id, c.ApprovalRef, "denied", "sign-in refused")
		d.failed(w, http.StatusNotFound, cloudflareApplyNotFoundMsg)
		return
	}
	shown, refusal := h.readCloudflareApplyApproval(r, d, user, c.ApprovalRef)
	if refusal != nil {
		h.auditCloudflareApplyPage(r, user, id, c.ApprovalRef, "denied", refusal.audit)
		d.failed(w, refusal.status, refusal.msg)
		return
	}
	if shown.binding() != c.Shown {
		h.auditCloudflareApplyPage(r, user, id, c.ApprovalRef, "denied", "approval changed since it was shown")
		d.failed(w, http.StatusConflict, "The allowlist change or its approval changed after you were shown it; nothing was decided.")
		return
	}
	if !shown.decidable(d.now()) {
		h.auditCloudflareApplyPage(r, user, id, c.ApprovalRef, "denied", "not decidable")
		d.failed(w, http.StatusConflict, "This approval is already "+basketStateWord(shown.approval.State)+" or has expired; nothing was decided.")
		return
	}
	if decision == "approve" {
		if status, err := h.approvalPolicies().Admit(shown.approval.PolicyRuleID, shown.approval.PolicyVersion, h.opts.RequireRegisteredPolicy); err != nil {
			h.auditCloudflareApplyPage(r, user, id, c.ApprovalRef, "denied", "policy "+status)
			d.failed(w, http.StatusConflict, "The policy this approval was asked under is not current; nothing was decided. Ask for a new approval.")
			return
		}
	}
	decided, err := h.opts.WorkItems.DecideCloudflareApplyApproval(r.Context(), workitems.ReleaseDecisionInput{
		ID: c.ApprovalRef, DecidedBy: principalOf(user), DecidedByPrincipalID: user.PrincipalID(),
		Approve: decision == "approve", Evidence: c.Evidence,
	})
	if err != nil {
		code := actionApprovalRefusalCode(err)
		if code == "" {
			slog.Error("cloudflare apply approval: decide failed", "approval", c.ApprovalRef, "error", err)
			code = "decide_failed"
		}
		h.auditCloudflareApplyPage(r, user, id, c.ApprovalRef, "failed", decision+": "+code)
		d.failed(w, http.StatusConflict, "The "+decision+" was refused ("+code+"); nothing was decided.")
		return
	}
	h.auditActionApproval(r, user, "action_approval.decision", decided, operations.RiskHigh,
		map[string]string{"surface": cloudflareApplyPageAuditOp, "amr": strings.Join(c.Evidence.AMR, ",")})
	h.auditCloudflareApplyPage(r, user, id, c.ApprovalRef, "succeeded", decision)
	shown.approval = decided
	title, outcome := "Allowlist change approved", ""
	if decision == "reject" {
		title = "Allowlist change rejected"
		outcome = "Your rejection is recorded. cloudflare-apply.yml will not be dispatched for it. A new change needs a new request and a new approval."
	} else {
		spent := h.spendCloudflareApply(r.Context(), r, user, decided.ID, decided.RequestedBy)
		switch spent.Status {
		case "dispatched":
			shown.approval.State = workitems.ApprovalExecuted
			outcome = "Your approval is recorded and " + portalServerAuthWorkflow + " was dispatched for " + portalServerAuthRoot +
				" with allow_destroy false. Nothing has been written to Cloudflare yet: the apply job waits for a required reviewer on the cloudflare-apply environment. " +
				"That reviewer should confirm the run's commit still carries allowlist sha256 " + shown.grant.ContentSHA256 +
				", because the workflow only runs on main and main can move while the job waits. Run list: " + spent.RunsURL
		case "refused":
			outcome = "Your approval is recorded. The workflow was not dispatched: " + spent.Message
		default:
			outcome = "Your approval is recorded. " + spent.Message
		}
	}
	d.renderPage(w, http.StatusOK, title, append(shown.lines(id.Display), outcome), releasePageData{Links: shown.links()})
}

func (h *Handlers) auditCloudflareApplyPage(r *http.Request, user *auth.User, id auth.Identity, approvalRef, status, msg string) {
	actor := id.Provider + ":" + id.Subject
	if user != nil {
		actor = user.ID
	}
	h.logAudit(r, audit.Entry{
		UserID: actor, Operation: cloudflareApplyPageAuditOp,
		Parameters: map[string]string{"approval_ref": approvalRef, "provider": id.Provider, "subject": id.Subject},
		Status:     status, RiskLevel: string(operations.RiskHigh), Message: msg,
	})
}
