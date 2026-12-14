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
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-chi/chi/v5"
	"golang.org/x/oauth2"

	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/operations"
	"github.com/mctlhq/mctl-api/internal/proposalcontent"
	"github.com/mctlhq/mctl-api/internal/proposalreview"
	"github.com/mctlhq/mctl-api/internal/workitems"
)

// DevLoop decide page (mctl-api#964). A DevLoop notification carries a link
// to /devloop/decide/{workflow_id} with the binding the person is shown
// (approval_ref, context_digest, content_digest). A surface that shows the
// proposal itself, and knows no grant, links with the content digest alone
// (xd): the page then takes the newest grant, only if it approves exactly
// that content. The link carries no secret and grants nothing: the page asks the person to sign in to ZITADEL
// in this browser, fresh (prompt=login, max_age=0), and only a human admin
// so proven may approve or reject. The approve and the reject go through
// the same handlers as the API routes, as that person, so every gate of
// mctl-api#571 and #869 (human admin, binding, decision context, audit)
// still decides. Neither the notifying bot nor the page attests anything.
//
// The sign-in must also report a second factor: the ID token's amr must
// contain "mfa", the release approval page's default rule
// (release_approval_page.go). A refusal names the amr ZITADEL did report,
// and the amr of an accepted sign-in is recorded in the page's audit entry
// for the decision.
//
// State is this process's memory, like identity linking: mctl-api runs one
// replica, and a restart only means "open the link again".

// DevLoopDecideOptions configures the decide page. All fields are needed;
// with any missing the page answers 503.
type DevLoopDecideOptions struct {
	// ProviderName and Issuer are those of the federation entry the
	// signed-in identity is resolved as (MCTL_OIDC_PROVIDERS), so the
	// person is the same principal their ZITADEL bearer would be.
	ProviderName string
	Issuer       string
	// ClientID and ClientSecret are the decide page's own ZITADEL web
	// client. Only its ID token is read, never an access token.
	ClientID     string
	ClientSecret string
	// BaseURL is mctl-api's public URL; the callback hangs off it.
	BaseURL string
	// Principals and Authz are the middleware's: the person is resolved
	// and authorized exactly as a bearer of theirs would be.
	Principals auth.PrincipalResolver
	Authz      *auth.PrincipalAuthz

	// clock replaces time.Now in tests.
	clock func() time.Time
}

func (o *DevLoopDecideOptions) enabled() bool {
	return o != nil && o.ProviderName != "" && o.Issuer != "" && o.ClientID != "" &&
		o.ClientSecret != "" && o.BaseURL != "" && o.Principals != nil && o.Authz != nil
}

const (
	decideCookieName    = "__Host-mctl_devloop_decide"
	decidePathPrefix    = "/devloop/decide/"
	decideStartPath     = "/devloop/decide/start"
	decideCallbackPath  = "/devloop/decide/callback"
	decideConfirmPath   = "/devloop/decide/confirm"
	decideChallengeTTL  = 10 * time.Minute
	decideMaxChallenges = 1000
	decideMaxPerIP      = 3
	decideReasonApprove = "approved on the DevLoop decide page"
	decideReasonReject  = "rejected on the DevLoop decide page"
	decideAuditOp       = "dev-loop-decide-page"
)

// decidePageKey marks the context of the decide page's in-process approve
// call. Only handleDevLoopDecideConfirm sets it, after a fresh second-factor
// sign-in; a request from the network cannot, because a context value is
// never read from the wire. ApproveDevLoopWorkflow decides a DevLoop
// approval only under it, unless the bearer break-glass is on.
type decidePageKey struct{}

func withDecidePage(ctx context.Context) context.Context {
	return context.WithValue(ctx, decidePageKey{}, true)
}

func fromDecidePage(ctx context.Context) bool {
	v, _ := ctx.Value(decidePageKey{}).(bool)
	return v
}

// decideRequiredAMR: the decide page's ID token must name one of these
// methods in amr. A password alone does not decide a DevLoop.
var decideRequiredAMR = []string{"mfa"}

// decideWorkflowRe is a DevLoop workflow id, as the start handler forms it.
var decideWorkflowRe = regexp.MustCompile(`^dev-loop-[A-Za-z0-9_.-]{1,200}$`)

// The decide link's binding has exact shapes, unlike the bearer approve
// route's looser missingFields check: an aar_ id is the prefix and a uuid's
// 32 lowercase hex digits (workitems.ActionApprovalIDPrefix + uuid without
// dashes); the context digest is governance.ContextDigest's
// "sha256:<64 lowercase hex>"; and the content digest is the grant's
// artifact_hash, which a DevLoop grant must hold in that same form to be
// spent at all (contentDigestRE). A link cut short, say by a terminal
// wrapping it, then fails here as malformed, before any sign-in, instead of
// after the second factor as "the proposal changed".
var (
	decideGrantRe  = regexp.MustCompile(`^aar_[0-9a-f]{32}$`)
	decideDigestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

type decidePhase int

const (
	decideStarted decidePhase = iota
	decideSignedIn
	decideUsed
)

type decideChallenge struct {
	id          string
	browserHash [32]byte
	expiresAt   time.Time
	startedAt   time.Time
	phase       decidePhase
	clientIP    string

	workflowID string
	bind       decisionBinding

	state    string
	nonce    string
	verifier string

	identity     auth.Identity
	amr          []string
	csrfHash     [32]byte
	reviewState  string
	reviewJobID  string
	sourceTarget string
}

type devLoopDecider struct {
	opts *DevLoopDecideOptions

	mu      sync.Mutex
	byID    map[string]*decideChallenge
	byState map[string]*decideChallenge

	lazyOIDCProvider
	now func() time.Time
}

func newDevLoopDecider(opts *DevLoopDecideOptions) *devLoopDecider {
	now := time.Now
	if opts.clock != nil {
		now = opts.clock
	}
	return &devLoopDecider{
		opts:             opts,
		lazyOIDCProvider: lazyOIDCProvider{issuer: opts.Issuer},
		byID:             map[string]*decideChallenge{},
		byState:          map[string]*decideChallenge{},
		now:              now,
	}
}

func (d *devLoopDecider) sweepLocked(now time.Time) {
	for id, c := range d.byID {
		if now.After(c.expiresAt) {
			d.dropLocked(id, c)
		}
	}
	for k, c := range d.byState {
		if d.byID[c.id] != c || now.After(c.expiresAt) {
			delete(d.byState, k)
		}
	}
}

func (d *devLoopDecider) liveLocked(c *decideChallenge, phase decidePhase, now time.Time) bool {
	return d.byID[c.id] == c && c.phase == phase && !now.After(c.expiresAt)
}

func (d *devLoopDecider) dropLocked(id string, c *decideChallenge) {
	delete(d.byID, id)
	delete(d.byState, c.state)
}

func (d *devLoopDecider) abandon(c *decideChallenge) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.byID[c.id] == c {
		d.dropLocked(c.id, c)
	}
}

// capSourceLocked makes room for one more challenge from ip by dropping its
// oldest one still waiting for ZITADEL, and reports false when ip's
// challenges are all signed in.
func (d *devLoopDecider) capSourceLocked(ip string) bool {
	for {
		mine := 0
		var oldest *decideChallenge
		for _, c := range d.byID {
			if c.clientIP != ip {
				continue
			}
			mine++
			if c.phase == decideStarted && (oldest == nil || c.startedAt.Before(oldest.startedAt)) {
				oldest = c
			}
		}
		if mine < decideMaxPerIP {
			return true
		}
		if oldest == nil {
			return false
		}
		d.dropLocked(oldest.id, oldest)
	}
}

func (d *devLoopDecider) oauthConfig(p *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     d.opts.ClientID,
		ClientSecret: d.opts.ClientSecret,
		Endpoint:     p.Endpoint(),
		RedirectURL:  d.opts.BaseURL + decideCallbackPath,
		Scopes:       []string{oidc.ScopeOpenID, "profile"},
	}
}

func decideBrowserMatches(r *http.Request, c *decideChallenge) bool {
	ck, err := r.Cookie(decideCookieName)
	if err != nil || ck.Value == "" {
		return false
	}
	sum := sha256.Sum256([]byte(ck.Value))
	return subtle.ConstantTimeCompare(sum[:], c.browserHash[:]) == 1
}

func setDecideCookie(w http.ResponseWriter, value string, maxAge int) {
	// SameSite=Lax: sent on the top-level redirect back from ZITADEL and on
	// the same-site confirm POST, never on a cross-site POST.
	http.SetCookie(w, &http.Cookie{
		Name: decideCookieName, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
}

// decideBindingFrom reads and checks the workflow id and the binding a
// link or a form names: all of grant, cd and xd, or xd alone. False
// otherwise, and when any value is malformed.
func decideBindingFrom(workflowID string, v url.Values) (decisionBinding, bool) {
	if grant := v.Get("private_grant"); grant != "" {
		return decisionBinding{ApprovalRef: grant}, decideWorkflowRe.MatchString(workflowID) && decideGrantRe.MatchString(grant) && v.Get("cd") == "" && v.Get("xd") == "" && v.Get("grant") == ""
	}
	b := decisionBinding{ApprovalRef: v.Get("grant"), ContextDigest: v.Get("cd"), ContentDigest: v.Get("xd")}
	if b.ApprovalRef == "" && b.ContextDigest == "" {
		return b, decideWorkflowRe.MatchString(workflowID) && decideDigestRe.MatchString(b.ContentDigest)
	}
	return b, decideWorkflowRe.MatchString(workflowID) && len(b.missingFields()) == 0 &&
		decideGrantRe.MatchString(b.ApprovalRef) &&
		decideDigestRe.MatchString(b.ContextDigest) && decideDigestRe.MatchString(b.ContentDigest)
}

// decideURL is the link to this page for a DevLoop and the binding of its
// pending grant, as a notification carries it. False when the page is off or
// the binding would not make a well-formed link: no link is better than one
// the page answers "malformed".
func (h *Handlers) decideURL(workflowID string, b decisionBinding) (string, bool) {
	d := h.devLoopDecide
	if d == nil || !d.opts.enabled() {
		return "", false
	}
	v := url.Values{"grant": {b.ApprovalRef}, "cd": {b.ContextDigest}, "xd": {b.ContentDigest}}
	if _, ok := decideBindingFrom(workflowID, v); !ok {
		return "", false
	}
	return d.opts.BaseURL + decidePathPrefix + url.PathEscape(workflowID) + "?" + v.Encode(), true
}

var decidePage = shellPage("devloop-decide", `{{if .SignIn}}<form class="actions" method="post" action="{{.SignIn.Action}}">
<input type="hidden" name="workflow_id" value="{{.SignIn.WorkflowID}}">
{{if and .SignIn.Grant (not .SignIn.CD)}}<input type="hidden" name="private_grant" value="{{.SignIn.Grant}}">{{else}}
<input type="hidden" name="grant" value="{{.SignIn.Grant}}">
<input type="hidden" name="cd" value="{{.SignIn.CD}}">
<input type="hidden" name="xd" value="{{.SignIn.XD}}">{{end}}
<button type="submit">Sign in to ZITADEL to decide</button></form>{{end}}
{{range .Private}}<section><h2>{{.Name}}</h2><pre><code>{{.Text}}</code></pre>
<details><summary>Exact text with escaped line endings and Unicode</summary><pre><code>{{.Escaped}}</code></pre></details></section>{{end}}
{{with .Review}}<section aria-label="Advisory proposal review">
<h2>{{.Title}}</h2>
<p>{{.Reason}}</p>
<p>Advisory. It does not change Approve or Reject. Claims about repository code were not verified.</p>
{{if .Review}}{{if not .Current}}<p>Review shown below is not current.</p>{{end}}{{template "proposal-review-result" .Review}}{{end}}
{{with .Previous}}<h3>Previous review (not current)</h3>{{template "proposal-review-result" .}}{{end}}
</section>{{end}}
{{if .Decide}}<form class="actions" method="post" action="{{.Decide.Action}}">
<input type="hidden" name="challenge" value="{{.Decide.Challenge}}">
<input type="hidden" name="csrf" value="{{.Decide.CSRF}}">
<button type="submit" name="decision" value="approve">Approve</button>
<button type="submit" name="decision" value="reject" class="secondary">Reject</button></form>{{end}}`, `
{{define "proposal-review-result"}}<p>{{.Digest}} · {{.Model}} · {{.ReviewedAt}}</p>
{{if .Criteria}}<ul>{{range .Criteria}}<li><bdi>{{.Heading}}: {{range .Segments}}{{if .Marker}}<mark>{{.Text}}</mark>{{else}}{{.Text}}{{end}}{{end}}</bdi></li>{{end}}</ul>{{end}}
{{if .Findings}}<ul>{{range .Findings}}<li><bdi>{{.Heading}}: {{range .Segments}}{{if .Marker}}<mark>{{.Text}}</mark>{{else}}{{.Text}}{{end}}{{end}}</bdi></li>{{end}}</ul>{{end}}
{{end}}`)

// Escape untrusted formatting characters (including bidi overrides) in
// the primary preview. Preserve printable Unicode and real line boundaries.
// Literal backslashes are quoted so typed escape sequences stay distinct.
func sourcePreview(data []byte) string {
	var preview strings.Builder
	for line := range strings.SplitAfterSeq(string(data), "\n") {
		text, lf := strings.CutSuffix(line, "\n")
		quoted := strconv.Quote(text)
		preview.WriteString(quoted[1 : len(quoted)-1])
		if lf {
			preview.WriteByte('\n')
		}
	}
	return preview.String()
}

type sourceDocument struct{ Name, Text, Escaped string }
type decidePageData struct {
	Private []sourceDocument
	Review  *decideReviewPanel
	Expiry  time.Time
	SignIn  *struct{ Action, WorkflowID, Grant, CD, XD string }
	Decide  *struct{ Action, Challenge, CSRF string }
}

func (d *devLoopDecider) renderPage(w http.ResponseWriter, status int, title string, lines []string, p decidePageData) {
	// form-action names the issuer too: the sign-in POST answers with a
	// redirect to ZITADEL, and form-action governs that redirect.
	formAction := "'self'"
	if d != nil {
		if u, err := url.Parse(d.opts.Issuer); err == nil && u.Scheme == "https" && u.Host != "" {
			formAction += " https://" + u.Host
		}
	}
	renderShellPage(w, status, "default-src 'none'; style-src 'unsafe-inline'; form-action "+formAction+"; frame-ancestors 'none'",
		decidePage, shellData{Title: title, Lines: lines, Expiry: p.Expiry, Page: p})
}

func (d *devLoopDecider) failed(w http.ResponseWriter, status int, msg string) {
	d.renderPage(w, status, "Could not decide", []string{msg, "Open the link from the notification again to start over."}, decidePageData{})
}

func (h *Handlers) decider(w http.ResponseWriter) (*devLoopDecider, bool) {
	d := h.devLoopDecide
	if d == nil || !d.opts.enabled() {
		var none *devLoopDecider
		none.failed(w, http.StatusServiceUnavailable, "The DevLoop decide page is not configured on this server.")
		return nil, false
	}
	return d, true
}

// handleDevLoopDecidePage: GET /devloop/decide/{workflow_id}. It shows what
// the link names and changes nothing: the sign-in starts on a POST, so a
// link preview or a prefetch creates no state.
func (h *Handlers) handleDevLoopDecidePage(w http.ResponseWriter, r *http.Request) {
	d, ok := h.decider(w)
	if !ok {
		return
	}
	workflowID := chi.URLParam(r, "workflow_id")
	b, ok := decideBindingFrom(workflowID, r.URL.Query())
	if !ok {
		d.failed(w, http.StatusBadRequest, "This decide link is incomplete or malformed.")
		return
	}
	named := "Approval: " + b.ApprovalRef
	if b.ApprovalRef == "" {
		named = "Content: " + b.ContentDigest
	}
	d.renderPage(w, http.StatusOK, "Decide a DevLoop proposal", []string{
		"DevLoop: " + workflowID,
		named,
		"Sign in to ZITADEL as yourself to see the proposal's decision context and approve or reject it. Only a platform admin can decide.",
		"On the ZITADEL page, enter your ZITADEL login name, not your e-mail address or your GitHub login.",
	}, decidePageData{SignIn: &struct{ Action, WorkflowID, Grant, CD, XD string }{
		Action: decideStartPath, WorkflowID: workflowID, Grant: b.ApprovalRef, CD: b.ContextDigest, XD: b.ContentDigest,
	}})
}

// handleDevLoopDecideStart: POST /devloop/decide/start.
func (h *Handlers) handleDevLoopDecideStart(w http.ResponseWriter, r *http.Request) {
	d, ok := h.decider(w)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		d.failed(w, http.StatusBadRequest, "The request could not be read.")
		return
	}
	workflowID := r.PostForm.Get("workflow_id")
	b, ok := decideBindingFrom(workflowID, r.PostForm)
	if !ok {
		d.failed(w, http.StatusBadRequest, "This decide link is incomplete or malformed.")
		return
	}
	prov, err := d.oidcProvider(r.Context())
	if err != nil {
		slog.Warn("devloop decide: ZITADEL discovery failed", "issuer", d.opts.Issuer, "error", err)
		d.failed(w, http.StatusBadGateway, "ZITADEL is not reachable right now.")
		return
	}
	browser, err1 := randomLinkToken()
	id, err2 := randomLinkToken()
	state, err3 := randomLinkToken()
	nonce, err4 := randomLinkToken()
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		d.failed(w, http.StatusInternalServerError, "Internal error.")
		return
	}
	now := d.now()
	ip, _ := keyByTrustedIP(r)
	c := &decideChallenge{
		id: id, browserHash: sha256.Sum256([]byte(browser)), expiresAt: now.Add(decideChallengeTTL),
		startedAt: now, clientIP: ip, workflowID: workflowID, bind: b,
		state: state, nonce: nonce, verifier: oauth2.GenerateVerifier(),
	}
	d.mu.Lock()
	d.sweepLocked(now)
	if !d.capSourceLocked(ip) {
		d.mu.Unlock()
		d.failed(w, http.StatusTooManyRequests, "Too many decisions in progress from your network; finish one or try again in a few minutes.")
		return
	}
	if len(d.byID) >= decideMaxChallenges {
		d.mu.Unlock()
		d.failed(w, http.StatusServiceUnavailable, "Too many decisions in progress; try again in a few minutes.")
		return
	}
	d.byID[c.id] = c
	d.byState[c.state] = c
	d.mu.Unlock()

	setDecideCookie(w, browser, int(decideChallengeTTL.Seconds()))
	// prompt=login: the person signs in now, in this browser, not through
	// an older ZITADEL session. max_age=0 makes auth_time a REQUIRED claim
	// (OIDC Core 3.1.2.1), which the callback checks.
	authURL := d.oauthConfig(prov).AuthCodeURL(state, oauth2.S256ChallengeOption(c.verifier), oidc.Nonce(nonce),
		oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"))
	http.Redirect(w, r, authURL, http.StatusSeeOther)
}

// signedInAdmin resolves the identity a sign-in proved, as the middleware
// would resolve a bearer of it, and requires a human admin acting directly.
func (d *devLoopDecider) signedInAdmin(ctx context.Context, id auth.Identity) (*auth.User, error) {
	u, err := auth.UserForSignIn(ctx, id, d.opts.Principals, d.opts.Authz)
	if err != nil {
		return nil, err
	}
	if !isHumanAdmin(u) {
		return u, errDecideNotAdmin
	}
	return u, nil
}

var errDecideNotAdmin = errors.New("not a platform admin")

// handleDevLoopDecideCallback: GET /devloop/decide/callback.
func (h *Handlers) handleDevLoopDecideCallback(w http.ResponseWriter, r *http.Request) {
	d, ok := h.decider(w)
	if !ok {
		return
	}
	q := r.URL.Query()
	d.mu.Lock()
	now := d.now()
	d.sweepLocked(now)
	c, ok := d.byState[q.Get("state")]
	valid := ok && d.liveLocked(c, decideStarted, now) && decideBrowserMatches(r, c)
	if valid {
		delete(d.byState, c.state)
	}
	d.mu.Unlock()
	if !valid {
		d.failed(w, http.StatusBadRequest, "This sign-in is unknown, expired, started in another browser, or replaced by a newer decision started in this browser.")
		return
	}
	advanced := false
	defer func() {
		if !advanced {
			d.abandon(c)
		}
	}()
	if e := q.Get("error"); e != "" {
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
	tok, err := d.oauthConfig(prov).Exchange(r.Context(), code, oauth2.VerifierOption(c.verifier))
	if err != nil {
		slog.Warn("devloop decide: ZITADEL code exchange failed", "error", err)
		d.failed(w, http.StatusBadGateway, "Could not complete the ZITADEL sign-in.")
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	idt, err := prov.Verifier(&oidc.Config{ClientID: d.opts.ClientID}).Verify(r.Context(), raw)
	if err != nil {
		slog.Warn("devloop decide: ZITADEL ID token refused", "error", err)
		d.failed(w, http.StatusBadRequest, "The ZITADEL ID token was not valid.")
		return
	}
	// The release approval page's claims: aud and azp are read so the token
	// can be held to this page's client, not merely to an aud containing it.
	var claims releaseClaims
	if err := idt.Claims(&claims); err != nil || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(c.nonce)) != 1 {
		d.failed(w, http.StatusBadRequest, "The ZITADEL sign-in does not belong to this decision.")
		return
	}
	if claims.AuthTime == 0 || time.Unix(claims.AuthTime, 0).Before(c.startedAt.Add(-time.Minute)) {
		d.failed(w, http.StatusBadRequest, "ZITADEL did not report a fresh sign-in for this decision.")
		return
	}
	display := claims.PreferredUsername
	if display == "" {
		display = idt.Subject
	}
	id := auth.Identity{Provider: d.opts.ProviderName, Issuer: idt.Issuer, Subject: idt.Subject, Display: display, Kind: auth.KindHuman}
	// go-oidc only checks that aud contains this client. ZITADEL puts the
	// project's other client ids into aud too, so a token minted for another
	// application of the project (an MCP client, say) can carry this
	// client's id in aud. azp names the client it was issued to: required
	// with more than one audience, and when present it must be this page
	// (OIDC Core 3.1.3.7; release_approval_page.go, mctl-api#1022).
	if !issuedToClient(claims.Aud, claims.AZP, d.opts.ClientID) {
		azp := claims.AZP
		if azp == "" {
			azp = "none"
		}
		h.auditDecidePage(r, nil, id, c, "denied", "ID token not issued to the decide page client (azp: "+azp+")")
		d.failed(w, http.StatusBadRequest, "The ZITADEL ID token was not issued to the DevLoop decide page.")
		return
	}
	user, err := d.signedInAdmin(r.Context(), id)
	if err != nil {
		h.auditDecidePage(r, user, id, c, "denied", err.Error())
		d.failed(w, http.StatusForbidden, "You signed in as "+display+", who may not decide a DevLoop: only a platform admin can.")
		return
	}
	amr := workitems.NormalizeAMR(claims.AMR)
	if !slices.ContainsFunc(decideRequiredAMR, func(m string) bool { return slices.Contains(amr, m) }) {
		got := strings.Join(amr, ", ")
		if got == "" {
			got = "none"
		}
		h.auditDecidePage(r, user, id, c, "denied", "amr without a required method: "+got)
		d.failed(w, http.StatusForbidden, "This sign-in did not report a second factor. ZITADEL reported amr: "+got+
			"; required: one of "+strings.Join(decideRequiredAMR, ", ")+".")
		return
	}

	// What the person is about to decide, read as them: the grant the link
	// names must still be this DevLoop's newest, with the same context and
	// content, or the page offers no decision at all.
	status, body := h.callAs(r, user, http.MethodGet, "workflow_id", c.workflowID, nil, h.GetDevLoopApproval)
	if status != http.StatusOK {
		d.failed(w, status, "The DevLoop's approval could not be read: "+errorText(body)+".")
		return
	}
	var got struct {
		Approval struct {
			ID    string `json:"id"`
			State string `json:"state"`
		} `json:"approval"`
		Context struct {
			Target       string    `json:"target"`
			RiskLevel    string    `json:"risk_level"`
			SideEffect   string    `json:"side_effect"`
			ArtifactHash string    `json:"artifact_hash"`
			ExpiresAt    time.Time `json:"expires_at"`
			Digest       string    `json:"context_digest"`
		} `json:"decision_context"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		d.failed(w, http.StatusBadGateway, "The DevLoop's approval could not be read.")
		return
	}
	// A content-only link takes the newest grant's own reference and context,
	// and from here on is bound exactly like a notification's link.
	bind := c.bind
	private := workitems.IsSourceTarget(got.Context.Target)
	if bind.ApprovalRef != "" && bind.ContextDigest == "" {
		if !private {
			d.failed(w, http.StatusConflict, "No matching private proposal.")
			return
		}
		bind.ContextDigest, bind.ContentDigest = got.Context.Digest, got.Context.ArtifactHash
	}
	if bind.ApprovalRef == "" {
		bind.ApprovalRef, bind.ContextDigest = got.Approval.ID, got.Context.Digest
	}
	if got.Approval.ID != bind.ApprovalRef || got.Context.Digest != bind.ContextDigest || got.Context.ArtifactHash != bind.ContentDigest {
		h.auditDecidePage(r, user, id, c, "denied", "binding no longer matches the newest grant")
		d.failed(w, http.StatusConflict, "This proposal changed since the link was made: reload the proposal, or open the newest notification for this DevLoop.")
		return
	}
	if len(bind.missingFields()) != 0 {
		d.failed(w, http.StatusConflict, "This DevLoop's approval has no complete decision context; nothing can be decided here.")
		return
	}
	if got.Approval.State != workitems.ApprovalPending {
		d.failed(w, http.StatusConflict, "This approval is already "+got.Approval.State+"; there is nothing left to decide.")
		return
	}
	csrf, err := randomLinkToken()
	if err != nil {
		d.failed(w, http.StatusInternalServerError, "Internal error.")
		return
	}
	var panel *proposalreview.Panel
	var documents []sourceDocument
	message := "Approving lets this DevLoop implement its proposal. Rejecting denies the approval; the DevLoop does not proceed."
	if private {
		a, spec, err := h.sourceReviewer(r.Context(), user, bind.ApprovalRef)
		if err != nil || a.Target != got.Context.Target {
			d.failed(w, http.StatusForbidden, "Private review unavailable.")
			return
		}
		version, err := h.opts.WorkItems.ProposalForDecision(h.sourceReviewContext(r.Context(), spec), a.ID, c.workflowID, a.Target, user.PrincipalID(), spec)
		if err != nil || version.Digest != bind.ContentDigest {
			d.failed(w, http.StatusConflict, "Private proposal unavailable or changed.")
			return
		}
		for _, name := range proposalcontent.Names() {
			if data, ok := version.Files[name]; ok {
				documents = append(documents, sourceDocument{name, sourcePreview(data), strconv.QuoteToASCII(string(data))})
			}
		}
		message = "This records a decision on the private version shown below. No implementation is dispatched."
	} else {
		panel = h.opts.ProposalReview.Panel(r.Context(), c.bind.ApprovalRef, got.Context.Target, c.bind.ContentDigest, c.workflowID)
	}
	d.mu.Lock()
	live := d.liveLocked(c, decideStarted, d.now())
	if live {
		c.bind = bind
		if private {
			c.sourceTarget = got.Context.Target
		}
		c.identity, c.amr, c.csrfHash, c.phase = id, amr, sha256.Sum256([]byte(csrf)), decideSignedIn
		if panel != nil {
			c.reviewState, c.reviewJobID = panel.State, panel.JobID
		}
		advanced = true
	}
	d.mu.Unlock()
	if !live {
		d.failed(w, http.StatusBadRequest, "This decision expired while ZITADEL was being verified.")
		return
	}
	d.renderPage(w, http.StatusOK, "Approve or reject", []string{
		"Signed in as " + display + ".",
		"DevLoop: " + c.workflowID,
		"Approval: " + got.Approval.ID + " (" + got.Approval.State + ")",
		"Target: " + got.Context.Target,
		"Risk: " + got.Context.RiskLevel + ", side effect: " + got.Context.SideEffect,
		"Expires: " + expiryText(got.Context.ExpiresAt, d.now()),
		message,
	}, decidePageData{Private: documents, Expiry: got.Context.ExpiresAt, Review: renderDecideReview(panel),
		Decide: &struct{ Action, Challenge, CSRF string }{Action: decideConfirmPath, Challenge: c.id, CSRF: csrf}})
}

// handleDevLoopDecideConfirm: POST /devloop/decide/confirm.
func (h *Handlers) handleDevLoopDecideConfirm(w http.ResponseWriter, r *http.Request) {
	d, ok := h.decider(w)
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
	sum := sha256.Sum256([]byte(r.PostForm.Get("csrf")))
	d.mu.Lock()
	now := d.now()
	d.sweepLocked(now)
	c, ok := d.byID[r.PostForm.Get("challenge")]
	valid := ok && d.liveLocked(c, decideSignedIn, now) && decideBrowserMatches(r, c) &&
		subtle.ConstantTimeCompare(sum[:], c.csrfHash[:]) == 1
	if valid {
		// Used once, whatever happens next.
		c.phase = decideUsed
		d.dropLocked(c.id, c)
	}
	d.mu.Unlock()
	setDecideCookie(w, "", -1)
	if !valid {
		d.failed(w, http.StatusBadRequest, "This decision is unknown, expired, already used, started in another browser, or replaced by a newer decision started in this browser.")
		return
	}
	// Resolved again: an admin removed, or a principal disabled, since the
	// sign-in no longer decides.
	user, err := d.signedInAdmin(r.Context(), c.identity)
	if err != nil {
		h.auditDecidePage(r, user, c.identity, c, "denied", err.Error())
		d.failed(w, http.StatusForbidden, "You may no longer decide a DevLoop.")
		return
	}
	if c.sourceTarget != "" {
		h.confirmSource(w, r, user, c, decision)
		return
	}
	var status int
	var body []byte
	if decision == "approve" {
		// The one caller that may decide a DevLoop approval by default: the
		// person proved themselves just now, fresh and with a second factor.
		status, body = h.callAs(r.WithContext(withDecidePage(r.Context())), user, http.MethodPost, "workflow_id", c.workflowID,
			map[string]any{"binding": c.bind, "reason": decideReasonApprove}, h.ApproveDevLoopWorkflow)
	} else {
		status, body = h.callAs(r, user, http.MethodPost, "id", c.bind.ApprovalRef,
			map[string]any{"decision": workitems.DecisionDeny, "reason": decideReasonReject}, h.DecideActionApproval)
	}
	if status != http.StatusOK {
		h.auditDecidePage(r, user, c.identity, c, "failed", decision+": "+errorText(body))
		d.failed(w, status, "The "+decision+" was refused: "+errorText(body)+".")
		return
	}
	h.auditDecidePage(r, user, c.identity, c, "succeeded", decision)
	title, line := "Approved", "The DevLoop will implement its proposal."
	if decision == "reject" {
		title, line = "Rejected", "The approval is denied; the DevLoop does not proceed."
	}
	d.renderPage(w, http.StatusOK, title, []string{"DevLoop: " + c.workflowID, "Approval: " + c.bind.ApprovalRef, line}, decidePageData{})
}

// callAs runs handler in-process as user, with one chi URL parameter and an
// optional JSON body, and returns its status and body. It is the same
// handler the API route serves, so every gate in it decides. Only the
// context (with the user) and RemoteAddr carry over, never the original
// headers: none of the handlers called here reads one, and one that starts
// to must get it passed explicitly.
func (h *Handlers) callAs(r *http.Request, user *auth.User, method, param, value string, body any, handler http.HandlerFunc) (int, []byte) {
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			return http.StatusInternalServerError, nil
		}
	}
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add(param, value)
	ctx := context.WithValue(auth.WithUser(r.Context(), user), chi.RouteCtxKey, rctx)
	req, err := http.NewRequestWithContext(ctx, method, "/", &buf)
	if err != nil {
		return http.StatusInternalServerError, nil
	}
	req.RemoteAddr = r.RemoteAddr
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec.Code, rec.Body.Bytes()
}

// errorText is the message of an API error body, or a generic one.
func errorText(body []byte) string {
	var e struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}
	if json.Unmarshal(body, &e) != nil || e.Error == "" {
		return "unexpected response"
	}
	if e.Code != "" {
		return e.Code + ": " + e.Error
	}
	return e.Error
}

// auditDecidePage records what the page itself decided: a refused sign-in,
// a binding that moved, and the outcome of a decision. The approve and the
// deny write their own entries too, as the handlers they are.
func (h *Handlers) auditDecidePage(r *http.Request, user *auth.User, id auth.Identity, c *decideChallenge, status, msg string) {
	actor := id.Display
	if user != nil {
		actor = user.ID
	}
	params := map[string]string{"approval_ref": c.bind.ApprovalRef, "provider": id.Provider, "subject": id.Subject}
	if c.reviewState != "" {
		params["review_mode"], params["review_state"], params["review_job_id"] = "observe", c.reviewState, c.reviewJobID
	}
	if len(c.amr) > 0 {
		params["amr"] = strings.Join(c.amr, ",")
	}
	h.logAudit(r, audit.Entry{
		UserID:       actor,
		Operation:    decideAuditOp,
		WorkflowName: c.workflowID,
		Parameters:   params,
		Status:       status,
		RiskLevel:    string(operations.RiskMedium),
		Message:      msg,
	})
	// The shared audit log line carries no message, so a refusal would show
	// in the pod log without its reason. msg is the page's own reason text
	// or a sign-in refusal; it never holds the nonce, state or a token.
	if status != "succeeded" {
		slog.Info("devloop decide: page outcome", "workflow", c.workflowID, "approval_ref", c.bind.ApprovalRef,
			"status", status, "reason", msg)
	}
}

type decideReviewResult struct {
	Digest, Model, ReviewedAt string
	Criteria, Findings        []collabPageBlock
}
type decideReviewPanel struct {
	Title, Reason    string
	Review, Previous *decideReviewResult
	Current          bool
}

func renderDecideReview(p *proposalreview.Panel) *decideReviewPanel {
	if p == nil {
		return nil
	}
	format := func(j *proposalreview.Job) *decideReviewResult {
		if j == nil {
			return nil
		}
		r := &decideReviewResult{Digest: j.Digest, Model: j.Model}
		if j.ReviewedAt != nil {
			r.ReviewedAt = j.ReviewedAt.UTC().Format(time.RFC3339)
		}
		for _, c := range j.Criteria {
			r.Criteria = append(r.Criteria, collabPageBlock{Heading: c.ID + " (" + c.Status + ")", Segments: collabSegments(c.Reason)})
		}
		for _, f := range j.Findings {
			r.Findings = append(r.Findings, collabPageBlock{Heading: f.Severity, Segments: collabSegments(f.Message)})
		}
		return r
	}
	return &decideReviewPanel{Title: p.Title, Reason: p.Reason, Current: p.Current, Review: format(p.Review), Previous: format(p.Previous)}
}
