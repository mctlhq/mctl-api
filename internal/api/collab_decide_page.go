// Copyright 2026 MCTL Authors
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
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-chi/chi/v5"
	"golang.org/x/oauth2"

	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/auth/flowstore"
	"github.com/mctlhq/mctl-api/internal/collab"
)

// Trusted decide pages of Agent Connect (mctl-api#1238, slice M1d of #1230).
//
// The only surface that confirms an invitation, accepts one or activates a
// grant. It requires a fresh interactive ZITADEL sign-in, which an agent
// cannot perform; no bearer route reaches these store methods. The mechanics
// are those of deploy_approval_page.go. Every link and the redirect URI use
// auth.ConnectBaseURL, never the request's Host. Dark by default: mounted only
// through Options.CollabPages into ConnectRoutes.Pages.

// CollabPagesOptions configures the pages. All fields are needed; with any
// missing the pages are not mounted.
type CollabPagesOptions struct {
	ProviderName string
	Issuer       string
	// ClientID and ClientSecret are a ZITADEL web client whose redirect URIs
	// include auth.ConnectBaseURL + /collab/callback.
	ClientID     string
	ClientSecret string
	Principals   auth.PrincipalResolver
	Authz        *auth.PrincipalAuthz
	Flow         flowstore.Store
	Store        CollabPageStore

	// clock replaces time.Now in tests.
	clock func() time.Time
}

func (o *CollabPagesOptions) enabled() bool {
	return o != nil && o.ProviderName != "" && o.Issuer != "" && o.ClientID != "" && o.ClientSecret != "" &&
		o.Principals != nil && o.Authz != nil && o.Flow != nil && o.Store != nil
}

// CollabPageStore is what the pages need of the store. It is not CollabStore:
// that interface deliberately cannot confirm or accept.
type CollabPageStore interface {
	GetInvitationFor(ctx context.Context, id, signer string) (collab.InvitationDetail, error)
	GetGrantFor(ctx context.Context, id, signer string) (collab.GrantDetail, error)
	ConfirmInvitation(ctx context.Context, id, signer string) (collab.Invitation, error)
	AcceptInvitation(ctx context.Context, id, signer string) (collab.Invitation, error)
	DeclineInvitation(ctx context.Context, id, signer string) (collab.Invitation, error)
	ConfirmGrant(ctx context.Context, id, signer string) (collab.Grant, error)
}

var _ CollabPageStore = (*collab.Store)(nil)

const (
	collabPageCookie           = "__Host-mctl_collab_page"
	collabInvitationPagePrefix = "/collab/invitations/"
	collabGrantPagePrefix      = "/collab/grants/"
	collabStartPath            = "/collab/start"
	collabCallbackPath         = "/collab/callback"
	collabConfirmPath          = "/collab/confirm"
	collabChallengeTTL         = 10 * time.Minute

	collabKindStart  = "collab-page-start"
	collabKindDecide = "collab-page-decide"

	collabNotFoundMessage = "There is nothing with this reference waiting for you."
	collabUnknownSignIn   = "This sign-in is unknown, expired, already used, started in another browser, or replaced by a newer one started in this browser."
	collabUnknownConfirm  = "This page is unknown, expired, already used, or was opened in another browser."

	collabKindInvitation = "invitation"
	collabKindGrant      = "grant"
)

var (
	collabInvIDRe   = regexp.MustCompile(`^cinv_[0-9A-HJKMNP-TV-Z]{26}$`)
	collabGrantIDRe = regexp.MustCompile(`^cgr_[0-9A-HJKMNP-TV-Z]{26}$`)
)

func collabIDValid(kind, id string) bool {
	switch kind {
	case collabKindInvitation:
		return collabInvIDRe.MatchString(id)
	case collabKindGrant:
		return collabGrantIDRe.MatchString(id)
	}
	return false
}

type collabStartEntry struct {
	Kind      string    `json:"kind"`
	ID        string    `json:"id"`
	StartedAt time.Time `json:"started_at"`
	Nonce     string    `json:"nonce"`
	Verifier  string    `json:"verifier"`
}

type collabDecideEntry struct {
	Kind        string         `json:"kind"`
	ID          string         `json:"id"`
	StartedAt   time.Time      `json:"started_at"`
	Identity    basketIdentity `json:"identity"`
	Allowed     []string       `json:"allowed"`
	ShownDigest string         `json:"shown_digest"`
}

type collabDecider struct {
	h    *Handlers
	opts *CollabPagesOptions
	lazyOIDCProvider
	now func() time.Time
}

func newCollabDecider(h *Handlers, opts *CollabPagesOptions) *collabDecider {
	now := time.Now
	if opts.clock != nil {
		now = opts.clock
	}
	return &collabDecider{h: h, opts: opts, lazyOIDCProvider: lazyOIDCProvider{issuer: opts.Issuer}, now: now}
}

func (d *collabDecider) put(ctx context.Context, kind, key string, v any, ttl time.Duration) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return d.opts.Flow.Put(ctx, kind, key, b, ttl)
}

func (d *collabDecider) take(ctx context.Context, kind, key string, v any) (bool, error) {
	b, found, err := d.opts.Flow.Take(ctx, kind, key)
	if err != nil || !found {
		return false, err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return false, fmt.Errorf("collab page: %s entry unreadable: %w", kind, err)
	}
	return true, nil
}

func (d *collabDecider) remaining(startedAt time.Time) time.Duration {
	return startedAt.Add(collabChallengeTTL).Sub(d.now())
}

func (d *collabDecider) oauthConfig(p *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID: d.opts.ClientID, ClientSecret: d.opts.ClientSecret, Endpoint: p.Endpoint(),
		RedirectURL: auth.ConnectBaseURL + collabCallbackPath, Scopes: []string{oidc.ScopeOpenID, "profile"},
	}
}

func collabBrowser(r *http.Request) string {
	ck, err := r.Cookie(collabPageCookie)
	if err != nil {
		return ""
	}
	return ck.Value
}

func setCollabCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: collabPageCookie, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
}

var collabPage = shellPage("collab-decide", `{{if .SignIn}}<form class="actions" method="post" action="{{.SignIn.Action}}">
<input type="hidden" name="kind" value="{{.SignIn.Kind}}">
<input type="hidden" name="id" value="{{.SignIn.ID}}">
<button type="submit">Sign in to review this</button></form>{{end}}
{{if .Decide}}<form class="actions" method="post" action="{{.Decide.Action}}">
<input type="hidden" name="challenge" value="{{.Decide.Challenge}}">
<input type="hidden" name="csrf" value="{{.Decide.CSRF}}">
{{range .Decide.Buttons}}<button type="submit" name="decision" value="{{.Value}}"{{if .Secondary}} class="secondary"{{end}}>{{.Label}}</button>
{{end}}</form>{{end}}`)

type collabButton struct {
	Value, Label string
	Secondary    bool
}

type collabPageData struct {
	SignIn *struct{ Action, Kind, ID string }
	Decide *struct {
		Action, Challenge, CSRF string
		Buttons                 []collabButton
	}
}

func (d *collabDecider) render(w http.ResponseWriter, status int, title string, lines []string, p collabPageData) {
	formAction := "'self'"
	if u, err := url.Parse(d.opts.Issuer); err == nil && u.Scheme == "https" && u.Host != "" {
		formAction += " https://" + u.Host
	}
	renderShellPage(w, status, "default-src 'none'; style-src 'unsafe-inline'; form-action "+formAction+"; frame-ancestors 'none'; base-uri 'none'",
		collabPage, shellData{Title: title, Lines: lines, Page: p})
}

func (d *collabDecider) failed(w http.ResponseWriter, status int, msg string) {
	d.render(w, status, "Cannot decide this", []string{msg, "Open the link again to start over."}, collabPageData{})
}

// collabPageNotFound is the one answer for an unknown id and for every
// signer who is not bound to the record: identical bytes.
func (d *collabDecider) collabPageNotFound(w http.ResponseWriter) {
	d.render(w, http.StatusNotFound, "Nothing to show", []string{collabNotFoundMessage}, collabPageData{})
}

func (d *collabDecider) storeDown(w http.ResponseWriter, err error) {
	slog.Warn("collab page: flow store unavailable", "error", err)
	d.failed(w, http.StatusServiceUnavailable, "The page cannot reach its store right now; nothing was decided. Try again in a few minutes.")
}

// collabPageDecider is the decider, or a 503 answered when the server is not
// in principal authorization mode.
func (h *Handlers) collabPageGuard(d *collabDecider, w http.ResponseWriter) bool {
	if h.opts.TenantAuthzMode != TenantAuthzPrincipal {
		d.failed(w, http.StatusServiceUnavailable, "These pages are not enabled on this server.")
		return false
	}
	return true
}

// collabPageRoutes is the handler mounted into ConnectRoutes.Pages.
func (h *Handlers) collabPageRoutes() http.Handler {
	d := newCollabDecider(h, h.opts.CollabPages)
	r := chi.NewRouter()
	r.Get(collabInvitationPagePrefix+"{id}", func(w http.ResponseWriter, r *http.Request) {
		d.linkPage(w, r, collabKindInvitation)
	})
	r.Get(collabGrantPagePrefix+"{id}", func(w http.ResponseWriter, r *http.Request) {
		d.linkPage(w, r, collabKindGrant)
	})
	r.Post(collabStartPath, d.start)
	r.Get(collabCallbackPath, d.callback)
	r.Post(collabConfirmPath, d.confirm)
	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	return r
}

// linkPage: GET. Reads no store and sets no cookie.
func (d *collabDecider) linkPage(w http.ResponseWriter, r *http.Request, kind string) {
	if !d.h.collabPageGuard(d, w) {
		return
	}
	id := chi.URLParam(r, "id")
	if !collabIDValid(kind, id) {
		d.failed(w, http.StatusBadRequest, "This link is malformed.")
		return
	}
	d.render(w, http.StatusOK, "Review an Agent Connect "+kind, []string{
		"Reference: " + id,
		"Sign in as yourself to see what this is for and decide it. Only the people it names can see or decide it.",
	}, collabPageData{SignIn: &struct{ Action, Kind, ID string }{Action: collabStartPath, Kind: kind, ID: id}})
}

// start: POST /collab/start.
func (d *collabDecider) start(w http.ResponseWriter, r *http.Request) {
	if !d.h.collabPageGuard(d, w) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		d.failed(w, http.StatusBadRequest, "The request could not be read.")
		return
	}
	kind, id := r.PostForm.Get("kind"), r.PostForm.Get("id")
	if !collabIDValid(kind, id) {
		d.failed(w, http.StatusBadRequest, "This link is malformed.")
		return
	}
	prov, err := d.oidcProvider(r.Context())
	if err != nil {
		slog.Warn("collab page: ZITADEL discovery failed", "issuer", d.opts.Issuer, "error", err)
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
	entry := collabStartEntry{Kind: kind, ID: id, StartedAt: d.now(), Nonce: nonce, Verifier: oauth2.GenerateVerifier()}
	if err := d.put(r.Context(), collabKindStart, basketStartKey(state, browser), entry, collabChallengeTTL); err != nil {
		d.storeDown(w, err)
		return
	}
	setCollabCookie(w, browser, int(collabChallengeTTL.Seconds()))
	authURL := d.oauthConfig(prov).AuthCodeURL(state, oauth2.S256ChallengeOption(entry.Verifier), oidc.Nonce(nonce),
		oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"))
	http.Redirect(w, r, authURL, http.StatusSeeOther)
}

// collabPageView is the record as the page shows it, and nothing else.
type collabPageView struct {
	Kind              string `json:"kind"`
	ID                string `json:"id"`
	State             string `json:"state"`
	ExpiresAt         string `json:"expires_at"`
	ProjectID         string `json:"project_id"`
	ProjectTitle      string `json:"project_title"`
	OwnerPrincipal    string `json:"owner_principal"`
	OwnerTenant       string `json:"owner_tenant"`
	AuthorityRevision int64  `json:"authority_revision"`
	Archived          bool   `json:"archived"`
	Inviter           string `json:"inviter,omitempty"`
	Recipient         string `json:"recipient,omitempty"`
	Grantee           string `json:"grantee,omitempty"`
	Operation         string `json:"operation,omitempty"`

	expires time.Time
	signer  string
}

func collabFacts(v *collabPageView, p collab.ProjectFacts) {
	v.ProjectID, v.ProjectTitle, v.OwnerPrincipal, v.OwnerTenant = p.ID, p.Title, p.OwnerPrincipal, p.OwnerTenant
	v.AuthorityRevision, v.Archived = p.AuthorityRevision, p.Archived
}

func collabShownDigest(v collabPageView) string {
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// collabAllowed lists the decisions the signer may take now.
func collabAllowed(v collabPageView, now time.Time) []string {
	if v.Archived || !now.Before(v.expires) {
		return nil
	}
	switch v.Kind {
	case collabKindInvitation:
		var out []string
		if v.signer == v.Inviter && v.State == collab.StatePendingOwner {
			out = append(out, "confirm")
		}
		if v.signer == v.Recipient {
			switch v.State {
			case collab.StatePendingRecipient:
				out = append(out, "accept", "decline")
			case collab.StatePendingOwner:
				out = append(out, "decline")
			}
		}
		return out
	case collabKindGrant:
		if v.signer == v.OwnerPrincipal && v.State == collab.StatePendingOwner {
			return []string{"confirm"}
		}
	}
	return nil
}

func (v collabPageView) lines(display string) []string {
	out := []string{
		"Signed in as " + display + ".",
		"Project: " + v.ProjectTitle + " (" + v.ProjectID + "), owner team: " + v.OwnerTenant,
		"Owner: " + v.OwnerPrincipal,
	}
	if v.Kind == collabKindInvitation {
		out = append(out, "Invitation "+v.ID+" ("+v.State+"), expires "+v.expires.UTC().Format(time.RFC3339),
			"Invited by: "+v.Inviter, "Recipient: "+v.Recipient)
	} else {
		out = append(out, "Grant "+v.ID+" ("+v.State+"), expires "+v.expires.UTC().Format(time.RFC3339),
			"Grantee: "+v.Grantee, "Operation: "+v.Operation)
	}
	if v.Archived {
		out = append(out, "This project is archived.")
	}
	return out
}

// collabRefusal is a page answer instead of a record.
type collabRefusal struct {
	status   int
	notFound bool
	msg      string
	audit    string
}

// readCollab reads the record as signer. Every "not yours" reads like "no
// such record".
func (d *collabDecider) readCollab(r *http.Request, user *auth.User, kind, id string) (collabPageView, *collabRefusal) {
	if !isGlovoOwnerCandidate(user) {
		return collabPageView{}, &collabRefusal{status: http.StatusNotFound, notFound: true, audit: "not a human principal"}
	}
	signer := user.PrincipalID()
	v := collabPageView{Kind: kind, ID: id, signer: signer}
	var err error
	switch kind {
	case collabKindInvitation:
		var det collab.InvitationDetail
		det, err = d.opts.Store.GetInvitationFor(r.Context(), id, signer)
		if err == nil {
			collabFacts(&v, det.Project)
			v.State, v.expires = det.EffectiveState, det.ExpiresAt
			v.Inviter, v.Recipient = det.InviterPrincipal, det.RecipientPrincipal
		}
	case collabKindGrant:
		var det collab.GrantDetail
		det, err = d.opts.Store.GetGrantFor(r.Context(), id, signer)
		if err == nil {
			collabFacts(&v, det.Project)
			v.State, v.expires = det.EffectiveState, det.ExpiresAt
			v.Grantee, v.Operation = det.GranteePrincipal, det.Operation
		}
	default:
		err = collab.ErrNotFound
	}
	switch {
	case err == nil:
		v.ExpiresAt = v.expires.UTC().Format(time.RFC3339Nano)
		return v, nil
	case errors.Is(err, collab.ErrNotFound):
		return collabPageView{}, &collabRefusal{status: http.StatusNotFound, notFound: true, audit: "collab_" + kind + "_not_found"}
	case errors.Is(err, collab.ErrWrongSigner):
		code := collabCodeWrongRecip
		if kind == collabKindGrant {
			code = collabCodeNotOwner
		}
		return collabPageView{}, &collabRefusal{status: http.StatusNotFound, notFound: true, audit: code}
	case errors.Is(err, collab.ErrNotOwner):
		return collabPageView{}, &collabRefusal{status: http.StatusNotFound, notFound: true, audit: collabCodeNotOwner}
	}
	slog.Error("collab page: read failed", "kind", kind, "error", err)
	return collabPageView{}, &collabRefusal{status: http.StatusServiceUnavailable, msg: "This cannot be read right now; nothing was decided. Try again later.", audit: collabCodeStoreUnavail}
}

func (d *collabDecider) refuse(w http.ResponseWriter, r *http.Request, user *auth.User, id auth.Identity, kind, rid string, ref *collabRefusal) {
	st := "denied"
	if ref.status >= 500 {
		st = "error"
	}
	d.auditPage(r, user, id, "page.signin", st, kind, rid, collabPageView{}, ref.audit)
	if ref.notFound {
		d.collabPageNotFound(w)
		return
	}
	d.failed(w, ref.status, ref.msg)
}

func (d *collabDecider) auditPage(r *http.Request, user *auth.User, id auth.Identity, op, status, kind, rid string, v collabPageView, refusal string) {
	f := collabAuditFields{
		ProjectID: v.ProjectID, OwnerPrincipal: v.OwnerPrincipal, Refusal: refusal,
		Extra: map[string]string{"surface": "collab-decide-page", "provider": id.Provider, "subject": id.Subject},
	}
	if kind == collabKindInvitation {
		f.InvitationID, f.RecipientPrincipal = rid, v.Recipient
	} else {
		f.GrantID, f.RecipientPrincipal = rid, v.Grantee
	}
	d.h.auditCollab(r, user, op, status, f)
}

// callback: GET /collab/callback.
func (d *collabDecider) callback(w http.ResponseWriter, r *http.Request) {
	if !d.h.collabPageGuard(d, w) {
		return
	}
	q := r.URL.Query()
	state, browser := q.Get("state"), collabBrowser(r)
	if state == "" || browser == "" {
		d.failed(w, http.StatusBadRequest, collabUnknownSignIn)
		return
	}
	var c collabStartEntry
	found, err := d.take(r.Context(), collabKindStart, basketStartKey(state, browser), &c)
	if err != nil {
		d.storeDown(w, err)
		return
	}
	if !found || d.remaining(c.StartedAt) <= 0 {
		d.failed(w, http.StatusBadRequest, collabUnknownSignIn)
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
		slog.Warn("collab page: ZITADEL code exchange failed", "error", err)
		d.failed(w, http.StatusBadGateway, "Could not complete the ZITADEL sign-in.")
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	idt, err := prov.Verifier(&oidc.Config{ClientID: d.opts.ClientID}).Verify(r.Context(), raw)
	if err != nil {
		slog.Warn("collab page: ZITADEL ID token refused", "error", err)
		d.failed(w, http.StatusBadRequest, "The ZITADEL ID token was not valid.")
		return
	}
	var claims struct {
		Nonce             string `json:"nonce"`
		AuthTime          int64  `json:"auth_time"`
		PreferredUsername string `json:"preferred_username"`
	}
	if err := idt.Claims(&claims); err != nil || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(c.Nonce)) != 1 {
		d.failed(w, http.StatusBadRequest, "The ZITADEL sign-in does not belong to this page.")
		return
	}
	if claims.AuthTime == 0 || time.Unix(claims.AuthTime, 0).Before(c.StartedAt.Add(-time.Minute)) {
		d.failed(w, http.StatusBadRequest, "ZITADEL did not report a fresh sign-in.")
		return
	}
	display := claims.PreferredUsername
	if display == "" {
		display = idt.Subject
	}
	stored := basketIdentity{Provider: d.opts.ProviderName, Issuer: idt.Issuer, Subject: idt.Subject, Display: display}
	id := stored.identity()
	user, err := auth.UserForSignIn(r.Context(), id, d.opts.Principals, d.opts.Authz)
	if err != nil {
		d.auditPage(r, nil, id, "page.signin", "denied", c.Kind, c.ID, collabPageView{}, "sign-in refused")
		d.collabPageNotFound(w)
		return
	}
	v, ref := d.readCollab(r, user, c.Kind, c.ID)
	if ref != nil {
		d.refuse(w, r, user, id, c.Kind, c.ID, ref)
		return
	}
	allowed := collabAllowed(v, d.now())
	if v.Archived {
		d.auditPage(r, user, id, "page.signin", "denied", c.Kind, c.ID, v, "collab_project_archived")
		d.render(w, http.StatusConflict, "This project is archived", append(v.lines(display), "There is nothing to decide here."), collabPageData{})
		return
	}
	if len(allowed) == 0 {
		d.auditPage(r, user, id, "page.signin", "succeeded", c.Kind, c.ID, v, "")
		d.render(w, http.StatusOK, "Nothing to decide", append(v.lines(display), "There is nothing to decide here."), collabPageData{})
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
		d.failed(w, http.StatusBadRequest, "This page expired while ZITADEL was being verified.")
		return
	}
	entry := collabDecideEntry{Kind: c.Kind, ID: c.ID, StartedAt: c.StartedAt, Identity: stored, Allowed: allowed, ShownDigest: collabShownDigest(v)}
	if err := d.put(r.Context(), collabKindDecide, basketDecideKey(challenge, csrf, browser), entry, left); err != nil {
		d.storeDown(w, err)
		return
	}
	labels := map[string]collabButton{
		"confirm": {Value: "confirm", Label: "Confirm"},
		"accept":  {Value: "accept", Label: "Accept"},
		"decline": {Value: "decline", Label: "Decline", Secondary: true},
	}
	page := collabPageData{}
	page.Decide = &struct {
		Action, Challenge, CSRF string
		Buttons                 []collabButton
	}{Action: collabConfirmPath, Challenge: challenge, CSRF: csrf}
	for _, a := range allowed {
		page.Decide.Buttons = append(page.Decide.Buttons, labels[a])
	}
	d.render(w, http.StatusOK, "Decide this "+c.Kind, v.lines(display), page)
}

// confirm: POST /collab/confirm.
func (d *collabDecider) confirm(w http.ResponseWriter, r *http.Request) {
	if !d.h.collabPageGuard(d, w) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		d.failed(w, http.StatusBadRequest, "The request could not be read.")
		return
	}
	decision := r.PostForm.Get("decision")
	challenge, csrf, browser := r.PostForm.Get("challenge"), r.PostForm.Get("csrf"), collabBrowser(r)
	if challenge == "" || csrf == "" || browser == "" {
		d.failed(w, http.StatusBadRequest, collabUnknownConfirm)
		return
	}
	var c collabDecideEntry
	found, err := d.take(r.Context(), collabKindDecide, basketDecideKey(challenge, csrf, browser), &c)
	if err != nil {
		d.storeDown(w, err)
		return
	}
	if !found || d.remaining(c.StartedAt) <= 0 {
		d.failed(w, http.StatusBadRequest, collabUnknownConfirm)
		return
	}
	setCollabCookie(w, "", -1)
	if !slices.Contains(c.Allowed, decision) {
		d.failed(w, http.StatusBadRequest, "That decision is not available here; nothing was decided.")
		return
	}
	id := c.Identity.identity()
	user, err := auth.UserForSignIn(r.Context(), id, d.opts.Principals, d.opts.Authz)
	if err != nil {
		d.auditPage(r, nil, id, "page.signin", "denied", c.Kind, c.ID, collabPageView{}, "sign-in refused")
		d.collabPageNotFound(w)
		return
	}
	v, ref := d.readCollab(r, user, c.Kind, c.ID)
	if ref != nil {
		d.refuse(w, r, user, id, c.Kind, c.ID, ref)
		return
	}
	op := "page." + c.Kind + "." + decision
	if subtle.ConstantTimeCompare([]byte(collabShownDigest(v)), []byte(c.ShownDigest)) != 1 {
		d.auditPage(r, user, id, op, "denied", c.Kind, c.ID, v, "collab_changed_since_shown")
		d.failed(w, http.StatusConflict, "What you were shown changed; nothing was decided.")
		return
	}
	signer := user.PrincipalID()
	ctx := r.Context()
	switch {
	case c.Kind == collabKindInvitation && decision == "confirm":
		_, err = d.opts.Store.ConfirmInvitation(ctx, c.ID, signer)
	case c.Kind == collabKindInvitation && decision == "accept":
		_, err = d.opts.Store.AcceptInvitation(ctx, c.ID, signer)
	case c.Kind == collabKindInvitation && decision == "decline":
		_, err = d.opts.Store.DeclineInvitation(ctx, c.ID, signer)
	case c.Kind == collabKindGrant && decision == "confirm":
		_, err = d.opts.Store.ConfirmGrant(ctx, c.ID, signer)
	default:
		d.failed(w, http.StatusBadRequest, "That decision is not available here; nothing was decided.")
		return
	}
	if err != nil {
		d.confirmFailed(w, r, user, id, op, c, v, err)
		return
	}
	d.auditPage(r, user, id, op, "succeeded", c.Kind, c.ID, v, "")
	d.render(w, http.StatusOK, "Done: "+decision, []string{"Your decision was recorded.", "You can close this tab."}, collabPageData{})
}

func (d *collabDecider) confirmFailed(w http.ResponseWriter, r *http.Request, user *auth.User, id auth.Identity, op string, c collabDecideEntry, v collabPageView, err error) {
	res := collabResInvitation
	if c.Kind == collabKindGrant {
		res = collabResGrant
	}
	status, code := collabErrorCode(err, res, collabCodeWrongRecip)
	st := "failed"
	var msg string
	switch {
	case errors.Is(err, collab.ErrNotFound), errors.Is(err, collab.ErrWrongSigner), errors.Is(err, collab.ErrNotOwner):
		d.auditPage(r, user, id, op, "denied", c.Kind, c.ID, v, code)
		d.collabPageNotFound(w)
		return
	case errors.Is(err, collab.ErrStateConflict), errors.Is(err, collab.ErrExpired):
		msg = "This was already decided or has expired; nothing was decided."
	case errors.Is(err, collab.ErrLimitMembers):
		msg = "The project already has the maximum number of members; nothing was decided."
	case errors.Is(err, collab.ErrArchived):
		msg = "This project is archived; nothing was decided."
	case errors.Is(err, collab.ErrAlreadyMember):
		msg = "You are already a member of this project; nothing was decided."
	case errors.Is(err, collab.ErrNotMember):
		msg = "The grantee is no longer a member of the project; nothing was decided."
	case errors.Is(err, collab.ErrOperationNotAllowed):
		msg = "This operation is not available on this server; nothing was decided."
	default:
		slog.Error("collab page: decide failed", "kind", c.Kind, "error", err)
		st, status, code = "error", http.StatusServiceUnavailable, collabCodeStoreUnavail
		msg = "Nothing was decided. Try again later."
	}
	d.auditPage(r, user, id, op, st, c.Kind, c.ID, v, code)
	d.failed(w, status, msg)
}
