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
	"crypto/subtle"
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
//
// What a page decides is a page kind (collab_page_kinds.go). The invitation
// and grant kinds are in this file.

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

	// Publications and Replies are the services of the snapshot publication
	// and reply pages. A nil service leaves its pages out.
	Publications collab.PublicationService
	Replies      collab.ReplyApprovalService

	// clock replaces time.Now in tests.
	clock func() time.Time
	// largeWait, when positive, replaces collabPageLargeWait in tests.
	largeWait time.Duration
	// kinds adds page kinds in tests.
	kinds []collabPageKind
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
	// OperationAllowed is how the grant page learns that the store does not
	// allow a grant's operation, so that it does not offer to confirm it.
	OperationAllowed(operation string) bool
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

	collabDecisionUnavailable = "That decision is not available here; nothing was decided."

	collabKindInvitation = "invitation"
	collabKindGrant      = "grant"

	// collabProjectLine starts the line of an invitation or grant page that
	// holds the project title.
	collabProjectLine = "Project: "
)

var (
	collabInvIDRe   = regexp.MustCompile(`^cinv_[0-9A-HJKMNP-TV-Z]{26}$`)
	collabGrantIDRe = regexp.MustCompile(`^cgr_[0-9A-HJKMNP-TV-Z]{26}$`)
)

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
	// Withdraw is the Withdraw of the offered record.
	Withdraw map[string]string `json:"withdraw,omitempty"`
}

type collabDecider struct {
	h    *Handlers
	opts *CollabPagesOptions
	lazyOIDCProvider
	now   func() time.Time
	kinds map[string]collabPageKind // by Kind
	// large holds one slot for each page of a Large kind being worked on.
	large     chan struct{}
	largeWait time.Duration
}

func newCollabDecider(h *Handlers, opts *CollabPagesOptions) *collabDecider {
	now := time.Now
	if opts.clock != nil {
		now = opts.clock
	}
	d := &collabDecider{h: h, opts: opts, lazyOIDCProvider: lazyOIDCProvider{issuer: opts.Issuer}, now: now,
		kinds: map[string]collabPageKind{}, large: make(chan struct{}, collabPageLargeSlots), largeWait: collabPageLargeWait}
	kinds := []collabPageKind{d.invitationKind(), d.grantKind()}
	if opts.Publications != nil {
		kinds = append(kinds, publicationPageKinds(d, opts.Publications)...)
	}
	if opts.Replies != nil {
		kinds = append(kinds, replyPageKinds(d, opts.Replies)...)
	}
	if opts.largeWait > 0 {
		d.largeWait = opts.largeWait
	}
	for _, k := range append(kinds, opts.kinds...) {
		d.kinds[k.Kind] = k
	}
	return d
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

// Stored labels are drawn as left-to-right isolates, markers too, so that a
// path keeps its order; a block that holds right-to-left text says so.
//
// The isolated title of an invitation or grant page shows markers as blocks do:
// an isolate alone does not hold a title that closes it (U+2069) or ends the
// paragraph (U+2029). Their style is drawn only when there is a marker.
//
// The newline after <pre> is deliberate: an HTML parser drops the first one,
// which would otherwise be the first newline of the content.
// In the text of a block, every newline is preceded by an empty <i> that the
// style draws as a boxed return sign, so that a real line break cannot be taken
// for a line that only wraps to fit the card. The sign is generated content:
// the text of the page stays that of the block, and no text can imitate the
// box. Spaces take their width wherever they fall. The style is drawn with the
// blocks only, so a page without them is unchanged.
var collabPage = shellPage("collab-decide", `{{if .Apart.Marked}}<style>
p bdi mark{direction:ltr;unicode-bidi:isolate;border:1px solid var(--warn);border-radius:.25rem;padding:0 .125rem;background:transparent;color:var(--warn)}
</style>
{{end}}{{if .Blocks}}<style>
.block h2,.block pre{white-space:break-spaces}
.block pre i{font-style:normal;border:1px solid var(--muted);border-radius:.25rem;padding:0 .125rem;color:var(--muted);user-select:none}
.block pre i::after{content:"\21B5"}
.block bdi,.block mark{direction:ltr;unicode-bidi:isolate}
.block.rtl h2,.block.rtl pre{border-left:.25rem solid var(--warn);padding-left:.5rem}
.block p.direction{color:var(--warn)}
</style>
<p>In the blocks below, a boxed return sign marks a real line break. A line that ends without one only wraps to fit the page.</p>
{{end}}{{range .Blocks}}{{$direction := .DirectionLine}}<section class="block{{if $direction}} rtl{{end}}"><h2>{{range .HeadingPieces}}{{if .Isolated}}<bdi dir="ltr">{{end}}{{range .Segments}}{{if .Marker}}<mark>{{.Text}}</mark>{{else}}{{.Text}}{{end}}{{end}}{{if .Isolated}}</bdi>{{end}}{{end}}</h2>
<p>{{.CountLine}}</p>
{{with $direction}}<p class="direction">{{.}}</p>
{{end}}<pre>
{{range .TextPieces}}{{if .Isolated}}<bdi dir="ltr">{{end}}{{range .Segments}}{{if .Marker}}<mark>{{.Text}}</mark>{{else}}{{range $i, $line := .Lines}}{{if $i}}<i></i>{{"\n"}}{{end}}{{$line}}{{end}}{{end}}{{end}}{{if .Isolated}}</bdi>{{end}}{{end}}</pre></section>
{{end}}{{if .SignIn}}<form class="actions" method="post" action="{{.SignIn.Action}}">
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
	Blocks []collabPageBlock
	Apart  collabApart
	Wide   bool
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
		collabPage, shellData{Title: title, Lines: lines, Apart: p.Apart, Wide: p.Wide, Page: p})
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
	for _, k := range d.kinds {
		r.Get(k.PathPrefix+"{id}", func(w http.ResponseWriter, r *http.Request) {
			d.linkPage(w, r, k.Kind)
		})
	}
	// A page of a kind this server does not have is a page about nothing.
	r.Get("/collab/{section}/{id}", func(w http.ResponseWriter, r *http.Request) {
		d.linkPage(w, r, "")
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
	k, ok := d.kinds[kind]
	if !ok {
		d.collabPageNotFound(w)
		return
	}
	id := chi.URLParam(r, "id")
	if !k.ValidID(id) {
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
	k, ok := d.kinds[kind]
	if !ok {
		d.collabPageNotFound(w)
		return
	}
	if !k.ValidID(id) {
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

// lines are the record as the page prints it, without the greeting.
func (v collabPageView) lines() []string {
	out := []string{
		collabProjectLine + v.ProjectTitle + " (" + v.ProjectID + "), owner team: " + v.OwnerTenant,
		"Owner: " + v.OwnerPrincipal,
	}
	if v.Kind == collabKindInvitation {
		out = append(out, "Invitation "+v.ID+" ("+v.State+"), expires "+v.expires.UTC().Format(time.RFC3339),
			"Invited by: "+v.Inviter, "Recipient: "+v.Recipient)
	} else {
		out = append(out, "Grant "+v.ID+" ("+v.State+"), expires "+v.expires.UTC().Format(time.RFC3339),
			"Grantee: "+v.Grantee, "Operation: "+v.Operation)
		if sentence := collabOperationSentence(v.Operation); sentence != "" {
			out = append(out, sentence)
		}
	}
	if v.Archived {
		out = append(out, "This project is archived.")
	}
	return out
}

// collabOperationSentence says what a grant of operation allows. It is empty
// for an operation these pages do not know.
func collabOperationSentence(operation string) string {
	switch operation {
	case collab.OperationQuery:
		return "This operation lets the grantee list, search and read the project's current published snapshot, only while the publication names them in its audience."
	case collab.OperationAsk:
		return "This operation lets the grantee ask the project owner questions; asking also needs a live " + collab.OperationQuery + " grant, and no reply reaches the grantee before the owner approves it."
	}
	return ""
}

const collabSnapshotsOff = "Published snapshots are not enabled on this server: until they are, there is nothing to list, search or read under this grant."

const collabOperationUnavailable = "This operation is not available on this server, so the grant cannot be confirmed here."

var collabM1Buttons = []collabButton{
	{Value: "confirm", Label: "Confirm"},
	{Value: "accept", Label: "Accept"},
	{Value: "decline", Label: "Decline", Secondary: true},
}

// record is the page record of an invitation or a grant. Its shown digest is
// that of the view alone.
func (d *collabDecider) record(v collabPageView) collabPageRecord {
	v.ExpiresAt = v.expires.UTC().Format(time.RFC3339Nano)
	lines := v.lines()
	// A fact of this deployment, not of the record: it is printed beside the
	// fixed sentence of the operation and is no part of the shown digest,
	// which is that of the view.
	if v.Kind == collabKindGrant && v.Operation == collab.OperationQuery && d.opts.Publications == nil {
		lines = append(lines, collabSnapshotsOff)
	}
	return collabPageRecord{
		View: v, viewDigestOnly: true, Apart: collabApart{Before: collabProjectLine, Text: v.ProjectTitle},
		Title: "Decide this " + v.Kind, Lines: lines, Archived: v.Archived,
		Allowed: collabAllowed(v, d.now()), Buttons: collabM1Buttons,
	}
}

func (d *collabDecider) invitationKind() collabPageKind {
	return collabPageKind{
		Kind: collabKindInvitation, PathPrefix: collabInvitationPagePrefix, ValidID: collabInvIDRe.MatchString,
		Identify: func(f *collabAuditFields, id string) { f.InvitationID = id },
		Read: func(ctx context.Context, id, signer string) (collabPageRecord, *collabRefusal) {
			det, err := d.opts.Store.GetInvitationFor(ctx, id, signer)
			if err != nil {
				return collabPageRecord{}, collabM1ReadRefusal(collabKindInvitation, err)
			}
			v := collabPageView{Kind: collabKindInvitation, ID: id, signer: signer,
				State: det.EffectiveState, expires: det.ExpiresAt,
				Inviter: det.InviterPrincipal, Recipient: det.RecipientPrincipal}
			collabFacts(&v, det.Project)
			rec := d.record(v)
			rec.Audit = func(f *collabAuditFields) {
				f.ProjectID, f.OwnerPrincipal, f.RecipientPrincipal = v.ProjectID, v.OwnerPrincipal, v.Recipient
			}
			rec.Apply = func(ctx context.Context, decision string) (err error) {
				switch decision {
				case "confirm":
					_, err = d.opts.Store.ConfirmInvitation(ctx, id, signer)
				case "accept":
					_, err = d.opts.Store.AcceptInvitation(ctx, id, signer)
				case "decline":
					_, err = d.opts.Store.DeclineInvitation(ctx, id, signer)
				default:
					err = errCollabNoSuchDecision
				}
				return err
			}
			rec.Failure = collabM1Failure(collabResInvitation)
			return rec, nil
		},
	}
}

func (d *collabDecider) grantKind() collabPageKind {
	return collabPageKind{
		Kind: collabKindGrant, PathPrefix: collabGrantPagePrefix, ValidID: collabGrantIDRe.MatchString,
		Identify: func(f *collabAuditFields, id string) { f.GrantID = id },
		Read: func(ctx context.Context, id, signer string) (collabPageRecord, *collabRefusal) {
			det, err := d.opts.Store.GetGrantFor(ctx, id, signer)
			if err != nil {
				return collabPageRecord{}, collabM1ReadRefusal(collabKindGrant, err)
			}
			v := collabPageView{Kind: collabKindGrant, ID: id, signer: signer,
				State: det.EffectiveState, expires: det.ExpiresAt,
				Grantee: det.GranteePrincipal, Operation: det.Operation}
			collabFacts(&v, det.Project)
			rec := d.record(v)
			// ConfirmGrant remains the authority; this only avoids offering
			// what it would refuse.
			if len(rec.Allowed) > 0 && !d.opts.Store.OperationAllowed(v.Operation) {
				rec.Allowed = nil
				rec.Lines = append(rec.Lines, collabOperationUnavailable)
			}
			rec.Audit = func(f *collabAuditFields) {
				f.ProjectID, f.OwnerPrincipal, f.RecipientPrincipal = v.ProjectID, v.OwnerPrincipal, v.Grantee
			}
			rec.Apply = func(ctx context.Context, decision string) error {
				if decision != "confirm" {
					return errCollabNoSuchDecision
				}
				_, err := d.opts.Store.ConfirmGrant(ctx, id, signer)
				return err
			}
			rec.Failure = collabM1Failure(collabResGrant)
			return rec, nil
		},
	}
}

// collabM1ReadRefusal answers a failed invitation or grant read.
func collabM1ReadRefusal(kind string, err error) *collabRefusal {
	if errors.Is(err, collab.ErrNotFound) || errors.Is(err, collab.ErrWrongSigner) || errors.Is(err, collab.ErrNotOwner) {
		return collabReadNotFound("collab_" + kind + "_not_found")
	}
	return collabReadUnavailable(kind, err)
}

// collabM1Failure names the refusals of an invitation or grant decision.
func collabM1Failure(res collabResource) func(error) (collabPageFailure, bool) {
	return func(err error) (collabPageFailure, bool) {
		status, code := collabErrorCode(err, res, collabCodeWrongRecip)
		f := collabPageFailure{Status: status, Code: code}
		switch {
		case errors.Is(err, collab.ErrNotFound), errors.Is(err, collab.ErrWrongSigner), errors.Is(err, collab.ErrNotOwner):
			// One code: see collabReadNotFound.
			_, f.Code = collabErrorCode(collab.ErrNotFound, res, collabCodeWrongRecip)
			f.NotFound = true
		case errors.Is(err, collab.ErrStateConflict), errors.Is(err, collab.ErrExpired):
			f.Message = "This was already decided or has expired; nothing was decided."
		case errors.Is(err, collab.ErrLimitMembers):
			f.Message = "The project already has the maximum number of members; nothing was decided."
		case errors.Is(err, collab.ErrArchived):
			f.Message = "This project is archived; nothing was decided."
		case errors.Is(err, collab.ErrAlreadyMember):
			f.Message = "You are already a member of this project; nothing was decided."
		case errors.Is(err, collab.ErrNotMember):
			f.Message = "The grantee is no longer a member of the project; nothing was decided."
		case errors.Is(err, collab.ErrOperationNotAllowed):
			f.Message = "This operation is not available on this server; nothing was decided."
		default:
			return collabPageFailure{}, false
		}
		return f, true
	}
}

const (
	// collabPageLargeSlots is how many pages of Large kinds are worked on at
	// once in this process, from the read of the record until the response is
	// written. A publication preview of the largest snapshot, shown as markers
	// throughout, allocates tens of megabytes.
	collabPageLargeSlots = 2
	// collabPageLargeWait is how long a page waits for such a slot.
	collabPageLargeWait = 2 * time.Second

	// collabPageLargeBusy says that reloading cannot help: the one-time sign-in
	// or confirmation was taken before the page could know it needs a slot.
	collabPageLargeBusy = "Too many large pages are being prepared right now; nothing was decided. Your sign-in is used up, so reloading will not help: wait a few seconds, then open the link and sign in again."
)

// admit takes the slot that the work on a page of kind k needs, if it needs
// one. release must be called after the response is written. False means none
// came free in time: the request has been answered and audited. It says
// nothing about the record, which has not been read.
func (d *collabDecider) admit(w http.ResponseWriter, r *http.Request, user *auth.User, id auth.Identity, k collabPageKind, rid string) (release func(), ok bool) {
	if !k.Large {
		return func() {}, true
	}
	wait := time.NewTimer(d.largeWait)
	defer wait.Stop()
	select {
	case d.large <- struct{}{}:
		return func() { <-d.large }, true
	case <-wait.C:
	case <-r.Context().Done():
	}
	// No Retry-After: repeating this request finds its one-time entry gone.
	d.refuse(w, r, user, id, k, rid, &collabRefusal{status: http.StatusServiceUnavailable, msg: collabPageLargeBusy, audit: collabCodeBusy})
	return nil, false
}

// readCollab reads the record as signer. Every "not yours" reads like "no
// such record".
func (d *collabDecider) readCollab(ctx context.Context, user *auth.User, k collabPageKind, id string) (collabPageRecord, *collabRefusal) {
	if !isGlovoOwnerCandidate(user) {
		return collabPageRecord{}, collabReadNotFound("not a human principal")
	}
	rec, ref := k.Read(ctx, id, user.PrincipalID())
	if ref != nil {
		return collabPageRecord{}, ref
	}
	return rec, nil
}

func (d *collabDecider) refuse(w http.ResponseWriter, r *http.Request, user *auth.User, id auth.Identity, k collabPageKind, rid string, ref *collabRefusal) {
	st := "denied"
	if ref.status >= 500 {
		st = "error"
	}
	d.auditPage(r, user, id, "page.signin", st, k, rid, collabPageRecord{}, ref.audit)
	if ref.notFound {
		d.collabPageNotFound(w)
		return
	}
	d.failed(w, ref.status, ref.msg)
}

// auditPage audits a page event on the record rid. rec is zero when the
// record was not read.
func (d *collabDecider) auditPage(r *http.Request, user *auth.User, id auth.Identity, op, status string, k collabPageKind, rid string, rec collabPageRecord, refusal string) {
	f := collabAuditFields{
		Refusal: refusal,
		Extra:   map[string]string{"surface": "collab-decide-page", "provider": id.Provider, "subject": id.Subject},
	}
	if k.Identify != nil {
		k.Identify(&f, rid)
	}
	if rec.Audit != nil {
		rec.Audit(&f)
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
	k, ok := d.kinds[c.Kind]
	if !ok {
		d.kindGone(w, c.Kind)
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
		d.auditPage(r, nil, id, "page.signin", "denied", k, c.ID, collabPageRecord{}, "sign-in refused")
		d.collabPageNotFound(w)
		return
	}
	release, ok := d.admit(w, r, user, id, k, c.ID)
	if !ok {
		return
	}
	defer release()
	rec, ref := d.readCollab(r.Context(), user, k, c.ID)
	if ref != nil {
		d.refuse(w, r, user, id, k, c.ID, ref)
		return
	}
	lines := append([]string{"Signed in as " + display + "."}, rec.Lines...)
	shown := collabPageData{Blocks: rec.Blocks, Apart: rec.Apart, Wide: rec.Wide}
	if rec.Archived {
		d.auditPage(r, user, id, "page.signin", "denied", k, c.ID, rec, "collab_project_archived")
		d.render(w, http.StatusConflict, "This project is archived", append(lines, "There is nothing to decide here."), shown)
		return
	}
	if len(rec.Allowed) == 0 {
		d.auditPage(r, user, id, "page.signin", "succeeded", k, c.ID, rec, "")
		d.render(w, http.StatusOK, "Nothing to decide", append(lines, "There is nothing to decide here."), shown)
		return
	}
	buttons, err := rec.offered()
	if err != nil {
		slog.Error("collab page: record cannot be offered", "kind", k.Kind, "error", err)
		d.failed(w, http.StatusInternalServerError, "Internal error.")
		return
	}
	digest, err := rec.shownDigest()
	if err != nil {
		slog.Error("collab page: record cannot be digested", "kind", k.Kind, "error", err)
		d.failed(w, http.StatusInternalServerError, "Internal error.")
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
	entry := collabDecideEntry{Kind: c.Kind, ID: c.ID, StartedAt: c.StartedAt, Identity: stored, Allowed: rec.Allowed, ShownDigest: digest,
		Withdraw: rec.Withdraw}
	if err := d.put(r.Context(), collabKindDecide, basketDecideKey(challenge, csrf, browser), entry, left); err != nil {
		d.storeDown(w, err)
		return
	}
	// A page that offers a decision on blocks has released their content, which
	// is audited whether or not a decision follows (contract C15). The
	// invitation and grant pages hold no blocks and write no row here.
	if !rec.viewDigestOnly {
		d.auditPage(r, user, id, "page.signin", "succeeded", k, c.ID, rec, "")
	}
	shown.Decide = &struct {
		Action, Challenge, CSRF string
		Buttons                 []collabButton
	}{Action: collabConfirmPath, Challenge: challenge, CSRF: csrf, Buttons: buttons}
	d.render(w, http.StatusOK, rec.Title, lines, shown)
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
	k, ok := d.kinds[c.Kind]
	if !ok {
		d.kindGone(w, c.Kind)
		return
	}
	if !slices.Contains(c.Allowed, decision) {
		d.failed(w, http.StatusBadRequest, collabDecisionUnavailable)
		return
	}
	id := c.Identity.identity()
	user, err := auth.UserForSignIn(r.Context(), id, d.opts.Principals, d.opts.Authz)
	if err != nil {
		d.auditPage(r, nil, id, "page.signin", "denied", k, c.ID, collabPageRecord{}, "sign-in refused")
		d.collabPageNotFound(w)
		return
	}
	release, ok := d.admit(w, r, user, id, k, c.ID)
	if !ok {
		return
	}
	defer release()
	op := "page." + k.Kind + "." + decision
	rec, ref := d.readCollab(r.Context(), user, k, c.ID)
	if ref != nil {
		// Taking content away must not need the authority a release needs,
		// such as a readable snapshot. A record that is not the signer's stays
		// not found.
		if token, ok := c.Withdraw[decision]; ok && k.Withdraw != nil && !ref.notFound {
			d.withdraw(w, r, user, id, op, k, c.ID, decision, token)
			return
		}
		d.refuse(w, r, user, id, k, c.ID, ref)
		return
	}
	digest, err := rec.shownDigest()
	if err != nil {
		slog.Error("collab page: record cannot be digested", "kind", k.Kind, "error", err)
		d.failed(w, http.StatusInternalServerError, "Internal error; nothing was decided.")
		return
	}
	if subtle.ConstantTimeCompare([]byte(digest), []byte(c.ShownDigest)) != 1 {
		// A decision that only takes content away is bound to its token, not to
		// the page: something else that changed, a project title for one, must
		// not refuse it. The kind refuses it if what the token names changed.
		if token, ok := c.Withdraw[decision]; ok && k.Withdraw != nil {
			d.withdraw(w, r, user, id, op, k, c.ID, decision, token)
			return
		}
		d.auditPage(r, user, id, op, "denied", k, c.ID, rec, "collab_changed_since_shown")
		d.failed(w, http.StatusConflict, "What you were shown changed; nothing was decided.")
		return
	}
	// The digest of any other kind need not move when the offer is withdrawn,
	// so the record as read now must still offer the decision. Invitations and
	// grants leave that refusal to their store, which names it.
	if !rec.viewDigestOnly {
		switch {
		case rec.Archived:
			d.auditPage(r, user, id, op, "denied", k, c.ID, rec, "collab_project_archived")
			d.failed(w, http.StatusConflict, "This project is archived; nothing was decided.")
			return
		case !slices.Contains(rec.Allowed, decision):
			d.auditPage(r, user, id, op, "denied", k, c.ID, rec, "collab_state_conflict")
			d.failed(w, http.StatusConflict, "This decision is no longer offered; nothing was decided.")
			return
		}
	}
	err = errCollabNoSuchDecision
	if rec.Apply != nil {
		err = rec.Apply(r.Context(), decision)
	}
	if errors.Is(err, errCollabNoSuchDecision) {
		d.failed(w, http.StatusBadRequest, collabDecisionUnavailable)
		return
	}
	if err != nil {
		d.confirmFailed(w, r, user, id, op, k, c.ID, rec, err)
		return
	}
	d.decided(w, r, user, id, op, k, c.ID, decision, rec)
}

// decided audits and answers a decision that was applied.
func (d *collabDecider) decided(w http.ResponseWriter, r *http.Request, user *auth.User, id auth.Identity, op string, k collabPageKind, rid, decision string, rec collabPageRecord) {
	d.auditPage(r, user, id, op, "succeeded", k, rid, rec, "")
	d.render(w, http.StatusOK, "Done: "+decision, []string{"Your decision was recorded.", "You can close this tab."}, collabPageData{})
}

// withdraw applies a decision on what the one-time entry of the page stored for
// it, without the record, which could not be read or no longer is as shown.
// readCollab has refused a signer who is not a human principal as not found.
func (d *collabDecider) withdraw(w http.ResponseWriter, r *http.Request, user *auth.User, id auth.Identity, op string, k collabPageKind, rid, decision, token string) {
	rec, err := k.Withdraw(r.Context(), rid, user.PrincipalID(), decision, token)
	if err != nil {
		d.confirmFailed(w, r, user, id, op, k, rid, rec, err)
		return
	}
	d.decided(w, r, user, id, op, k, rid, decision, rec)
}

// collabOutcomeUnknown answers a decision whose result was not observed.
const collabOutcomeUnknown = "The server could not confirm the outcome of your decision: it may or may not have been applied."

// confirmFailed answers a decision the kind could not apply. An error the
// kind does not name is a failure of the store, never a refusal. Such an error
// may be a commit whose answer was lost, so no kind but invitation and grant,
// whose pages keep their sentence, says that nothing was decided.
func (d *collabDecider) confirmFailed(w http.ResponseWriter, r *http.Request, user *auth.User, id auth.Identity, op string, k collabPageKind, rid string, rec collabPageRecord, err error) {
	var f collabPageFailure
	known := false
	if rec.Failure != nil {
		f, known = rec.Failure(err)
	}
	st := "failed"
	switch {
	case !known:
		slog.Error("collab page: decide failed", "kind", k.Kind, "error", err)
		st = "error"
		f = collabPageFailure{Status: http.StatusServiceUnavailable, Code: collabCodeStoreUnavail, Message: "Nothing was decided. Try again later."}
	case f.NotFound:
		d.auditPage(r, user, id, op, "denied", k, rid, rec, f.Code)
		d.collabPageNotFound(w)
		return
	}
	d.auditPage(r, user, id, op, st, k, rid, rec, f.Code)
	if !known && !rec.viewDigestOnly {
		d.render(w, f.Status, "Outcome unknown", []string{collabOutcomeUnknown, "Open the link again to see the current state."}, collabPageData{})
		return
	}
	d.failed(w, f.Status, f.Message)
}

// kindGone answers a flow entry of a kind this server does not have, which
// another replica with other features may have stored.
func (d *collabDecider) kindGone(w http.ResponseWriter, kind string) {
	slog.Warn("collab page: no such page kind on this server", "kind", kind)
	d.collabPageNotFound(w)
}
