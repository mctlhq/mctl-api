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
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/httprate"

	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/collab"
	"github.com/mctlhq/mctl-api/internal/operations"
)

// Collaboration REST API (mctl-api#1237, slice M1c of #1230). Served only
// through ConnectRoutes.Collab on the Connect host. No route here confirms an
// invitation or activates a grant: that is the decide pages' job (M1d).

const (
	collabPerUserLimit = 120
	collabBodyLimit    = 64 << 10

	collabCodeAudience      = "collab_audience_refused"
	collabCodeCallerRefused = "collab_caller_refused"
	collabCodePrincipal     = "collab_principal_unavailable"
	collabCodeUnavailable   = "connect_unavailable"
	collabCodeRoleUnavail   = "collab_role_unavailable"
	collabCodeStoreUnavail  = "collab_store_unavailable"
	collabCodeNotOwner      = "collab_not_owner"
	collabCodeWrongRecip    = "collab_wrong_recipient"
	collabCodeInvalid       = "collab_invalid"
	collabCodeRateLimited   = "collab_rate_limited"
	collabCodeBusy          = "collab_busy"
	collabCodeRoleForbidden = "tenant_role_forbidden"
)

type collabResource int

const (
	collabResProject collabResource = iota
	collabResInvitation
	collabResGrant
)

// collabCallerView is what decideCollabCaller reads; *auth.User satisfies it.
type collabCallerView interface {
	IsConnectAudience() bool
	TokenAudience() ([]string, bool)
	Identity() (auth.Identity, bool)
	PrincipalID() string
	PrincipalUnresolved() bool
	IsAgent() bool
	ActingPrincipal() string
	DelegatingAgent() (string, bool)
	RelaySurface() (string, bool)
	ViaPrincipalID() string
	IsAdmin() bool
}

// decideCollabCaller is the ordered caller check. A zero status means the
// caller may proceed.
func decideCollabCaller(u collabCallerView, mode TenantAuthzMode, write bool) (int, string) {
	// 1. The one dark contract: principal mode only.
	if mode != TenantAuthzPrincipal {
		return http.StatusServiceUnavailable, collabCodeUnavailable
	}
	// 2. Exactly the singleton Connect audience.
	if user, ok := u.(*auth.User); (ok && user == nil) || u == nil {
		return http.StatusForbidden, collabCodeAudience
	}
	aud, ok := u.TokenAudience()
	if !u.IsConnectAudience() || !ok || len(aud) != 1 || aud[0] != auth.ConnectResource {
		return http.StatusForbidden, collabCodeAudience
	}
	// 3. A human principal that is not an agent.
	id, ok := u.Identity()
	if !ok || id.Kind != auth.KindHuman || u.IsAgent() {
		return http.StatusForbidden, collabCodeCallerRefused
	}
	// 4. A resolved principal.
	if u.PrincipalUnresolved() || u.PrincipalID() == "" {
		return http.StatusServiceUnavailable, collabCodePrincipal
	}
	// 5. Writes are never made by a delegated or relayed caller.
	if write {
		_, delegated := u.DelegatingAgent()
		_, relayed := u.RelaySurface()
		if u.ActingPrincipal() != "" || delegated || relayed || u.ViaPrincipalID() != "" {
			return http.StatusForbidden, collabCodeCallerRefused
		}
	}
	return 0, ""
}

// collabAuditFields are the parameters of one collaboration audit entry.
type collabAuditFields struct {
	ProjectID          string
	OwnerPrincipal     string
	RecipientPrincipal string
	InvitationID       string
	GrantID            string
	RevisionAfter      *int64
	RevisionObserved   *int64
	Refusal            string
	Extra              map[string]string
}

func (h *Handlers) auditCollab(r *http.Request, user *auth.User, op, status string, f collabAuditFields) {
	h.logAudit(r, collabAuditEntry(r, user, op, status, f))
}

// collabAuditEntry is the row of one collaboration operation.
func collabAuditEntry(r *http.Request, user *auth.User, op, status string, f collabAuditFields) audit.Entry {
	params := map[string]string{}
	set := func(k, v string) {
		if v != "" {
			params[k] = v
		}
	}
	if user != nil {
		set("caller_principal", user.PrincipalID())
	}
	set("owner_principal", f.OwnerPrincipal)
	set("recipient_principal", f.RecipientPrincipal)
	set("project_id", f.ProjectID)
	set("invitation_id", f.InvitationID)
	set("grant_id", f.GrantID)
	if f.RevisionAfter != nil {
		params["authority_revision"] = strconv.FormatInt(*f.RevisionAfter, 10)
	} else if f.RevisionObserved != nil {
		params["authority_revision_observed"] = strconv.FormatInt(*f.RevisionObserved, 10)
	}
	for k, v := range f.Extra {
		params[k] = v
	}
	risk := operations.RiskMedium
	if r != nil && r.Method == http.MethodGet {
		risk = operations.RiskLow
	}
	e := audit.Entry{
		Operation:   collabAuditPrefix + op,
		Parameters:  params,
		Status:      status,
		RiskLevel:   string(risk),
		RefusalCode: f.Refusal,
	}
	if user != nil {
		e.UserID = user.ID
	}
	return e
}

// collabAuditPrefix starts the operation of every collaboration audit row.
const collabAuditPrefix = audit.CollabOperationPrefix

// collabAuditReader is what u may see of the collaboration audit rows. Such a
// row names no tenant, so the tenant rule alone would take it for a platform
// row and show every user who read whose data. Only a platform admin and the
// principals the row names see it.
func collabAuditReader(u *auth.User) audit.CollabReader {
	return audit.CollabReader{All: u.IsAdmin(), Principal: u.PrincipalID()}
}

// collabServedEntry is e as GET /audit serves it to u. A collaboration row is
// read by every principal it names, but what it records about the request, the
// client's address, user agent and request id, is the caller's own: only the
// caller and a platform admin are served it. The same holds for whether a list
// of shared snapshots was truncated, which says something about the owners the
// row does not name.
func collabServedEntry(u *auth.User, e audit.Entry) audit.Entry {
	if !strings.HasPrefix(e.Operation, collabAuditPrefix) || u.IsAdmin() {
		return e
	}
	if prn := u.PrincipalID(); prn != "" && e.Parameters["caller_principal"] == prn {
		return e
	}
	e.ClientIP, e.UserAgent, e.RequestID = "", "", ""
	if e.Operation == collabAuditPrefix+"snapshot.list" {
		// The stored row is not changed.
		e.Parameters = maps.Clone(e.Parameters)
		delete(e.Parameters, "truncated")
	}
	return e
}

// collabCaller runs decideCollabCaller on the verified user and answers and
// audits a refusal. It returns the caller's principal.
func (h *Handlers) collabCaller(w http.ResponseWriter, r *http.Request, op string, write bool) (*auth.User, string, bool) {
	user := auth.UserFromContext(r.Context())
	status, code := decideCollabCaller(user, h.opts.TenantAuthzMode, write)
	if status == 0 {
		prn := user.PrincipalID()
		return user, prn, true
	}
	h.collabRefuse(w, r, user, op, status, code, "request refused", collabAuditFields{})
	return nil, "", false
}

func (h *Handlers) collabRefuse(w http.ResponseWriter, r *http.Request, user *auth.User, op string, status int, code, msg string, f collabAuditFields) {
	f.Refusal = code
	st := "denied"
	if status >= 500 {
		st = "error"
	}
	h.auditCollab(r, user, op, st, f)
	writeErrorCode(w, status, code, msg, nil)
}

// collabErrorCode maps a store error to one status and code. signerCode is
// the code of ErrWrongSigner for the route.
func collabErrorCode(err error, res collabResource, signerCode string) (int, string) {
	switch {
	case errors.Is(err, collab.ErrInvalid):
		return http.StatusBadRequest, collabCodeInvalid
	case errors.Is(err, collab.ErrNotFound):
		switch res {
		case collabResInvitation:
			return http.StatusNotFound, "collab_invitation_not_found"
		case collabResGrant:
			return http.StatusNotFound, "collab_grant_not_found"
		}
		return http.StatusNotFound, "collab_project_not_found"
	case errors.Is(err, collab.ErrNotOwner):
		return http.StatusForbidden, collabCodeNotOwner
	case errors.Is(err, collab.ErrWrongSigner):
		return http.StatusForbidden, signerCode
	case errors.Is(err, collab.ErrStateConflict):
		return http.StatusConflict, "collab_state_conflict"
	case errors.Is(err, collab.ErrExpired):
		return http.StatusConflict, "collab_expired"
	case errors.Is(err, collab.ErrArchived):
		return http.StatusConflict, "collab_project_archived"
	case errors.Is(err, collab.ErrSelfInvitation):
		return http.StatusUnprocessableEntity, "collab_self_invitation"
	case errors.Is(err, collab.ErrSelfGrant):
		return http.StatusUnprocessableEntity, "collab_self_grant"
	case errors.Is(err, collab.ErrAlreadyMember):
		return http.StatusConflict, "collab_already_member"
	case errors.Is(err, collab.ErrNotMember):
		return http.StatusConflict, "collab_not_member"
	case errors.Is(err, collab.ErrOperationNotAllowed):
		return http.StatusUnprocessableEntity, "collab_operation_not_allowed"
	case errors.Is(err, collab.ErrGrantExists):
		return http.StatusConflict, "collab_grant_exists"
	case errors.Is(err, collab.ErrIdempotencyConflict):
		return http.StatusConflict, "collab_idempotency_conflict"
	case errors.Is(err, collab.ErrLimitProjects):
		return http.StatusConflict, "collab_limit_projects"
	case errors.Is(err, collab.ErrLimitPendingInvitations):
		return http.StatusConflict, "collab_limit_pending_invitations"
	case errors.Is(err, collab.ErrLimitMembers):
		return http.StatusConflict, "collab_limit_members"
	case errors.Is(err, collab.ErrOwnerRoleUnavailable):
		return http.StatusServiceUnavailable, collabCodeRoleUnavail
	case errors.Is(err, collab.ErrAccessDenied):
		return http.StatusForbidden, "collab_access_denied"
	case errors.Is(err, collab.ErrBusy):
		return http.StatusServiceUnavailable, collabCodeBusy
	case errors.Is(err, collab.ErrSnapshotNotFound):
		return http.StatusNotFound, "collab_snapshot_not_found"
	case errors.Is(err, collab.ErrSnapshotSuperseded):
		return http.StatusConflict, "collab_snapshot_superseded"
	case errors.Is(err, collab.ErrSnapshotUnavailable):
		return http.StatusServiceUnavailable, "collab_snapshot_unavailable"
	case errors.Is(err, collab.ErrDigestMismatch):
		return http.StatusConflict, "collab_digest_mismatch"
	case errors.Is(err, collab.ErrUnsafePath):
		return http.StatusUnprocessableEntity, "collab_unsafe_path"
	case errors.Is(err, collab.ErrProhibitedContent):
		return http.StatusUnprocessableEntity, "collab_prohibited_content"
	case errors.Is(err, collab.ErrContentTooLarge):
		return http.StatusRequestEntityTooLarge, "collab_content_too_large"
	case errors.Is(err, collab.ErrLimitSnapshots):
		return http.StatusConflict, "collab_limit_snapshots"
	case errors.Is(err, collab.ErrRequestNotFound):
		return http.StatusNotFound, "collab_request_not_found"
	case errors.Is(err, collab.ErrRequestClaimed):
		return http.StatusConflict, "collab_request_claimed"
	case errors.Is(err, collab.ErrStaleFence):
		return http.StatusConflict, "collab_stale_fence"
	case errors.Is(err, collab.ErrRequestClosed):
		return http.StatusConflict, "collab_request_closed"
	case errors.Is(err, collab.ErrAuthorityLost):
		return http.StatusConflict, "collab_authority_lost"
	case errors.Is(err, collab.ErrCitationInvalid):
		return http.StatusUnprocessableEntity, "collab_citation_invalid"
	case errors.Is(err, collab.ErrLimitRequests):
		return http.StatusTooManyRequests, "collab_limit_requests"
	case errors.Is(err, collab.ErrHopLimit):
		return http.StatusConflict, "collab_hop_limit"
	}
	return http.StatusServiceUnavailable, collabCodeStoreUnavail
}

type collabAPI struct {
	h     *Handlers
	store CollabStore
}

// collabRoutes is the handler mounted into ConnectRoutes.Collab. Its routes
// are registered with their full path, as the Connect router passes it on
// unchanged.
func (h *Handlers) collabRoutes(store CollabStore) http.Handler {
	a := &collabAPI{h: h, store: store}
	r := chi.NewRouter()
	r.Use(httprate.Limit(collabPerUserLimit, time.Minute,
		httprate.WithKeyFuncs(func(req *http.Request) (string, error) {
			if u := auth.UserFromContext(req.Context()); u != nil {
				return "collab:" + rateLimitSubject(req, u), nil
			}
			return "collab:", nil
		}),
		httprate.WithLimitHandler(func(w http.ResponseWriter, _ *http.Request) {
			writeErrorCode(w, http.StatusTooManyRequests, collabCodeRateLimited, "too many requests", nil)
		})))
	r.Route("/api/v1/collab", func(r chi.Router) {
		r.Post("/projects", a.createProject)
		r.Get("/projects", a.listProjects)
		r.Get("/projects/{id}", a.getProject)
		r.Patch("/projects/{id}", a.patchProject)
		r.Post("/projects/{id}/invitations", a.requestInvitation)
		r.Get("/invitations", a.listInvitations)
		r.Delete("/invitations/{id}", a.revokeInvitation)
		r.Post("/invitations/{id}/decline", a.declineInvitation)
		r.Delete("/projects/{id}/members/{prn}", a.removeMember)
		r.Post("/projects/{id}/grants", a.requestGrant)
		r.Get("/grants", a.listGrants)
		r.Delete("/grants/{id}", a.revokeGrant)
		r.Get("/projects/{id}/access", a.access)
		r.Get("/identity", a.identity)
		// A feature without its service registers no route.
		if svc := h.opts.CollabSnapshots; svc != nil {
			a.mountSnapshots(r, svc)
		}
		if svc := h.opts.CollabInbox; svc != nil {
			a.mountInbox(r, svc)
		}
	})
	r.NotFound(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	})
	return r
}

// views

type collabProjectView struct {
	ID                string     `json:"id"`
	OwnerPrincipal    string     `json:"owner_principal"`
	OwnerTenant       string     `json:"owner_tenant"`
	Title             string     `json:"title"`
	AuthorityRevision int64      `json:"authority_revision"`
	CreatedAt         time.Time  `json:"created_at"`
	ArchivedAt        *time.Time `json:"archived_at,omitempty"`
}

func projectView(p collab.Project) collabProjectView {
	return collabProjectView{p.ID, p.OwnerPrincipal, p.OwnerTenant, p.Title, p.AuthorityRevision, p.CreatedAt, p.ArchivedAt}
}

type collabInvitationView struct {
	ID                 string     `json:"id"`
	ProjectID          string     `json:"project_id"`
	InviterPrincipal   string     `json:"inviter_principal"`
	RecipientPrincipal string     `json:"recipient_principal"`
	State              string     `json:"state"`
	ExpiresAt          time.Time  `json:"expires_at"`
	CreatedAt          time.Time  `json:"created_at"`
	DecidedAt          *time.Time `json:"decided_at,omitempty"`
	AcceptedAt         *time.Time `json:"accepted_at,omitempty"`
	DecideURL          string     `json:"decide_url,omitempty"`
	AuthorityRevision  *int64     `json:"authority_revision,omitempty"`
}

func invitationView(i collab.Invitation) collabInvitationView {
	st := i.EffectiveState
	if st == "" {
		st = i.State
	}
	return collabInvitationView{ID: i.ID, ProjectID: i.ProjectID, InviterPrincipal: i.InviterPrincipal,
		RecipientPrincipal: i.RecipientPrincipal, State: st, ExpiresAt: i.ExpiresAt, CreatedAt: i.CreatedAt,
		DecidedAt: i.DecidedAt, AcceptedAt: i.AcceptedAt}
}

type collabGrantView struct {
	ID                string     `json:"id"`
	ProjectID         string     `json:"project_id"`
	GranteePrincipal  string     `json:"grantee_principal"`
	Operation         string     `json:"operation"`
	State             string     `json:"state"`
	ExpiresAt         time.Time  `json:"expires_at"`
	GrantedBy         string     `json:"granted_by"`
	CreatedAt         time.Time  `json:"created_at"`
	ActivatedAt       *time.Time `json:"activated_at,omitempty"`
	RevokedAt         *time.Time `json:"revoked_at,omitempty"`
	DecideURL         string     `json:"decide_url,omitempty"`
	AuthorityRevision *int64     `json:"authority_revision,omitempty"`
}

func grantView(g collab.Grant) collabGrantView {
	st := g.EffectiveState
	if st == "" {
		st = g.State
	}
	return collabGrantView{ID: g.ID, ProjectID: g.ProjectID, GranteePrincipal: g.GranteePrincipal,
		Operation: g.Operation, State: st, ExpiresAt: g.ExpiresAt, GrantedBy: g.GrantedBy,
		CreatedAt: g.CreatedAt, ActivatedAt: g.ActivatedAt, RevokedAt: g.RevokedAt}
}

// helpers

// fail maps a store error, audits it and answers.
func (a *collabAPI) fail(w http.ResponseWriter, r *http.Request, user *auth.User, op string, err error, res collabResource, signerCode string, f collabAuditFields) {
	status, code := collabErrorCode(err, res, signerCode)
	msg := "the collaboration store is unavailable"
	if status < 500 || code == collabCodeRoleUnavail {
		msg = err.Error()
		if code == collabCodeRoleUnavail {
			msg = "cannot verify the project owner's role right now"
		}
	}
	if code == collabCodeStoreUnavail || code == collabCodeRoleUnavail {
		slog.Error("collab store error", "op", op, "error", err)
	}
	a.h.collabRefuse(w, r, user, op, status, code, msg, f)
}

func (a *collabAPI) invalid(w http.ResponseWriter, r *http.Request, user *auth.User, op, msg string, f collabAuditFields) {
	a.h.collabRefuse(w, r, user, op, http.StatusBadRequest, collabCodeInvalid, msg, f)
}

func decodeCollabBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, collabBodyLimit)
	return json.NewDecoder(r.Body).Decode(dst) == nil
}

// project is the pre-read of a project-scoped route. A caller who cannot see
// the project, or who names an owner principal or tenant other than the
// stored one, gets 404. ownerOnly adds the owner check (403 for a visible
// project the caller does not own). The store re-checks inside its lock.
func (a *collabAPI) project(w http.ResponseWriter, r *http.Request, user *auth.User, prn, op, id string, ownerOnly bool, forgedPrn, forgedTenant string) (collab.Project, bool) {
	f := collabAuditFields{ProjectID: id}
	p, err := a.store.GetProjectFor(r.Context(), id, prn)
	if err != nil {
		a.fail(w, r, user, op, err, collabResProject, collabCodeNotOwner, f)
		return collab.Project{}, false
	}
	f.OwnerPrincipal = p.OwnerPrincipal
	rev := p.AuthorityRevision
	f.RevisionObserved = &rev
	if (forgedPrn != "" && forgedPrn != p.OwnerPrincipal) || (forgedTenant != "" && forgedTenant != p.OwnerTenant) {
		a.fail(w, r, user, op, collab.ErrNotFound, collabResProject, collabCodeNotOwner, collabAuditFields{ProjectID: id})
		return collab.Project{}, false
	}
	if ownerOnly && p.OwnerPrincipal != prn {
		a.h.collabRefuse(w, r, user, op, http.StatusForbidden, collabCodeNotOwner, "only the project owner may do this", f)
		return collab.Project{}, false
	}
	return p, true
}

func parseCollabExpiry(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s)
	return t, err == nil
}

// collabTenantRe is the tenant (namespace) name shape: DNS-label-like, at most 63 characters.
var collabTenantRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// handlers

func (a *collabAPI) createProject(w http.ResponseWriter, r *http.Request) {
	const op = "project.create"
	user, prn, ok := a.h.collabCaller(w, r, op, true)
	if !ok {
		return
	}
	var body struct {
		Tenant string `json:"tenant"`
		Title  string `json:"title"`
	}
	if !decodeCollabBody(w, r, &body) || body.Tenant == "" || body.Title == "" {
		a.invalid(w, r, user, op, "tenant and title are required", collabAuditFields{})
		return
	}
	// A malformed tenant never reaches the membership reader.
	if !collabTenantRe.MatchString(body.Tenant) {
		a.invalid(w, r, user, op, "tenant is not a valid tenant name", collabAuditFields{})
		return
	}
	// The owner is the caller and the tenant the body's. The role is read
	// with no platform-admin pass: an admin owns no tenant by being admin.
	var read func() ([][]string, error)
	if m := a.h.opts.PrincipalMembership; m != nil {
		read = func() ([][]string, error) { return m.MemberRolesForPrincipal(body.Tenant, prn) }
	}
	d := decideWrittenRole(prn, "principal membership reader", body.Tenant, operations.RoleOwner, "collaboration project creation", read)
	if d.refused() {
		code := collabCodeRoleForbidden
		if d.status >= 500 {
			code = collabCodeRoleUnavail
			slog.Warn("collab: tenant role not read", "detail", d.detail)
		}
		a.h.collabRefuse(w, r, user, op, d.status, code, d.message, collabAuditFields{OwnerPrincipal: prn})
		return
	}
	p, err := a.store.CreateProject(r.Context(), prn, body.Tenant, body.Title)
	if err != nil {
		a.fail(w, r, user, op, err, collabResProject, collabCodeNotOwner, collabAuditFields{OwnerPrincipal: prn})
		return
	}
	rev := p.AuthorityRevision
	a.h.auditCollab(r, user, op, "succeeded", collabAuditFields{ProjectID: p.ID, OwnerPrincipal: prn, RevisionAfter: &rev})
	writeJSON(w, http.StatusCreated, projectView(p))
}

func (a *collabAPI) listProjects(w http.ResponseWriter, r *http.Request) {
	user, prn, ok := a.h.collabCaller(w, r, "project.list", false)
	if !ok {
		return
	}
	ps, err := a.store.ListProjectsFor(r.Context(), prn)
	if err != nil {
		a.fail(w, r, user, "project.list", err, collabResProject, collabCodeNotOwner, collabAuditFields{})
		return
	}
	out := make([]collabProjectView, 0, len(ps))
	for _, p := range ps {
		out = append(out, projectView(p))
	}
	writeJSON(w, http.StatusOK, map[string]any{"projects": out})
}

func (a *collabAPI) getProject(w http.ResponseWriter, r *http.Request) {
	const op = "project.get"
	user, prn, ok := a.h.collabCaller(w, r, op, false)
	if !ok {
		return
	}
	q := r.URL.Query()
	p, ok := a.project(w, r, user, prn, op, chi.URLParam(r, "id"), false, q.Get("owner_principal"), q.Get("owner_tenant"))
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, projectView(p))
}

func (a *collabAPI) patchProject(w http.ResponseWriter, r *http.Request) {
	const op = "project.update"
	user, prn, ok := a.h.collabCaller(w, r, op, true)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	var body struct {
		Title          *string `json:"title"`
		Archived       *bool   `json:"archived"`
		OwnerPrincipal string  `json:"owner_principal"`
		OwnerTenant    string  `json:"owner_tenant"`
	}
	bad := !decodeCollabBody(w, r, &body)
	p, ok := a.project(w, r, user, prn, op, id, true, body.OwnerPrincipal, body.OwnerTenant)
	if !ok {
		return
	}
	f := collabAuditFields{ProjectID: id, OwnerPrincipal: p.OwnerPrincipal}
	archive := body.Archived != nil && *body.Archived
	if bad || (body.Title == nil) == !archive || (body.Archived != nil && !*body.Archived) {
		a.invalid(w, r, user, op, "exactly one of title or archived:true is required", f)
		return
	}
	var (
		np  collab.Project
		err error
	)
	if archive {
		np, err = a.store.ArchiveProject(r.Context(), id, prn)
	} else {
		np, err = a.store.RenameProject(r.Context(), id, prn, *body.Title)
	}
	if err != nil {
		a.fail(w, r, user, op, err, collabResProject, collabCodeNotOwner, f)
		return
	}
	rev := np.AuthorityRevision
	f.RevisionAfter = &rev
	a.h.auditCollab(r, user, op, "succeeded", f)
	writeJSON(w, http.StatusOK, projectView(np))
}

func (a *collabAPI) requestInvitation(w http.ResponseWriter, r *http.Request) {
	const op = "invitation.request"
	user, prn, ok := a.h.collabCaller(w, r, op, true)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	var body struct {
		RecipientPrincipal string `json:"recipient_principal"`
		ExpiresAt          string `json:"expires_at"`
		IdempotencyKey     string `json:"idempotency_key"`
		OwnerPrincipal     string `json:"owner_principal"`
		OwnerTenant        string `json:"owner_tenant"`
	}
	bad := !decodeCollabBody(w, r, &body)
	p, ok := a.project(w, r, user, prn, op, id, true, body.OwnerPrincipal, body.OwnerTenant)
	if !ok {
		return
	}
	rev := p.AuthorityRevision
	f := collabAuditFields{ProjectID: id, OwnerPrincipal: p.OwnerPrincipal, RecipientPrincipal: body.RecipientPrincipal, RevisionObserved: &rev}
	exp, expOK := parseCollabExpiry(body.ExpiresAt)
	if bad || body.RecipientPrincipal == "" || body.IdempotencyKey == "" || !expOK {
		a.invalid(w, r, user, op, "recipient_principal, expires_at (RFC 3339) and idempotency_key are required", f)
		return
	}
	inv, err := a.store.RequestInvitation(r.Context(), id, prn, body.RecipientPrincipal, exp, body.IdempotencyKey)
	if err != nil {
		a.fail(w, r, user, op, err, collabResProject, collabCodeNotOwner, f)
		return
	}
	f.InvitationID = inv.ID
	a.h.auditCollab(r, user, op, "succeeded", f)
	v := invitationView(inv)
	v.DecideURL = auth.ConnectBaseURL + "/collab/invitations/" + inv.ID
	status := http.StatusCreated
	if inv.Replayed {
		status = http.StatusOK
	}
	writeJSON(w, status, v)
}

func (a *collabAPI) listInvitations(w http.ResponseWriter, r *http.Request) {
	user, prn, ok := a.h.collabCaller(w, r, "invitation.list", false)
	if !ok {
		return
	}
	is, err := a.store.ListInvitationsFor(r.Context(), prn)
	if err != nil {
		a.fail(w, r, user, "invitation.list", err, collabResInvitation, collabCodeWrongRecip, collabAuditFields{})
		return
	}
	out := make([]collabInvitationView, 0, len(is))
	for i := range is {
		out = append(out, invitationView(is[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"invitations": out})
}

func (a *collabAPI) revokeInvitation(w http.ResponseWriter, r *http.Request) {
	const op = "invitation.revoke"
	user, prn, ok := a.h.collabCaller(w, r, op, true)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	own, err := a.store.ListInvitationsFor(r.Context(), prn)
	if err != nil {
		a.fail(w, r, user, op, err, collabResInvitation, collabCodeNotOwner, collabAuditFields{InvitationID: id})
		return
	}
	var found *collab.Invitation
	for i := range own {
		if own[i].ID == id {
			found = &own[i]
			break
		}
	}
	if found == nil {
		a.fail(w, r, user, op, collab.ErrNotFound, collabResInvitation, collabCodeNotOwner, collabAuditFields{InvitationID: id})
		return
	}
	f := collabAuditFields{ProjectID: found.ProjectID, OwnerPrincipal: found.InviterPrincipal,
		RecipientPrincipal: found.RecipientPrincipal, InvitationID: id}
	if found.InviterPrincipal != prn {
		a.h.collabRefuse(w, r, user, op, http.StatusForbidden, collabCodeNotOwner, "only the inviter may revoke an invitation", f)
		return
	}
	inv, rev, err := a.store.RevokeInvitation(r.Context(), id, prn)
	if err != nil {
		a.fail(w, r, user, op, err, collabResInvitation, collabCodeNotOwner, f)
		return
	}
	f.RevisionAfter = &rev
	a.h.auditCollab(r, user, op, "succeeded", f)
	v := invitationView(inv)
	v.AuthorityRevision = &rev
	writeJSON(w, http.StatusOK, v)
}

func (a *collabAPI) declineInvitation(w http.ResponseWriter, r *http.Request) {
	const op = "invitation.decline"
	user, prn, ok := a.h.collabCaller(w, r, op, true)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	// No pre-read: ErrArchived must reach only the bound recipient, as the
	// store decides.
	inv, err := a.store.DeclineInvitation(r.Context(), id, prn)
	if err != nil {
		a.fail(w, r, user, op, err, collabResInvitation, collabCodeWrongRecip, collabAuditFields{InvitationID: id})
		return
	}
	a.h.auditCollab(r, user, op, "succeeded", collabAuditFields{ProjectID: inv.ProjectID,
		OwnerPrincipal: inv.InviterPrincipal, RecipientPrincipal: inv.RecipientPrincipal, InvitationID: id})
	writeJSON(w, http.StatusOK, invitationView(inv))
}

func (a *collabAPI) removeMember(w http.ResponseWriter, r *http.Request) {
	const op = "member.remove"
	user, prn, ok := a.h.collabCaller(w, r, op, true)
	if !ok {
		return
	}
	id, member := chi.URLParam(r, "id"), chi.URLParam(r, "prn")
	p, ok := a.project(w, r, user, prn, op, id, false, "", "")
	if !ok {
		return
	}
	rev0 := p.AuthorityRevision
	f := collabAuditFields{ProjectID: id, OwnerPrincipal: p.OwnerPrincipal, RecipientPrincipal: member, RevisionObserved: &rev0,
		Extra: map[string]string{"pending_invitations_revoked": "not_reported"}}
	if p.OwnerPrincipal != prn && member != prn {
		a.h.collabRefuse(w, r, user, op, http.StatusForbidden, collabCodeNotOwner, "only the owner may remove another member", f)
		return
	}
	rev, err := a.store.RemoveMember(r.Context(), id, member, prn)
	if err != nil {
		a.fail(w, r, user, op, err, collabResProject, collabCodeNotOwner, f)
		return
	}
	f.RevisionAfter = &rev
	a.h.auditCollab(r, user, op, "succeeded", f)
	writeJSON(w, http.StatusOK, map[string]any{"authority_revision": rev})
}

func (a *collabAPI) requestGrant(w http.ResponseWriter, r *http.Request) {
	const op = "grant.request"
	user, prn, ok := a.h.collabCaller(w, r, op, true)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	var body struct {
		GranteePrincipal string `json:"grantee_principal"`
		Operation        string `json:"operation"`
		ExpiresAt        string `json:"expires_at"`
		IdempotencyKey   string `json:"idempotency_key"`
		OwnerPrincipal   string `json:"owner_principal"`
		OwnerTenant      string `json:"owner_tenant"`
	}
	bad := !decodeCollabBody(w, r, &body)
	p, ok := a.project(w, r, user, prn, op, id, true, body.OwnerPrincipal, body.OwnerTenant)
	if !ok {
		return
	}
	rev := p.AuthorityRevision
	f := collabAuditFields{ProjectID: id, OwnerPrincipal: p.OwnerPrincipal, RecipientPrincipal: body.GranteePrincipal, RevisionObserved: &rev}
	exp, expOK := parseCollabExpiry(body.ExpiresAt)
	if bad || body.GranteePrincipal == "" || body.Operation == "" || body.IdempotencyKey == "" || !expOK {
		a.invalid(w, r, user, op, "grantee_principal, operation, expires_at (RFC 3339) and idempotency_key are required", f)
		return
	}
	g, err := a.store.RequestGrant(r.Context(), id, prn, body.GranteePrincipal, body.Operation, exp, body.IdempotencyKey)
	if err != nil {
		a.fail(w, r, user, op, err, collabResProject, collabCodeNotOwner, f)
		return
	}
	f.GrantID = g.ID
	a.h.auditCollab(r, user, op, "succeeded", f)
	v := grantView(g)
	v.DecideURL = auth.ConnectBaseURL + "/collab/grants/" + g.ID
	status := http.StatusCreated
	if g.Replayed {
		status = http.StatusOK
	}
	writeJSON(w, status, v)
}

func (a *collabAPI) listGrants(w http.ResponseWriter, r *http.Request) {
	user, prn, ok := a.h.collabCaller(w, r, "grant.list", false)
	if !ok {
		return
	}
	gs, err := a.store.ListGrantsFor(r.Context(), prn)
	if err != nil {
		a.fail(w, r, user, "grant.list", err, collabResGrant, collabCodeNotOwner, collabAuditFields{})
		return
	}
	out := make([]collabGrantView, 0, len(gs))
	for i := range gs {
		out = append(out, grantView(gs[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"grants": out})
}

func (a *collabAPI) revokeGrant(w http.ResponseWriter, r *http.Request) {
	const op = "grant.revoke"
	user, prn, ok := a.h.collabCaller(w, r, op, true)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	// A verified platform admin (the write check above excludes relayed and
	// delegated callers) revokes with break-glass; it creates and requests
	// nothing.
	admin := user.IsAdmin()
	f := collabAuditFields{GrantID: id}
	if admin {
		f.Extra = map[string]string{"admin_break_glass": "true"}
	}
	if !admin {
		own, err := a.store.ListGrantsFor(r.Context(), prn)
		if err != nil {
			a.fail(w, r, user, op, err, collabResGrant, collabCodeNotOwner, f)
			return
		}
		var found *collab.Grant
		for i := range own {
			if own[i].ID == id {
				found = &own[i]
				break
			}
		}
		if found == nil {
			a.fail(w, r, user, op, collab.ErrNotFound, collabResGrant, collabCodeNotOwner, f)
			return
		}
		f.ProjectID, f.RecipientPrincipal = found.ProjectID, found.GranteePrincipal
		if _, ok := a.project(w, r, user, prn, op, found.ProjectID, true, "", ""); !ok {
			return
		}
	}
	g, rev, err := a.store.RevokeGrant(r.Context(), id, prn, admin)
	if err != nil {
		a.fail(w, r, user, op, err, collabResGrant, collabCodeNotOwner, f)
		return
	}
	f.ProjectID, f.RecipientPrincipal, f.RevisionAfter = g.ProjectID, g.GranteePrincipal, &rev
	a.h.auditCollab(r, user, op, "succeeded", f)
	v := grantView(g)
	v.AuthorityRevision = &rev
	writeJSON(w, http.StatusOK, v)
}

func (a *collabAPI) access(w http.ResponseWriter, r *http.Request) {
	const op = "access.check"
	user, prn, ok := a.h.collabCaller(w, r, op, false)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	q := r.URL.Query()
	if q.Get("owner_principal") != "" || q.Get("owner_tenant") != "" {
		if _, ok := a.project(w, r, user, prn, op, id, false, q.Get("owner_principal"), q.Get("owner_tenant")); !ok {
			return
		}
	}
	d, err := a.store.Access(r.Context(), id, prn, q.Get("operation"), time.Now())
	if err != nil {
		a.fail(w, r, user, op, err, collabResProject, collabCodeNotOwner, collabAuditFields{ProjectID: id})
		return
	}
	if d.Reason == collab.ReasonProjectNotFound {
		a.fail(w, r, user, op, collab.ErrNotFound, collabResProject, collabCodeNotOwner, collabAuditFields{ProjectID: id})
		return
	}
	out := map[string]any{"allowed": d.Allowed, "authority_revision": d.AuthorityRevision}
	if d.Reason != "" {
		out["reason"] = string(d.Reason)
	}
	if d.GrantID != "" {
		out["grant_id"] = d.GrantID
	}
	if !d.ExpiresAt.IsZero() {
		out["expires_at"] = d.ExpiresAt
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *collabAPI) identity(w http.ResponseWriter, r *http.Request) {
	user, prn, ok := a.h.collabCaller(w, r, "identity.get", false)
	if !ok {
		return
	}
	name := user.ID
	if id, ok := user.Identity(); ok && id.Display != "" {
		name = id.Display
	}
	writeJSON(w, http.StatusOK, map[string]string{"principal_id": prn, "display_name": name})
}
