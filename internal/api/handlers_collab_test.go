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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"gopkg.in/yaml.v3"

	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/collab"
	"github.com/mctlhq/mctl-api/internal/gitops"
	"github.com/mctlhq/mctl-api/internal/openapi"
)

// collabView is a fake collabCallerView.
type collabView struct {
	connect      bool
	aud          []string
	identity     auth.Identity
	identityOK   bool
	prn          string
	unresolved   bool
	agent        bool
	acting       string
	delegating   string
	relaySurface string
	via          string
	admin        bool
}

func (v collabView) IsConnectAudience() bool         { return v.connect }
func (v collabView) TokenAudience() ([]string, bool) { return v.aud, len(v.aud) > 0 }
func (v collabView) Identity() (auth.Identity, bool) { return v.identity, v.identityOK }
func (v collabView) PrincipalID() string             { return v.prn }
func (v collabView) PrincipalUnresolved() bool       { return v.unresolved }
func (v collabView) IsAgent() bool                   { return v.agent }
func (v collabView) ActingPrincipal() string         { return v.acting }
func (v collabView) DelegatingAgent() (string, bool) { return v.delegating, v.delegating != "" }
func (v collabView) RelaySurface() (string, bool)    { return v.relaySurface, v.relaySurface != "" }
func (v collabView) ViaPrincipalID() string          { return v.via }
func (v collabView) IsAdmin() bool                   { return v.admin }

func goodCollabView() collabView {
	return collabView{connect: true, aud: []string{auth.ConnectResource},
		identity: auth.Identity{Kind: auth.KindHuman}, identityOK: true, prn: "prn_x"}
}

func TestCollabCallerRefusesNonConnectAudience(t *testing.T) {
	for name, mut := range map[string]func(*collabView){
		"not connect":    func(v *collabView) { v.connect = false },
		"no audience":    func(v *collabView) { v.aud = nil },
		"two audiences":  func(v *collabView) { v.aud = []string{auth.ConnectResource, "https://api.example"} },
		"other audience": func(v *collabView) { v.aud = []string{"https://api.example"} },
	} {
		v := goodCollabView()
		mut(&v)
		if st, code := decideCollabCaller(v, TenantAuthzPrincipal, false); st != 403 || code != "collab_audience_refused" {
			t.Errorf("%s = %d %s", name, st, code)
		}
	}
	if st, code := decideCollabCaller((*auth.User)(nil), TenantAuthzPrincipal, false); st != 403 || code != "collab_audience_refused" {
		t.Errorf("nil user = %d %s", st, code)
	}
	if st, _ := decideCollabCaller(goodCollabView(), TenantAuthzPrincipal, true); st != 0 {
		t.Errorf("good caller refused: %d", st)
	}
}

func TestCollabCallerRequiresPrincipalMode(t *testing.T) {
	for _, m := range []TenantAuthzMode{TenantAuthzLegacy, TenantAuthzShadow, ""} {
		if st, code := decideCollabCaller(goodCollabView(), m, false); st != 503 || code != "connect_unavailable" {
			t.Errorf("mode %q = %d %s", m, st, code)
		}
	}
}

func TestCollabCallerRefusesAgentRelayedDelegatedWrites(t *testing.T) {
	cases := map[string]func(*collabView){
		"T10a agent":      func(v *collabView) { v.agent = true },
		"T10b acting":     func(v *collabView) { v.acting = "prn_y" },
		"T10c delegating": func(v *collabView) { v.delegating = "agent" },
		"T10d relay":      func(v *collabView) { v.relaySurface = "telegram" },
		"T10e via":        func(v *collabView) { v.via = "prn_s" },
	}
	for name, mut := range cases {
		v := goodCollabView()
		mut(&v)
		if st, code := decideCollabCaller(v, TenantAuthzPrincipal, true); st != 403 || code != "collab_caller_refused" {
			t.Errorf("%s write = %d %s", name, st, code)
		}
	}
	// Non-human and unresolved principals.
	v := goodCollabView()
	v.identity.Kind = auth.KindService
	if st, code := decideCollabCaller(v, TenantAuthzPrincipal, false); st != 403 || code != "collab_caller_refused" {
		t.Errorf("service = %d %s", st, code)
	}
	v = goodCollabView()
	v.unresolved = true
	if st, code := decideCollabCaller(v, TenantAuthzPrincipal, false); st != 503 || code != "collab_principal_unavailable" {
		t.Errorf("unresolved = %d %s", st, code)
	}
	v = goodCollabView()
	v.prn = ""
	if st, _ := decideCollabCaller(v, TenantAuthzPrincipal, false); st != 503 {
		t.Errorf("empty principal = %d", st)
	}
}

func TestCollabErrorMappingCoversEveryStoreError(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "../collab/errors.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	ast.Inspect(f, func(n ast.Node) bool {
		if vs, ok := n.(*ast.ValueSpec); ok {
			for _, id := range vs.Names {
				if strings.HasPrefix(id.Name, "Err") {
					names = append(names, id.Name)
				}
			}
		}
		return true
	})
	want := map[string]struct {
		err    error
		status int
		code   string
	}{
		"ErrInvalid":                 {collab.ErrInvalid, 400, "collab_invalid"},
		"ErrNotFound":                {collab.ErrNotFound, 404, "collab_project_not_found"},
		"ErrNotOwner":                {collab.ErrNotOwner, 403, "collab_not_owner"},
		"ErrWrongSigner":             {collab.ErrWrongSigner, 403, "collab_wrong_recipient"},
		"ErrStateConflict":           {collab.ErrStateConflict, 409, "collab_state_conflict"},
		"ErrExpired":                 {collab.ErrExpired, 409, "collab_expired"},
		"ErrArchived":                {collab.ErrArchived, 409, "collab_project_archived"},
		"ErrSelfInvitation":          {collab.ErrSelfInvitation, 422, "collab_self_invitation"},
		"ErrSelfGrant":               {collab.ErrSelfGrant, 422, "collab_self_grant"},
		"ErrAlreadyMember":           {collab.ErrAlreadyMember, 409, "collab_already_member"},
		"ErrNotMember":               {collab.ErrNotMember, 409, "collab_not_member"},
		"ErrOperationNotAllowed":     {collab.ErrOperationNotAllowed, 422, "collab_operation_not_allowed"},
		"ErrGrantExists":             {collab.ErrGrantExists, 409, "collab_grant_exists"},
		"ErrIdempotencyConflict":     {collab.ErrIdempotencyConflict, 409, "collab_idempotency_conflict"},
		"ErrLimitProjects":           {collab.ErrLimitProjects, 409, "collab_limit_projects"},
		"ErrLimitPendingInvitations": {collab.ErrLimitPendingInvitations, 409, "collab_limit_pending_invitations"},
		"ErrLimitMembers":            {collab.ErrLimitMembers, 409, "collab_limit_members"},
		"ErrOwnerRoleUnavailable":    {collab.ErrOwnerRoleUnavailable, 503, "collab_role_unavailable"},
		"ErrAccessDenied":            {collab.ErrAccessDenied, 403, "collab_access_denied"},
		"ErrBusy":                    {collab.ErrBusy, 503, "collab_busy"},
		"ErrSnapshotNotFound":        {collab.ErrSnapshotNotFound, 404, "collab_snapshot_not_found"},
		"ErrSnapshotSuperseded":      {collab.ErrSnapshotSuperseded, 409, "collab_snapshot_superseded"},
		"ErrSnapshotUnavailable":     {collab.ErrSnapshotUnavailable, 503, "collab_snapshot_unavailable"},
		"ErrDigestMismatch":          {collab.ErrDigestMismatch, 409, "collab_digest_mismatch"},
		"ErrUnsafePath":              {collab.ErrUnsafePath, 422, "collab_unsafe_path"},
		"ErrProhibitedContent":       {collab.ErrProhibitedContent, 422, "collab_prohibited_content"},
		"ErrContentTooLarge":         {collab.ErrContentTooLarge, 413, "collab_content_too_large"},
		"ErrLimitSnapshots":          {collab.ErrLimitSnapshots, 409, "collab_limit_snapshots"},
		"ErrRequestNotFound":         {collab.ErrRequestNotFound, 404, "collab_request_not_found"},
		"ErrRequestClaimed":          {collab.ErrRequestClaimed, 409, "collab_request_claimed"},
		"ErrStaleFence":              {collab.ErrStaleFence, 409, "collab_stale_fence"},
		"ErrRequestClosed":           {collab.ErrRequestClosed, 409, "collab_request_closed"},
		"ErrAuthorityLost":           {collab.ErrAuthorityLost, 409, "collab_authority_lost"},
		"ErrCitationInvalid":         {collab.ErrCitationInvalid, 422, "collab_citation_invalid"},
		"ErrLimitRequests":           {collab.ErrLimitRequests, 429, "collab_limit_requests"},
		"ErrHopLimit":                {collab.ErrHopLimit, 409, "collab_hop_limit"},
	}
	if len(names) == 0 {
		t.Fatal("no Err* found in internal/collab/errors.go")
	}
	for _, n := range names {
		w, ok := want[n]
		if !ok {
			t.Errorf("%s has no mapping row", n)
			continue
		}
		st, code := collabErrorCode(fmt.Errorf("wrapped: %w", w.err), collabResProject, collabCodeWrongRecip)
		if st != w.status || code != w.code {
			t.Errorf("%s = %d %s, want %d %s", n, st, code, w.status, w.code)
		}
	}
	if st, code := collabErrorCode(errors.New("pq: secret detail"), collabResProject, ""); st != 503 || code != "collab_store_unavailable" {
		t.Errorf("unknown error = %d %s", st, code)
	}
	if _, code := collabErrorCode(collab.ErrNotFound, collabResInvitation, ""); code != "collab_invitation_not_found" {
		t.Errorf("invitation not found = %s", code)
	}
	if _, code := collabErrorCode(collab.ErrNotFound, collabResGrant, ""); code != "collab_grant_not_found" {
		t.Errorf("grant not found = %s", code)
	}
}

// fake store

type fakeCollab struct {
	mu    sync.Mutex
	calls []string

	project     collab.Project
	projectErr  error
	invitations []collab.Invitation
	grants      []collab.Grant
	decision    collab.Decision
	accessErr   error
	storeErr    error
	replayed    bool
	lastAdmin   bool
}

func (f *fakeCollab) rec(s string) { f.mu.Lock(); f.calls = append(f.calls, s); f.mu.Unlock() }
func (f *fakeCollab) writes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		if c != "GetProjectFor" && !strings.HasPrefix(c, "List") && c != "Access" {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeCollab) CreateProject(_ context.Context, owner, tenant, title string) (collab.Project, error) {
	f.rec("CreateProject")
	return collab.Project{ID: "p1", OwnerPrincipal: owner, OwnerTenant: tenant, Title: title, CreatedAt: time.Now()}, f.storeErr
}
func (f *fakeCollab) RenameProject(_ context.Context, id, _, title string) (collab.Project, error) {
	f.rec("RenameProject")
	p := f.project
	p.Title = title
	return p, f.storeErr
}
func (f *fakeCollab) ArchiveProject(_ context.Context, id, _ string) (collab.Project, error) {
	f.rec("ArchiveProject")
	p := f.project
	p.AuthorityRevision++
	return p, f.storeErr
}
func (f *fakeCollab) ListProjectsFor(context.Context, string) ([]collab.Project, error) {
	f.rec("ListProjectsFor")
	return nil, f.storeErr
}
func (f *fakeCollab) GetProjectFor(context.Context, string, string) (collab.Project, error) {
	f.rec("GetProjectFor")
	return f.project, f.projectErr
}
func (f *fakeCollab) RequestInvitation(_ context.Context, pid, inviter, recipient string, exp time.Time, _ string) (collab.Invitation, error) {
	f.rec("RequestInvitation")
	return collab.Invitation{ID: "inv1", ProjectID: pid, InviterPrincipal: inviter, RecipientPrincipal: recipient,
		State: collab.StatePendingOwner, ExpiresAt: exp, Replayed: f.replayed}, f.storeErr
}
func (f *fakeCollab) DeclineInvitation(_ context.Context, id, _ string) (collab.Invitation, error) {
	f.rec("DeclineInvitation")
	return collab.Invitation{ID: id}, f.storeErr
}
func (f *fakeCollab) RevokeInvitation(_ context.Context, id, _ string) (collab.Invitation, int64, error) {
	f.rec("RevokeInvitation")
	return collab.Invitation{ID: id}, 7, f.storeErr
}
func (f *fakeCollab) ListInvitationsFor(context.Context, string) ([]collab.Invitation, error) {
	f.rec("ListInvitationsFor")
	return f.invitations, f.storeErr
}
func (f *fakeCollab) RemoveMember(context.Context, string, string, string) (int64, error) {
	f.rec("RemoveMember")
	return 9, f.storeErr
}
func (f *fakeCollab) RequestGrant(_ context.Context, pid, _, grantee, op string, exp time.Time, _ string) (collab.Grant, error) {
	f.rec("RequestGrant")
	return collab.Grant{ID: "g1", ProjectID: pid, GranteePrincipal: grantee, Operation: op, ExpiresAt: exp, Replayed: f.replayed}, f.storeErr
}
func (f *fakeCollab) RevokeGrant(_ context.Context, id, _ string, admin bool) (collab.Grant, int64, error) {
	f.rec("RevokeGrant")
	f.lastAdmin = admin
	return collab.Grant{ID: id, ProjectID: "p1"}, 8, f.storeErr
}
func (f *fakeCollab) ListGrantsFor(context.Context, string) ([]collab.Grant, error) {
	f.rec("ListGrantsFor")
	return f.grants, f.storeErr
}
func (f *fakeCollab) Access(context.Context, string, string, string, time.Time) (collab.Decision, error) {
	f.rec("Access")
	return f.decision, f.accessErr
}

// harness

// collabRoles is the membership reader: roles are keyed "tenant|principal".
type collabRoles struct {
	roles map[string][][]string
	err   error
}

func (m collabRoles) TryNamespacesForPrincipal(string) (gitops.PrincipalMembership, bool, error) {
	return gitops.PrincipalMembership{}, false, nil
}

func (collabRoles) LoadPrincipalMembership() {}

func (m collabRoles) LoadedMemberRolesForPrincipal(ns, prn string) ([][]string, error) {
	return m.MemberRolesForPrincipal(ns, prn)
}

func (m collabRoles) MemberRolesForPrincipal(ns, prn string) ([][]string, error) {
	return m.roles[ns+"|"+prn], m.err
}

func prnOf(c byte) string { return "prn_" + strings.Repeat("0", 25) + string(c) }

var (
	collabA = prnOf('A')
	collabB = prnOf('B')
	collabC = prnOf('C')
	collabD = prnOf('D')
)

type collabAdmins struct{}

func (collabAdmins) PrincipalTenants(string) ([]string, []string, error) { return nil, nil, nil }

func forgeCollabToken(secret []byte, sub string, aud []string) string {
	enc := base64.RawURLEncoding
	hdr, _ := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	body, _ := json.Marshal(map[string]any{"iss": connectTestBase, "sub": sub, "pid": sub, "aud": aud, "groups": []string{},
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()})
	in := enc.EncodeToString(hdr) + "." + enc.EncodeToString(body)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(in))
	return in + "." + enc.EncodeToString(mac.Sum(nil))
}

type collabHarness struct {
	t      *testing.T
	router http.Handler
	store  *fakeCollab
	log    *audit.Logger
}

func newCollabHarness(t *testing.T, store *fakeCollab, roles collabRoles) *collabHarness {
	t.Helper()
	var cs CollabStore
	if store != nil {
		cs = store
	}
	h := newCollabHarnessWith(t, cs, roles)
	h.store = store
	return h
}

// newCollabHarnessWith builds the harness over any CollabStore (the real one in the Postgres tests).
func newCollabHarnessWith(t *testing.T, store CollabStore, roles interface {
	TryNamespacesForPrincipal(string) (gitops.PrincipalMembership, bool, error)
	MemberRolesForPrincipal(ns, prn string) ([][]string, error)
}, mods ...func(*Options)) *collabHarness {
	t.Helper()
	t.Setenv("AUTH_REQUIRED", "true")
	o := auth.NewOAuthServer(connectTestBase, "gh-client", "gh-secret", connectTestSecret,
		[]string{testClientRedirect}, auth.NewGitHubValidator(nil))
	o.SupportResource = connectTestSupport
	o.GlovoResource = auth.GlovoResourceIntended
	o.ConnectReady = true
	o.PrincipalMode = true
	pa := &auth.PrincipalAuthz{Members: collabAdmins{}, Admins: map[string]bool{collabD: true}}
	real := auth.Middleware(nil, nil, nil, o)
	mw := func(next http.Handler) http.Handler {
		rejected := real(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			u, err := o.ValidateJWT(tok)
			if err != nil {
				rejected.ServeHTTP(w, r)
				return
			}
			_ = pa.Apply(u)
			next.ServeHTTP(w, r.WithContext(auth.WithUser(r.Context(), u)))
		})
	}
	log := audit.NewLogger()
	opts := Options{OAuthServer: o, AuthMiddleware: mw, Connect: &ConnectRoutes{Ready: true}, AuditLog: log,
		TenantAuthzMode: TenantAuthzPrincipal, PrincipalMembership: roles,
		mcpHandler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })}
	if store != nil {
		opts.CollabStore = store
	}
	for _, mod := range mods {
		mod(&opts)
	}
	return &collabHarness{t: t, router: NewRouter(opts), log: log}
}

func (h *collabHarness) token(prn string) string {
	return forgeCollabToken(connectTestSecret, prn, []string{auth.ConnectResource})
}

func (h *collabHarness) do(prn, method, path, body string) *httptest.ResponseRecorder {
	h.t.Helper()
	return h.doTok(h.token(prn), method, path, body)
}

func (h *collabHarness) doTok(tok, method, path, body string) *httptest.ResponseRecorder {
	h.t.Helper()
	req := httptest.NewRequest(method, "/api/v1/collab"+path, strings.NewReader(body))
	req.Host = auth.ConnectHost
	req.RemoteAddr = "127.0.0.1:5000"
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.router.ServeHTTP(rec, req)
	return rec
}

func collabCode(rec *httptest.ResponseRecorder) string {
	var b struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &b)
	return b.Code
}

func (h *collabHarness) lastAudit() audit.Entry {
	es := h.log.List(50)
	if len(es) == 0 {
		h.t.Fatal("no audit entry")
	}
	return es[0]
}

func ownedProject() collab.Project {
	return collab.Project{ID: "p1", OwnerPrincipal: collabA, OwnerTenant: "ta", Title: "t", AuthorityRevision: 3}
}

const futureExp = `"expires_at":"2099-01-01T00:00:00Z"`

func TestCollabCreateProject(t *testing.T) {
	st := &fakeCollab{}
	h := newCollabHarness(t, st, collabRoles{roles: map[string][][]string{
		"ta|" + collabA: {{"owner"}}, "ta|" + collabD: {{"owner"}}, "tb|" + collabB: {{"developer"}}}})
	rec := h.do(collabA, "POST", "/projects", `{"tenant":"ta","title":"x","owner_principal":"`+collabC+`","owner_tenant":"tc"}`)
	if rec.Code != 201 {
		t.Fatalf("create = %d %s", rec.Code, rec.Body.String())
	}
	var p collabProjectView
	_ = json.Unmarshal(rec.Body.Bytes(), &p)
	if p.OwnerPrincipal != collabA || p.OwnerTenant != "ta" {
		t.Fatalf("owner forged: %+v", p)
	}
	// not the owner of tc, and only a developer of tb.
	for _, c := range []struct{ prn, tenant string }{{collabA, "tc"}, {collabB, "tb"}} {
		rec := h.do(c.prn, "POST", "/projects", `{"tenant":"`+c.tenant+`","title":"x"}`)
		if rec.Code != 403 || collabCode(rec) != "tenant_role_forbidden" {
			t.Fatalf("%s = %d %s", c.tenant, rec.Code, rec.Body.String())
		}
	}
	if e := h.lastAudit(); e.Status != "denied" || e.RefusalCode != "tenant_role_forbidden" {
		t.Fatalf("audit = %+v", e)
	}
	// An admin has no pass, even where the role would be read as owner.
	h2 := newCollabHarness(t, st, collabRoles{})
	n := len(st.writes())
	if rec := h2.do(collabD, "POST", "/projects", `{"tenant":"ta","title":"x"}`); rec.Code != 403 {
		t.Fatalf("admin create = %d", rec.Code)
	}
	if len(st.writes()) != n {
		t.Fatal("admin reached the store")
	}
	// An unreadable role is 503, never allow.
	h3 := newCollabHarness(t, st, collabRoles{err: errors.New("checkout missing")})
	rec = h3.do(collabA, "POST", "/projects", `{"tenant":"ta","title":"x"}`)
	if rec.Code != 503 || collabCode(rec) != "collab_role_unavailable" || strings.Contains(rec.Body.String(), "checkout") {
		t.Fatalf("unreadable = %d %s", rec.Code, rec.Body.String())
	}
	if len(st.writes()) != n {
		t.Fatal("store reached on unreadable role")
	}
}

func TestCollabOwnerOnlyWritesNeverReachStore(t *testing.T) {
	routes := map[string][2]string{
		"PATCH project":       {"PATCH", `/projects/p1`},
		"POST invitations":    {"POST", `/projects/p1/invitations`},
		"POST grants":         {"POST", `/projects/p1/grants`},
		"DELETE invitation":   {"DELETE", `/invitations/i1`},
		"DELETE grant":        {"DELETE", `/grants/g1`},
		"DELETE other member": {"DELETE", `/projects/p1/members/` + collabC},
	}
	body := `{"title":"n","recipient_principal":"` + collabC + `","grantee_principal":"` + collabC + `","operation":"agent.context.query",` + futureExp + `,"idempotency_key":"k"}`
	for name, rt := range routes {
		t.Run(name, func(t *testing.T) {
			st := &fakeCollab{project: ownedProject(),
				invitations: []collab.Invitation{{ID: "i1", ProjectID: "p1", InviterPrincipal: collabA, RecipientPrincipal: collabB}},
				grants:      []collab.Grant{{ID: "g1", ProjectID: "p1", GranteePrincipal: collabB}}}
			h := newCollabHarness(t, st, collabRoles{})
			rec := h.do(collabB, rt[0], rt[1], body) // B is a member, not the owner
			if rec.Code != 403 || collabCode(rec) != "collab_not_owner" {
				t.Fatalf("= %d %s", rec.Code, rec.Body.String())
			}
			if w := st.writes(); len(w) != 0 {
				t.Fatalf("store write reached: %v", w)
			}
			if e := h.lastAudit(); e.Status != "denied" || e.RefusalCode != "collab_not_owner" {
				t.Fatalf("audit = %+v", e)
			}
		})
	}
}

func TestCollabStrangerGets404(t *testing.T) {
	st := &fakeCollab{projectErr: collab.ErrNotFound}
	h := newCollabHarness(t, st, collabRoles{})
	for _, rt := range [][2]string{{"GET", "/projects/p1"}, {"PATCH", "/projects/p1"}, {"POST", "/projects/p1/invitations"},
		{"POST", "/projects/p1/grants"}, {"DELETE", "/projects/p1/members/" + collabA}} {
		rec := h.do(collabC, rt[0], rt[1], `{"title":"x"}`)
		if rec.Code != 404 || collabCode(rec) != "collab_project_not_found" {
			t.Errorf("%s %s = %d %s", rt[0], rt[1], rec.Code, rec.Body.String())
		}
	}
	if w := st.writes(); len(w) != 0 {
		t.Fatalf("writes: %v", w)
	}
}

func TestCollabForgedOwnerFieldIs404(t *testing.T) {
	st := &fakeCollab{project: ownedProject()}
	h := newCollabHarness(t, st, collabRoles{})
	rec := h.do(collabA, "PATCH", "/projects/p1", `{"title":"x","owner_principal":"`+collabC+`"}`)
	if rec.Code != 404 {
		t.Fatalf("= %d %s", rec.Code, rec.Body.String())
	}
	rec = h.do(collabA, "GET", "/projects/p1?owner_tenant=other", "")
	if rec.Code != 404 {
		t.Fatalf("= %d", rec.Code)
	}
	if len(st.writes()) != 0 {
		t.Fatal("write reached store")
	}
}

func TestCollabInvitationAndGrantRequests(t *testing.T) {
	st := &fakeCollab{project: ownedProject()}
	h := newCollabHarness(t, st, collabRoles{})
	body := `{"recipient_principal":"` + collabB + `",` + futureExp + `,"idempotency_key":"k"}`
	rec := h.do(collabA, "POST", "/projects/p1/invitations", body)
	if rec.Code != 201 {
		t.Fatalf("= %d %s", rec.Code, rec.Body.String())
	}
	var v collabInvitationView
	_ = json.Unmarshal(rec.Body.Bytes(), &v)
	if v.DecideURL != "https://connect.mctl.ai/collab/invitations/inv1" {
		t.Fatalf("decide_url = %q", v.DecideURL)
	}
	e := h.lastAudit()
	if e.Operation != "collab.invitation.request" || e.Parameters["caller_principal"] != collabA ||
		e.Parameters["owner_principal"] != collabA || e.Parameters["recipient_principal"] != collabB ||
		e.Parameters["project_id"] != "p1" || e.Parameters["authority_revision_observed"] != "3" {
		t.Fatalf("audit = %+v", e)
	}
	st.replayed = true
	if rec := h.do(collabA, "POST", "/projects/p1/invitations", body); rec.Code != 200 {
		t.Fatalf("replay = %d", rec.Code)
	}
	// missing key and expiry
	if rec := h.do(collabA, "POST", "/projects/p1/invitations", `{"recipient_principal":"x"}`); rec.Code != 400 || collabCode(rec) != "collab_invalid" {
		t.Fatalf("invalid = %d %s", rec.Code, rec.Body.String())
	}
	gbody := `{"grantee_principal":"` + collabB + `","operation":"agent.context.query",` + futureExp + `,"idempotency_key":"k2"}`
	st.replayed = false
	rec = h.do(collabA, "POST", "/projects/p1/grants", gbody)
	var g collabGrantView
	_ = json.Unmarshal(rec.Body.Bytes(), &g)
	if rec.Code != 201 || g.DecideURL != "https://connect.mctl.ai/collab/grants/g1" {
		t.Fatalf("grant = %d %s", rec.Code, rec.Body.String())
	}
	st.storeErr = collab.ErrOperationNotAllowed
	if rec := h.do(collabA, "POST", "/projects/p1/grants", gbody); rec.Code != 422 || collabCode(rec) != "collab_operation_not_allowed" {
		t.Fatalf("op = %d %s", rec.Code, rec.Body.String())
	}
	// decide_url ignores the Host header.
	st.storeErr = nil
	req := httptest.NewRequest("POST", "/api/v1/collab/projects/p1/grants", strings.NewReader(gbody))
	req.Host = auth.ConnectHost
	req.Header.Set("X-Forwarded-Host", "evil.example")
	req.Header.Set("Authorization", "Bearer "+h.token(collabA))
	rr := httptest.NewRecorder()
	h.router.ServeHTTP(rr, req)
	if strings.Contains(rr.Body.String(), "evil.example") {
		t.Fatal("decide_url built from a header")
	}
}

func TestCollabDeclineWrongRecipientAudited(t *testing.T) {
	st := &fakeCollab{storeErr: collab.ErrWrongSigner}
	h := newCollabHarness(t, st, collabRoles{})
	rec := h.do(collabC, "POST", "/invitations/i1/decline", "")
	if rec.Code != 403 || collabCode(rec) != "collab_wrong_recipient" {
		t.Fatalf("= %d %s", rec.Code, rec.Body.String())
	}
	if e := h.lastAudit(); e.Status != "denied" || e.RefusalCode != "collab_wrong_recipient" || e.Parameters["caller_principal"] != collabC {
		t.Fatalf("audit = %+v", e)
	}
	if c := st.calls; len(c) != 1 || c[0] != "DeclineInvitation" {
		t.Fatalf("calls = %v (decline must not pre-read)", c)
	}
}

func TestCollabMemberRemoveAndLeave(t *testing.T) {
	st := &fakeCollab{project: ownedProject()}
	h := newCollabHarness(t, st, collabRoles{})
	if rec := h.do(collabB, "DELETE", "/projects/p1/members/"+collabB, ""); rec.Code != 200 {
		t.Fatalf("leave = %d %s", rec.Code, rec.Body.String())
	}
	e := h.lastAudit()
	if e.Parameters["pending_invitations_revoked"] != "not_reported" || e.Parameters["authority_revision"] != "9" {
		t.Fatalf("audit = %+v", e)
	}
}

func TestCollabGrantRevoke(t *testing.T) {
	st := &fakeCollab{project: ownedProject(), grants: []collab.Grant{{ID: "g1", ProjectID: "p1", GranteePrincipal: collabB}}}
	h := newCollabHarness(t, st, collabRoles{})
	if rec := h.do(collabA, "DELETE", "/grants/g1", ""); rec.Code != 200 || st.lastAdmin {
		t.Fatalf("owner revoke = %d admin=%v", rec.Code, st.lastAdmin)
	}
	// C's own list does not hold the grant.
	all := st.grants
	st.grants = nil
	if rec := h.do(collabC, "DELETE", "/grants/g1", ""); rec.Code != 404 {
		t.Fatalf("stranger revoke = %d", rec.Code)
	}
	st.grants = all
	if rec := h.do(collabD, "DELETE", "/grants/g1", ""); rec.Code != 200 || !st.lastAdmin {
		t.Fatalf("admin revoke = %d admin=%v", rec.Code, st.lastAdmin)
	}
	if e := h.lastAudit(); e.Parameters["admin_break_glass"] != "true" || e.Parameters["authority_revision"] != "8" {
		t.Fatalf("audit = %+v", e)
	}
	// An admin may not request an invitation or a grant on a project it cannot see.
	st.projectErr = collab.ErrNotFound
	n := len(st.writes())
	for _, p := range []string{"/projects/p1/invitations", "/projects/p1/grants"} {
		if rec := h.do(collabD, "POST", p, `{}`); rec.Code != 404 {
			t.Fatalf("admin %s = %d", p, rec.Code)
		}
	}
	if len(st.writes()) != n {
		t.Fatal("admin request reached the store")
	}
}

func TestCollabAccessAndIdentity(t *testing.T) {
	st := &fakeCollab{decision: collab.Decision{Allowed: true, AuthorityRevision: 5, GrantID: "g1", ExpiresAt: time.Now()}}
	h := newCollabHarness(t, st, collabRoles{})
	rec := h.do(collabB, "GET", "/projects/p1/access?operation=agent.context.query", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"allowed":true`) {
		t.Fatalf("= %d %s", rec.Code, rec.Body.String())
	}
	st.decision = collab.Decision{Reason: collab.ReasonNoGrant, AuthorityRevision: 5}
	if rec := h.do(collabB, "GET", "/projects/p1/access?operation=x", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"reason":"no_grant"`) {
		t.Fatalf("= %d %s", rec.Code, rec.Body.String())
	}
	st.decision = collab.Decision{Reason: collab.ReasonProjectNotFound}
	if rec := h.do(collabC, "GET", "/projects/p1/access?operation=x", ""); rec.Code != 404 {
		t.Fatalf("= %d", rec.Code)
	}
	st.accessErr = fmt.Errorf("read: %w", collab.ErrOwnerRoleUnavailable)
	if rec := h.do(collabB, "GET", "/projects/p1/access?operation=x", ""); rec.Code != 503 || collabCode(rec) != "collab_role_unavailable" || strings.Contains(rec.Body.String(), `"allowed":true`) {
		t.Fatalf("= %d %s", rec.Code, rec.Body.String())
	}
	st.accessErr = errors.New("db password=hunter2")
	rec = h.do(collabB, "GET", "/projects/p1/access?operation=x", "")
	if rec.Code != 503 || collabCode(rec) != "collab_store_unavailable" || strings.Contains(rec.Body.String(), "hunter2") {
		t.Fatalf("= %d %s", rec.Code, rec.Body.String())
	}
	rec = h.do(collabB, "GET", "/identity", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), collabB) {
		t.Fatalf("identity = %d %s", rec.Code, rec.Body.String())
	}
}

func TestCollabForeignAudienceTokensRefused(t *testing.T) {
	st := &fakeCollab{project: ownedProject()}
	h := newCollabHarness(t, st, collabRoles{})
	for name, aud := range map[string][]string{
		"default":         {connectTestBase},
		"support":         {connectTestSupport},
		"glovo":           {auth.GlovoResourceIntended},
		"connect+default": {auth.ConnectResource, connectTestBase},
		"aud-less":        nil,
	} {
		tok := forgeCollabToken(connectTestSecret, collabA, aud)
		for _, rt := range [][2]string{{"GET", "/projects"}, {"POST", "/projects/p1/grants"}, {"GET", "/identity"}} {
			rec := h.doTok(tok, rt[0], rt[1], `{}`)
			if rec.Code < 400 || rec.Code == 404 {
				t.Errorf("%s %s %s = %d", name, rt[0], rt[1], rec.Code)
			}
		}
	}
	if len(st.calls) != 0 {
		t.Fatalf("store called: %v", st.calls)
	}
}

func TestCollabAvailability(t *testing.T) {
	// Ready without a store: 404.
	h := newCollabHarness(t, nil, collabRoles{})
	if rec := h.do(collabA, "GET", "/projects", ""); rec.Code != 404 {
		t.Fatalf("no store = %d", rec.Code)
	}
	// Another host: 404, no store call.
	st := &fakeCollab{}
	h = newCollabHarness(t, st, collabRoles{})
	req := httptest.NewRequest("GET", "/api/v1/collab/projects", nil)
	req.Host = "api.example"
	req.Header.Set("Authorization", "Bearer "+h.token(collabA))
	rr := httptest.NewRecorder()
	h.router.ServeHTTP(rr, req)
	if rr.Code != 404 || len(st.calls) != 0 {
		t.Fatalf("main host = %d calls %v", rr.Code, st.calls)
	}
	// The main router carries no collab route, and the collab router no
	// confirm or accept route.
	_ = chi.Walk(h.router.(chi.Routes), func(_, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if strings.HasPrefix(route, "/api/v1/collab") {
			t.Errorf("main router has %s", route)
		}
		return nil
	})
	for _, rt := range collabRouteList(t, st) {
		if strings.Contains(rt, "confirm") || strings.Contains(rt, "accept") {
			t.Errorf("route %s confirms or accepts", rt)
		}
	}
}

func TestCollabNotPrincipalMode(t *testing.T) {
	st := &fakeCollab{}
	h := newCollabHarness(t, st, collabRoles{})
	hh := &Handlers{opts: Options{TenantAuthzMode: TenantAuthzLegacy, AuditLog: audit.NewLogger()}}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/v1/collab/projects", nil)
	hh.collabRoutes(st).ServeHTTP(rec, req)
	if rec.Code != 503 || collabCode(rec) != "connect_unavailable" || len(st.calls) != 0 {
		t.Fatalf("= %d %s calls %v", rec.Code, rec.Body.String(), st.calls)
	}
	_ = h
}

func TestCollabPerUserRateLimit(t *testing.T) {
	st := &fakeCollab{}
	h := newCollabHarness(t, st, collabRoles{})
	for _, prn := range []string{collabA, collabB} {
		limited, ok := 0, 0
		for i := 0; i < 150; i++ {
			rec := h.do(prn, "GET", "/identity", "")
			switch rec.Code {
			case 429:
				if collabCode(rec) != "collab_rate_limited" {
					t.Fatalf("429 code = %s", collabCode(rec))
				}
				limited++
			case 200:
				ok++
			default:
				t.Fatalf("= %d %s", rec.Code, rec.Body.String())
			}
		}
		if ok != collabPerUserLimit || limited != 150-collabPerUserLimit {
			t.Fatalf("%s: ok=%d limited=%d", prn, ok, limited)
		}
	}
}

// collabBaseRouteCount is the number of routes with every feature off.
const collabBaseRouteCount = 14

// collabRouteList lists "METHOD path" of collabRoutes with every feature
// mounted over a fake service.
func collabRouteList(t *testing.T, st CollabStore) []string {
	t.Helper()
	return collabRouteListWith(t, st, Options{CollabSnapshots: &fakeCollabSnapshots{}, CollabInbox: &fakeCollabInbox{}})
}

func collabRouteListWith(t *testing.T, st CollabStore, opts Options) []string {
	t.Helper()
	h := &Handlers{opts: opts}
	var out []string
	err := chi.Walk(h.collabRoutes(st).(chi.Routes), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		out = append(out, strings.ToLower(method)+" "+strings.TrimSuffix(route, "/"))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCollabOpenAPIParity(t *testing.T) {
	var doc struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(openapi.Spec, &doc); err != nil {
		t.Fatal(err)
	}
	spec := map[string]bool{}
	for p, ms := range doc.Paths {
		if strings.HasPrefix(p, "/api/v1/collab") {
			for m := range ms {
				spec[m+" "+p] = true
			}
		}
	}
	routes := map[string]bool{}
	for _, r := range collabRouteList(t, &fakeCollab{}) {
		routes[r] = true
	}
	if want := collabBaseRouteCount + collabSnapshotRouteCount + collabInboxRouteCount; len(routes) != want {
		t.Errorf("routes = %d, want %d: %v", len(routes), want, routes)
	}
	for r := range routes {
		if !spec[r] {
			t.Errorf("route %s missing in OpenAPI", r)
		}
	}
	for s := range spec {
		if !routes[s] {
			t.Errorf("OpenAPI %s has no route", s)
		}
	}
}

// With no feature service the collaboration router is the M1 surface.
func TestCollabRoutesWithFeaturesOff(t *testing.T) {
	if got := collabRouteListWith(t, &fakeCollab{}, Options{}); len(got) != 14 {
		t.Fatalf("routes with features off = %d, want 14: %v", len(got), got)
	}
}
