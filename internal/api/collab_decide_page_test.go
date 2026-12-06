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
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/collab"
)

const (
	cpOwner     = "prn_00000000000000000000000001"
	cpRecipient = "prn_00000000000000000000000002"
	cpStranger  = "prn_00000000000000000000000003"
	cpAdmin     = "prn_00000000000000000000000004"
	cpInvID     = "cinv_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	cpGrantID   = "cgr_01ARZ3NDEKTSV4RRFFQ69G5FAV"
)

// memFlow is an in-memory flow store with atomic Take.
type memFlow struct {
	mu  sync.Mutex
	m   map[string][]byte
	err error
}

func (f *memFlow) Put(_ context.Context, kind, key string, b []byte, _ time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	if f.m == nil {
		f.m = map[string][]byte{}
	}
	f.m[kind+"|"+key] = b
	return nil
}

func (f *memFlow) Take(_ context.Context, kind, key string) ([]byte, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, false, f.err
	}
	b, ok := f.m[kind+"|"+key]
	delete(f.m, kind+"|"+key)
	return b, ok, nil
}

func (f *memFlow) GC(context.Context) error { return nil }

// pageStore is an in-memory CollabPageStore that records writes.
type pageStore struct {
	mu       sync.Mutex
	inv      collab.InvitationDetail
	grant    collab.GrantDetail
	writes   []string
	writeErr error
	readErr  error
}

func (s *pageStore) GetInvitationFor(_ context.Context, id, signer string) (collab.InvitationDetail, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readErr != nil {
		return collab.InvitationDetail{}, s.readErr
	}
	if id != s.inv.ID {
		return collab.InvitationDetail{}, collab.ErrNotFound
	}
	if signer != s.inv.InviterPrincipal && signer != s.inv.RecipientPrincipal {
		return collab.InvitationDetail{}, collab.ErrWrongSigner
	}
	return s.inv, nil
}

func (s *pageStore) GetGrantFor(_ context.Context, id, signer string) (collab.GrantDetail, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id != s.grant.ID {
		return collab.GrantDetail{}, collab.ErrNotFound
	}
	if signer != s.grant.Project.OwnerPrincipal {
		return collab.GrantDetail{}, collab.ErrWrongSigner
	}
	return s.grant, nil
}

func (s *pageStore) write(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes = append(s.writes, name)
	return s.writeErr
}

func (s *pageStore) ConfirmInvitation(_ context.Context, id, signer string) (collab.Invitation, error) {
	return collab.Invitation{}, s.write("confirm-invitation:" + signer)
}
func (s *pageStore) AcceptInvitation(_ context.Context, id, signer string) (collab.Invitation, error) {
	return collab.Invitation{}, s.write("accept:" + signer)
}
func (s *pageStore) DeclineInvitation(_ context.Context, id, signer string) (collab.Invitation, error) {
	return collab.Invitation{}, s.write("decline:" + signer)
}
func (s *pageStore) ConfirmGrant(_ context.Context, id, signer string) (collab.Grant, error) {
	return collab.Grant{}, s.write("confirm-grant:" + signer)
}

func (s *pageStore) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.writes)
}

type collabPageEnv struct {
	t     *testing.T
	idp   *fakeIdP
	store *pageStore
	flow  *memFlow
	opts  *CollabPagesOptions
	h     *Handlers
	page  http.Handler
	now   time.Time
}

func newCollabPageEnv(t *testing.T) *collabPageEnv {
	t.Helper()
	e := &collabPageEnv{t: t, flow: &memFlow{}, now: time.Now()}
	e.idp = newFakeIdP(t)
	e.idp.clientID, e.idp.clientSecret = "collab-client", "collab-secret"
	e.idp.redirectURI = auth.ConnectBaseURL + collabCallbackPath
	proj := collab.ProjectFacts{ID: "cprj_01ARZ3NDEKTSV4RRFFQ69G5FAV", Title: "Synthetic project", OwnerPrincipal: cpOwner, OwnerTenant: "acme", AuthorityRevision: 4}
	e.store = &pageStore{
		inv: collab.InvitationDetail{Invitation: collab.Invitation{ID: cpInvID, InviterPrincipal: cpOwner, RecipientPrincipal: cpRecipient,
			State: collab.StatePendingOwner, EffectiveState: collab.StatePendingOwner, ExpiresAt: e.now.Add(time.Hour)}, Project: proj},
		grant: collab.GrantDetail{Grant: collab.Grant{ID: cpGrantID, GranteePrincipal: cpRecipient, Operation: "query",
			State: collab.StatePendingOwner, EffectiveState: collab.StatePendingOwner, ExpiresAt: e.now.Add(time.Hour)}, Project: proj},
	}
	e.opts = &CollabPagesOptions{
		ProviderName: "zitadel", Issuer: e.idp.srv.URL, ClientID: "collab-client", ClientSecret: "collab-secret",
		Principals: &fakeSignInPrincipals{ids: map[string]string{"z-owner": cpOwner, "z-recipient": cpRecipient, "z-stranger": cpStranger, "z-admin": cpAdmin}},
		Authz:      &auth.PrincipalAuthz{Admins: map[string]bool{cpAdmin: true}, Members: noTenants{}},
		Flow:       e.flow, Store: e.store, clock: func() time.Time { return e.now },
	}
	e.h = &Handlers{opts: Options{TenantAuthzMode: TenantAuthzPrincipal, CollabPages: e.opts}}
	e.page = e.h.collabPageRoutes()
	return e
}

func (e *collabPageEnv) send(method, target string, ck *http.Cookie, form url.Values) *httptest.ResponseRecorder {
	var req *http.Request
	if form != nil {
		req = httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	if ck != nil {
		req.AddCookie(ck)
	}
	rec := httptest.NewRecorder()
	e.page.ServeHTTP(rec, req)
	return rec
}

var collabField = regexp.MustCompile(`name="(challenge|csrf)" value="([^"]+)"`)

// signIn starts and completes the sign-in as subject.
func (e *collabPageEnv) signIn(kind, id, subject string) (*httptest.ResponseRecorder, *http.Cookie, url.Values) {
	e.t.Helper()
	start := e.send(http.MethodPost, collabStartPath, nil, url.Values{"kind": {kind}, "id": {id}})
	if start.Code != http.StatusSeeOther {
		e.t.Fatalf("start = %d %s", start.Code, start.Body.String())
	}
	var ck *http.Cookie
	for _, c := range start.Result().Cookies() {
		if c.Name == "__Host-mctl_collab_page" {
			ck = c
		}
	}
	if ck == nil || !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteLaxMode || ck.Path != "/" || ck.Domain != "" {
		e.t.Fatalf("cookie = %+v", ck)
	}
	u, _ := url.Parse(start.Header().Get("Location"))
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("prompt") != "login" || q.Get("max_age") != "0" ||
		q.Get("nonce") == "" || q.Get("redirect_uri") != "https://connect.mctl.ai/collab/callback" {
		e.t.Fatalf("authorize URL %s", u)
	}
	e.idp.mu.Lock()
	e.idp.challenge, e.idp.nonce = q.Get("code_challenge"), q.Get("nonce")
	e.idp.extra = map[string]any{"sub": subject}
	e.idp.mu.Unlock()
	rec := e.send(http.MethodGet, collabCallbackPath+"?code=z-code&state="+url.QueryEscape(q.Get("state")), ck, nil)
	form := url.Values{}
	for _, m := range collabField.FindAllStringSubmatch(rec.Body.String(), -1) {
		form.Set(m[1], html.UnescapeString(m[2]))
	}
	return rec, ck, form
}

func (e *collabPageEnv) confirm(ck *http.Cookie, form url.Values, decision string) *httptest.ResponseRecorder {
	return e.send(http.MethodPost, collabConfirmPath, ck, url.Values{
		"challenge": {form.Get("challenge")}, "csrf": {form.Get("csrf")}, "decision": {decision}})
}

func TestCollabPageHappyPaths(t *testing.T) {
	cases := []struct{ name, kind, id, subject, decision, write string }{
		{"inviter confirms", "invitation", cpInvID, "z-owner", "confirm", "confirm-invitation:" + cpOwner},
		{"recipient declines pending owner", "invitation", cpInvID, "z-recipient", "decline", "decline:" + cpRecipient},
		{"owner confirms grant", "grant", cpGrantID, "z-owner", "confirm", "confirm-grant:" + cpOwner},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newCollabPageEnv(t)
			rec, ck, form := e.signIn(c.kind, c.id, c.subject)
			if rec.Code != http.StatusOK || form.Get("challenge") == "" {
				t.Fatalf("callback = %d %s", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
				t.Fatal("csp")
			}
			if got := e.confirm(ck, form, c.decision); got.Code != http.StatusOK {
				t.Fatalf("confirm = %d %s", got.Code, got.Body.String())
			}
			if len(e.store.writes) != 1 || e.store.writes[0] != c.write {
				t.Fatalf("writes = %v", e.store.writes)
			}
		})
	}
}

func TestCollabPageRecipientAccepts(t *testing.T) {
	e := newCollabPageEnv(t)
	e.store.inv.State, e.store.inv.EffectiveState = collab.StatePendingRecipient, collab.StatePendingRecipient
	rec, ck, form := e.signIn("invitation", cpInvID, "z-recipient")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `value="accept"`) {
		t.Fatalf("callback = %d %s", rec.Code, rec.Body.String())
	}
	if got := e.confirm(ck, form, "accept"); got.Code != http.StatusOK || e.store.writes[0] != "accept:"+cpRecipient {
		t.Fatalf("confirm = %d %v", got.Code, e.store.writes)
	}
}

func TestCollabPageWrongSignerIndistinguishable(t *testing.T) {
	e := newCollabPageEnv(t)
	unknown, _, _ := e.signIn("invitation", "cinv_01ARZ3NDEKTSV4RRFFQ69G5FAW", "z-owner")
	if unknown.Code != http.StatusNotFound {
		t.Fatalf("unknown = %d", unknown.Code)
	}
	for _, s := range []string{"z-stranger", "z-admin"} {
		rec, _, _ := e.signIn("invitation", cpInvID, s)
		if rec.Code != http.StatusNotFound || rec.Body.String() != unknown.Body.String() {
			t.Fatalf("%s: %d differs from unknown", s, rec.Code)
		}
	}
	// A grantee, not the owner, on a grant.
	rec, _, _ := e.signIn("grant", cpGrantID, "z-recipient")
	if rec.Code != http.StatusNotFound || rec.Body.String() != unknown.Body.String() {
		t.Fatalf("grantee: %d", rec.Code)
	}
	// Archived project for a non-bound signer is the same page.
	e.store.inv.Project.Archived = true
	rec, _, _ = e.signIn("invitation", cpInvID, "z-stranger")
	if rec.Code != http.StatusNotFound || rec.Body.String() != unknown.Body.String() {
		t.Fatalf("archived stranger: %d", rec.Code)
	}
	rec, _, form := e.signIn("invitation", cpInvID, "z-owner")
	if rec.Code != http.StatusConflict || form.Get("challenge") != "" {
		t.Fatalf("archived bound = %d", rec.Code)
	}
	if e.store.count() != 0 {
		t.Fatal("something was written")
	}
}

func TestCollabPageReplayAndBrowserBinding(t *testing.T) {
	e := newCollabPageEnv(t)
	_, ck, form := e.signIn("invitation", cpInvID, "z-owner")
	other := &http.Cookie{Name: ck.Name, Value: "other"}
	if got := e.confirm(other, form, "confirm"); got.Code != http.StatusBadRequest {
		t.Fatalf("other browser = %d", got.Code)
	}
	if got := e.confirm(ck, form, "confirm"); got.Code != http.StatusOK {
		t.Fatalf("confirm = %d", got.Code)
	}
	if got := e.confirm(ck, form, "confirm"); got.Code != http.StatusBadRequest {
		t.Fatalf("replay = %d", got.Code)
	}
	if e.store.count() != 1 {
		t.Fatalf("writes = %v", e.store.writes)
	}
}

func TestCollabPageDigestBinding(t *testing.T) {
	changes := map[string]func(*pageStore){
		"title":    func(s *pageStore) { s.inv.Project.Title = "Renamed" },
		"archived": func(s *pageStore) { s.inv.Project.Archived = true },
		"revision": func(s *pageStore) { s.inv.Project.AuthorityRevision++ },
		"expiry":   func(s *pageStore) { s.inv.ExpiresAt = s.inv.ExpiresAt.Add(time.Minute) },
		"state": func(s *pageStore) {
			s.inv.State, s.inv.EffectiveState = collab.StatePendingRecipient, collab.StatePendingRecipient
		},
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			e := newCollabPageEnv(t)
			_, ck, form := e.signIn("invitation", cpInvID, "z-owner")
			change(e.store)
			if got := e.confirm(ck, form, "confirm"); got.Code != http.StatusConflict && got.Code != http.StatusNotFound {
				t.Fatalf("confirm = %d", got.Code)
			}
			if e.store.count() != 0 {
				t.Fatal("store written")
			}
		})
	}
}

func TestCollabPageExpiryAndTTL(t *testing.T) {
	e := newCollabPageEnv(t)
	e.store.grant.ExpiresAt = e.now.Add(-time.Second)
	e.store.grant.EffectiveState = collab.StateExpired
	rec, _, form := e.signIn("grant", cpGrantID, "z-owner")
	if rec.Code != http.StatusOK || form.Get("challenge") != "" {
		t.Fatalf("expired offered a decision: %d", rec.Code)
	}
	e = newCollabPageEnv(t)
	_, ck, form := e.signIn("invitation", cpInvID, "z-owner")
	e.now = e.now.Add(collabChallengeTTL + time.Second)
	if got := e.confirm(ck, form, "confirm"); got.Code != http.StatusBadRequest {
		t.Fatalf("late confirm = %d", got.Code)
	}
}

func TestCollabPageDecisionOutsideAllowed(t *testing.T) {
	e := newCollabPageEnv(t)
	_, ck, form := e.signIn("invitation", cpInvID, "z-owner")
	if got := e.confirm(ck, form, "accept"); got.Code != http.StatusBadRequest {
		t.Fatalf("accept by inviter = %d", got.Code)
	}
	if e.store.count() != 0 {
		t.Fatal("written")
	}
}

func TestCollabPageLimitMembers(t *testing.T) {
	e := newCollabPageEnv(t)
	e.store.inv.State, e.store.inv.EffectiveState = collab.StatePendingRecipient, collab.StatePendingRecipient
	e.store.writeErr = collab.ErrLimitMembers
	_, ck, form := e.signIn("invitation", cpInvID, "z-recipient")
	got := e.confirm(ck, form, "accept")
	if got.Code != http.StatusConflict || !strings.Contains(got.Body.String(), "maximum number of members") {
		t.Fatalf("confirm = %d %s", got.Code, got.Body.String())
	}
}

// A pending grant for an operation this store does not allow is refused as
// such, not reported as a store outage that a retry could fix.
func TestCollabPageOperationNotAllowed(t *testing.T) {
	e := newCollabPageEnv(t)
	log := audit.NewLogger()
	e.h.opts.AuditLog = log
	e.store.writeErr = collab.ErrOperationNotAllowed
	_, ck, form := e.signIn("grant", cpGrantID, "z-owner")
	got := e.confirm(ck, form, "confirm")
	if got.Code != http.StatusUnprocessableEntity || !strings.Contains(got.Body.String(), "not available on this server; nothing was decided") ||
		strings.Contains(got.Body.String(), "Try again later") {
		t.Fatalf("confirm = %d %s", got.Code, got.Body.String())
	}
	entries := log.List(10)
	if len(entries) == 0 {
		t.Fatal("no audit entry")
	}
	last := entries[0]
	if last.Operation != "collab.page.grant.confirm" || last.Status != "failed" || last.RefusalCode != "collab_operation_not_allowed" {
		t.Fatalf("audit = %+v", last)
	}
}

func TestCollabPageDarkAndStoreFailures(t *testing.T) {
	e := newCollabPageEnv(t)
	for _, mode := range []TenantAuthzMode{TenantAuthzShadow, TenantAuthzMode("")} {
		e.h.opts.TenantAuthzMode = mode
		for _, c := range []struct{ method, path string }{
			{http.MethodGet, collabInvitationPagePrefix + cpInvID}, {http.MethodGet, collabGrantPagePrefix + cpGrantID},
			{http.MethodPost, collabStartPath}, {http.MethodGet, collabCallbackPath}, {http.MethodPost, collabConfirmPath},
		} {
			if got := e.send(c.method, c.path, nil, nil); got.Code != http.StatusServiceUnavailable {
				t.Fatalf("%s %s in %v = %d", c.method, c.path, mode, got.Code)
			}
		}
	}
	e = newCollabPageEnv(t)
	e.store.readErr = context.DeadlineExceeded
	if rec, _, _ := e.signIn("invitation", cpInvID, "z-owner"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("read failure = %d", rec.Code)
	}
	e = newCollabPageEnv(t)
	e.flow.err = context.DeadlineExceeded
	if got := e.send(http.MethodPost, collabStartPath, nil, url.Values{"kind": {"invitation"}, "id": {cpInvID}}); got.Code != http.StatusServiceUnavailable {
		t.Fatalf("flow failure = %d", got.Code)
	}
}

func TestCollabPageAllowedTable(t *testing.T) {
	now := time.Now()
	live := now.Add(time.Hour)
	cases := []struct {
		name string
		v    collabPageView
		want string
	}{
		{"inviter pending_owner", collabPageView{Kind: "invitation", State: "pending_owner", Inviter: "a", Recipient: "b", signer: "a", expires: live}, "confirm"},
		{"inviter pending_recipient", collabPageView{Kind: "invitation", State: "pending_recipient", Inviter: "a", Recipient: "b", signer: "a", expires: live}, ""},
		{"recipient pending_owner", collabPageView{Kind: "invitation", State: "pending_owner", Inviter: "a", Recipient: "b", signer: "b", expires: live}, "decline"},
		{"recipient pending_recipient", collabPageView{Kind: "invitation", State: "pending_recipient", Inviter: "a", Recipient: "b", signer: "b", expires: live}, "accept,decline"},
		{"expired", collabPageView{Kind: "invitation", State: "pending_owner", Inviter: "a", Recipient: "b", signer: "a", expires: now.Add(-time.Second)}, ""},
		{"archived", collabPageView{Kind: "invitation", State: "pending_owner", Inviter: "a", signer: "a", expires: live, Archived: true}, ""},
		{"grant owner", collabPageView{Kind: "grant", State: "pending_owner", OwnerPrincipal: "a", signer: "a", expires: live}, "confirm"},
		{"grant active", collabPageView{Kind: "grant", State: "active", OwnerPrincipal: "a", signer: "a", expires: live}, ""},
	}
	for _, c := range cases {
		if got := strings.Join(collabAllowed(c.v, now), ","); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestCollabPageHostBinding(t *testing.T) {
	e := newCollabPageEnv(t)
	for _, hdr := range []http.Header{{"X-Forwarded-Host": {"evil.example"}}, {"Forwarded": {"host=evil.example;proto=http"}}} {
		req := httptest.NewRequest(http.MethodPost, collabStartPath, strings.NewReader(url.Values{"kind": {"invitation"}, "id": {cpInvID}}.Encode()))
		req.Host = "evil.example"
		req.Header = hdr.Clone()
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		e.page.ServeHTTP(rec, req)
		loc := rec.Header().Get("Location")
		if rec.Code != http.StatusSeeOther || !strings.Contains(loc, url.QueryEscape(auth.ConnectBaseURL+collabCallbackPath)) || strings.Contains(loc, "evil") {
			t.Fatalf("location %s", loc)
		}
	}
}

func TestCollabPageRoutingThroughNewRouter(t *testing.T) {
	get := func(opts Options, host string) int {
		req := httptest.NewRequest(http.MethodGet, collabInvitationPagePrefix+cpInvID, nil)
		req.Host = host
		rec := httptest.NewRecorder()
		NewRouter(opts).ServeHTTP(rec, req)
		return rec.Code
	}
	e := newCollabPageEnv(t)
	base := func(c ConnectRoutes) Options {
		return Options{TenantAuthzMode: TenantAuthzPrincipal, Connect: &c, CollabPages: e.opts}
	}
	if got := get(base(ConnectRoutes{Ready: true, UIEnabled: true}), "api.mctl.ai"); got != http.StatusNotFound {
		t.Fatalf("main host = %d", got)
	}
	if got := get(base(ConnectRoutes{UIEnabled: true}), "connect.mctl.ai"); got != http.StatusServiceUnavailable {
		t.Fatalf("not ready = %d", got)
	}
	if got := get(base(ConnectRoutes{Ready: true, UIEnabled: true}), "connect.mctl.ai:8443"); got != http.StatusBadRequest {
		t.Fatalf("bad host = %d", got)
	}
	if got := get(base(ConnectRoutes{Ready: true}), "connect.mctl.ai"); got != http.StatusNotFound {
		t.Fatalf("ui disabled = %d", got)
	}
	o := base(ConnectRoutes{Ready: true, UIEnabled: true})
	o.CollabPages = &CollabPagesOptions{}
	if got := get(o, "connect.mctl.ai"); got != http.StatusNotFound {
		t.Fatalf("incomplete = %d", got)
	}
	if got := get(base(ConnectRoutes{Ready: true, UIEnabled: true}), "connect.mctl.ai"); got != http.StatusOK {
		t.Fatalf("all set = %d", got)
	}
}

func (f *memFlow) PutOnce(ctx context.Context, kind, key string, b []byte, ttl time.Duration) (bool, error) {
	f.mu.Lock()
	_, exists := f.m[kind+"|"+key]
	f.mu.Unlock()
	if exists {
		return false, nil
	}
	return true, f.Put(ctx, kind, key, b, ttl)
}
