package api

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mctlhq/mctl-api/internal/collab"
	"github.com/mctlhq/mctl-api/internal/gitops"
)

// These tests drive the Connect collaboration routes over the real Postgres
// store. They skip loudly without TEST_DATABASE_URL; CI sets it.

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

func randPrn(t *testing.T) string {
	t.Helper()
	b := make([]byte, 26)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	for i := range b {
		b[i] = crockford[int(b[i])%len(crockford)]
	}
	return "prn_" + string(b)
}

// pgRoles is a shared, mutable membership reader: the store and the handler
// read the same instance, so a test can revoke a role or break the reader.
type pgRoles struct {
	mu    sync.Mutex
	roles map[string][][]string
	err   error
}

func (m *pgRoles) TryNamespacesForPrincipal(string) (gitops.PrincipalMembership, bool, error) {
	return gitops.PrincipalMembership{}, false, nil
}

func (*pgRoles) LoadPrincipalMembership() {}

func (m *pgRoles) LoadedMemberRolesForPrincipal(ns, prn string) ([][]string, error) {
	return m.MemberRolesForPrincipal(ns, prn)
}

func (m *pgRoles) MemberRolesForPrincipal(ns, prn string) ([][]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.roles[ns+"|"+prn], m.err
}

func (m *pgRoles) set(ns, prn string, r [][]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r == nil {
		delete(m.roles, ns+"|"+prn)
		return
	}
	m.roles[ns+"|"+prn] = r
}

func (m *pgRoles) fail(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.err = err
}

type pgCollab struct {
	*collabHarness
	store *collab.Store
	roles *pgRoles
	a, b  string // owner (tenant owner of "ta"), member
	c     string // unrelated
}

func newPGCollab(t *testing.T) *pgCollab {
	t.Helper()
	conn := os.Getenv("TEST_DATABASE_URL")
	if conn == "" {
		if os.Getenv("COLLAB_E2E_REQUIRE_DB") == "1" {
			t.Fatal("TEST_DATABASE_URL not set and COLLAB_E2E_REQUIRE_DB=1")
		}
		t.Skip("TEST_DATABASE_URL not set; skipping Postgres-backed collab handler test")
	}
	p := &pgCollab{a: randPrn(t), b: randPrn(t), c: randPrn(t)}
	p.roles = &pgRoles{roles: map[string][][]string{}}
	p.roles.set("ta", p.a, [][]string{{"owner"}})
	s, err := collab.NewStore(context.Background(), conn, collab.WithOwnerRoleReader(p.roles))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	p.store = s
	p.collabHarness = newCollabHarnessWith(t, s, p.roles)
	return p
}

func decodeMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("body %q: %v", rec.Body.String(), err)
	}
	return m
}

func (p *pgCollab) mustStatus(rec *httptest.ResponseRecorder, want int) map[string]any {
	p.t.Helper()
	if rec.Code != want {
		p.t.Fatalf("status %d (want %d): %s", rec.Code, want, rec.Body.String())
	}
	return decodeMap(p.t, rec)
}

func (p *pgCollab) createProject(owner, title string) string {
	p.t.Helper()
	m := p.mustStatus(p.do(owner, http.MethodPost, "/projects", fmt.Sprintf(`{"tenant":"ta","title":%q}`, title)), http.StatusCreated)
	return m["id"].(string)
}

func (p *pgCollab) access(caller, id string) map[string]any {
	p.t.Helper()
	return p.mustStatus(p.do(caller, http.MethodGet, "/projects/"+id+"/access?operation=agent.context.query", ""), http.StatusOK)
}

// T1 over HTTP and the real store: project, invitation (decide_url), the page
// steps stubbed through the store, grant, access allowed, idempotent replays.
func TestCollabPGEndToEndFlow(t *testing.T) {
	p := newPGCollab(t)
	id := p.createProject(p.a, "flow")

	inv := fmt.Sprintf(`{"recipient_principal":%q,%s,"idempotency_key":"inv-1"}`, p.b, pgExp)
	m := p.mustStatus(p.do(p.a, http.MethodPost, "/projects/"+id+"/invitations", inv), http.StatusCreated)
	invID := m["id"].(string)
	if want := "https://connect.mctl.ai/collab/invitations/" + invID; m["decide_url"] != want {
		t.Fatalf("decide_url %v, want %s", m["decide_url"], want)
	}
	if again := p.mustStatus(p.do(p.a, http.MethodPost, "/projects/"+id+"/invitations", inv), http.StatusOK); again["id"] != invID {
		t.Fatalf("replay returned a different invitation: %v", again["id"])
	}

	ctx := context.Background()
	if _, err := p.store.ConfirmInvitation(ctx, invID, p.a); err != nil {
		t.Fatal(err)
	}
	if _, err := p.store.AcceptInvitation(ctx, invID, p.b); err != nil {
		t.Fatal(err)
	}
	if got := p.access(p.b, id); got["allowed"] != false || got["reason"] != "no_grant" {
		t.Fatalf("member without a grant: %v", got)
	}

	g := fmt.Sprintf(`{"grantee_principal":%q,"operation":"agent.context.query",%s,"idempotency_key":"g-1"}`, p.b, pgExp)
	gm := p.mustStatus(p.do(p.a, http.MethodPost, "/projects/"+id+"/grants", g), http.StatusCreated)
	gID := gm["id"].(string)
	if want := "https://connect.mctl.ai/collab/grants/" + gID; gm["decide_url"] != want {
		t.Fatalf("grant decide_url %v, want %s", gm["decide_url"], want)
	}
	if again := p.mustStatus(p.do(p.a, http.MethodPost, "/projects/"+id+"/grants", g), http.StatusOK); again["id"] != gID {
		t.Fatalf("grant replay returned a different grant: %v", again["id"])
	}
	if _, err := p.store.ConfirmGrant(ctx, gID, p.a); err != nil {
		t.Fatal(err)
	}
	got := p.access(p.b, id)
	if got["allowed"] != true {
		t.Fatalf("access after grant: %v", got)
	}
	rev := got["authority_revision"]

	// T8: revoke bumps the revision and access is then denied.
	rm := p.mustStatus(p.do(p.a, http.MethodDelete, "/grants/"+gID, ""), http.StatusOK)
	if rm["authority_revision"].(float64) != rev.(float64)+1 {
		t.Fatalf("revoke revision %v, want %v+1", rm["authority_revision"], rev)
	}
	if got := p.access(p.b, id); got["allowed"] != false {
		t.Fatalf("access after revoke: %v", got)
	}
}

// T8: leave, archive, owner role lost, unreadable role.
func TestCollabPGRevocationAndRoleLoss(t *testing.T) {
	p := newPGCollab(t)
	ctx := context.Background()
	setup := func(title string) (string, string) {
		id := p.createProject(p.a, title)
		inv, err := p.store.RequestInvitation(ctx, id, p.a, p.b, collabFuture(), "i-"+title)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = p.store.ConfirmInvitation(ctx, inv.ID, p.a); err != nil {
			t.Fatal(err)
		}
		if _, err = p.store.AcceptInvitation(ctx, inv.ID, p.b); err != nil {
			t.Fatal(err)
		}
		g, err := p.store.RequestGrant(ctx, id, p.a, p.b, collab.OperationQuery, collabFuture(), "g-"+title)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = p.store.ConfirmGrant(ctx, g.ID, p.a); err != nil {
			t.Fatal(err)
		}
		return id, g.ID
	}

	t.Run("member leaves", func(t *testing.T) {
		id, _ := setup("leave")
		m := p.mustStatus(p.do(p.b, http.MethodDelete, "/projects/"+id+"/members/"+p.b, ""), http.StatusOK)
		if _, ok := m["authority_revision"]; !ok {
			t.Fatalf("leave returned no revision: %v", m)
		}
		if p.do(p.b, http.MethodGet, "/projects/"+id, "").Code != http.StatusNotFound {
			t.Fatal("a removed member still sees the project")
		}
		rec := p.do(p.b, http.MethodGet, "/projects/"+id+"/access?operation=agent.context.query", "")
		if rec.Code != http.StatusNotFound || collabCode(rec) != "collab_project_not_found" {
			t.Fatalf("access after leaving: %d %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("archive", func(t *testing.T) {
		id, _ := setup("archive")
		p.mustStatus(p.do(p.a, http.MethodPatch, "/projects/"+id, `{"archived":true}`), http.StatusOK)
		if got := p.access(p.b, id); got["allowed"] != false || got["reason"] != "project_archived" {
			t.Fatalf("access on an archived project: %v", got)
		}
	})
	t.Run("owner role lost and unreadable", func(t *testing.T) {
		id, _ := setup("role")
		p.roles.set("ta", p.a, nil)
		if got := p.access(p.b, id); got["allowed"] != false || got["reason"] != "owner_role_lost" {
			t.Fatalf("owner role lost: %v", got)
		}
		p.roles.roles["ta|"+p.a] = [][]string{{"owner"}}
		p.roles.fail(fmt.Errorf("reader down"))
		defer p.roles.fail(nil)
		rec := p.do(p.b, http.MethodGet, "/projects/"+id+"/access?operation=agent.context.query", "")
		if rec.Code != http.StatusServiceUnavailable || collabCode(rec) != "collab_role_unavailable" {
			t.Fatalf("unreadable role: %d %s", rec.Code, rec.Body.String())
		}
		rec = p.do(p.a, http.MethodPost, "/projects", `{"tenant":"ta","title":"x"}`)
		if rec.Code != http.StatusServiceUnavailable || collabCode(rec) != "collab_role_unavailable" {
			t.Fatalf("create with an unreadable role: %d %s", rec.Code, rec.Body.String())
		}
	})
}

// T15 and the idempotency scope: limits, live grant, renewal, cross-project key.
func TestCollabPGLimitsAndIdempotencyScope(t *testing.T) {
	p := newPGCollab(t)
	ctx := context.Background()

	t.Run("11th project", func(t *testing.T) {
		for i := 0; i < collab.MaxProjectsPerOwner; i++ {
			p.createProject(p.a, fmt.Sprintf("p%d", i))
		}
		rec := p.do(p.a, http.MethodPost, "/projects", `{"tenant":"ta","title":"over"}`)
		if rec.Code != http.StatusConflict || collabCode(rec) != "collab_limit_projects" {
			t.Fatalf("11th project: %d %s", rec.Code, rec.Body.String())
		}
	})

	owner := randPrn(t)
	p.roles.set("ta", owner, [][]string{{"owner"}})
	id := p.createProject(owner, "limits")

	t.Run("21st pending invitation", func(t *testing.T) {
		for i := 0; i < collab.MaxPendingInvitationsPerProject; i++ {
			body := fmt.Sprintf(`{"recipient_principal":%q,%s,"idempotency_key":"lim-%d"}`, randPrn(t), pgExp, i)
			p.mustStatus(p.do(owner, http.MethodPost, "/projects/"+id+"/invitations", body), http.StatusCreated)
		}
		body := fmt.Sprintf(`{"recipient_principal":%q,%s,"idempotency_key":"lim-over"}`, randPrn(t), pgExp)
		rec := p.do(owner, http.MethodPost, "/projects/"+id+"/invitations", body)
		if rec.Code != http.StatusConflict || collabCode(rec) != "collab_limit_pending_invitations" {
			t.Fatalf("21st invitation: %d %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("second live grant", func(t *testing.T) {
		o, g := randPrn(t), randPrn(t)
		p.roles.set("ta", o, [][]string{{"owner"}})
		gid := p.createProject(o, "grants")
		inv, err := p.store.RequestInvitation(ctx, gid, o, g, collabFuture(), "gi")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = p.store.ConfirmInvitation(ctx, inv.ID, o); err != nil {
			t.Fatal(err)
		}
		if _, err = p.store.AcceptInvitation(ctx, inv.ID, g); err != nil {
			t.Fatal(err)
		}
		first := fmt.Sprintf(`{"grantee_principal":%q,"operation":"agent.context.query",%s,"idempotency_key":"g-a"}`, g, pgExp)
		p.mustStatus(p.do(o, http.MethodPost, "/projects/"+gid+"/grants", first), http.StatusCreated)
		second := fmt.Sprintf(`{"grantee_principal":%q,"operation":"agent.context.query",%s,"idempotency_key":"g-b"}`, g, pgExp)
		rec := p.do(o, http.MethodPost, "/projects/"+gid+"/grants", second)
		if rec.Code != http.StatusConflict || collabCode(rec) != "collab_grant_exists" {
			t.Fatalf("second live grant: %d %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("idempotency key is scoped to the caller across projects", func(t *testing.T) {
		o := randPrn(t)
		p.roles.set("ta", o, [][]string{{"owner"}})
		p1, p2 := p.createProject(o, "k1"), p.createProject(o, "k2")
		rcp := randPrn(t)
		body := fmt.Sprintf(`{"recipient_principal":%q,%s,"idempotency_key":"same-key"}`, rcp, pgExp)
		p.mustStatus(p.do(o, http.MethodPost, "/projects/"+p1+"/invitations", body), http.StatusCreated)
		rec := p.do(o, http.MethodPost, "/projects/"+p2+"/invitations", body)
		if rec.Code != http.StatusConflict || collabCode(rec) != "collab_idempotency_conflict" {
			t.Fatalf("same key on another project: %d %s", rec.Code, rec.Body.String())
		}
	})
	_ = ctx
}

// pgExp is an absolute expiry inside the 7-day invitation and 30-day grant ceilings.
var pgExp = `"expires_at":"` + time.Now().Add(48*time.Hour).UTC().Format(time.RFC3339) + `"`

func collabFuture() time.Time { return time.Now().Add(24 * time.Hour).UTC() }

// A tenant that is not a tenant name never reaches the membership reader.
func TestCollabPGMalformedTenantNeverReachesReader(t *testing.T) {
	p := newPGCollab(t)
	for _, tenant := range []string{"../ta", "ta/x", "TA", "ta ", "-ta", strings.Repeat("a", 64)} {
		body, _ := json.Marshal(map[string]string{"tenant": tenant, "title": "x"})
		rec := p.do(p.a, http.MethodPost, "/projects", string(body))
		if rec.Code != http.StatusBadRequest || collabCode(rec) != "collab_invalid" {
			t.Fatalf("tenant %q: %d %s", tenant, rec.Code, rec.Body.String())
		}
	}
}

// The grant page against the real store: a pending ask grant is offered for
// confirmation only by a store that allows the operation.
func TestCollabPGPageAskGrantOffer(t *testing.T) {
	p := newPGCollab(t)
	ctx := context.Background()
	asking, err := collab.NewStore(ctx, os.Getenv("TEST_DATABASE_URL"), collab.WithOwnerRoleReader(p.roles))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(asking.Close)
	asking.EnableAskOperation()
	id := p.createProject(p.a, "page ask")
	inv, err := asking.RequestInvitation(ctx, id, p.a, p.b, collabFuture(), "inv")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := asking.ConfirmInvitation(ctx, inv.ID, p.a); err != nil {
		t.Fatal(err)
	}
	if _, err := asking.AcceptInvitation(ctx, inv.ID, p.b); err != nil {
		t.Fatal(err)
	}
	g, err := asking.RequestGrant(ctx, id, p.a, p.b, collab.OperationAsk, collabFuture(), "ask")
	if err != nil {
		t.Fatal(err)
	}
	env := func(s *collab.Store) *collabPageEnv {
		e := newCollabPageEnv(t)
		e.opts.Store = s
		e.opts.Principals = &fakeSignInPrincipals{ids: map[string]string{"z-owner": p.a}}
		return e
	}

	rec, _, form := env(p.store).signIn("grant", g.ID, "z-owner")
	if rec.Code != http.StatusOK || form.Get("challenge") != "" || !strings.Contains(rec.Body.String(), collabOperationUnavailable) {
		t.Fatalf("store without ask: %d %s", rec.Code, rec.Body.String())
	}

	// Offered by a server that allows it, decided on one that no longer does.
	e := env(asking)
	rec, ck, form := e.signIn("grant", g.ID, "z-owner")
	if rec.Code != http.StatusOK || form.Get("challenge") == "" {
		t.Fatalf("store with ask: %d %s", rec.Code, rec.Body.String())
	}
	e.opts.Store = p.store
	if got := e.confirm(ck, form, "confirm"); got.Code != http.StatusUnprocessableEntity {
		t.Fatalf("confirm without ask: %d %s", got.Code, got.Body.String())
	}

	e = env(asking)
	_, ck, form = e.signIn("grant", g.ID, "z-owner")
	if got := e.confirm(ck, form, "confirm"); got.Code != http.StatusOK {
		t.Fatalf("confirm: %d %s", got.Code, got.Body.String())
	}
}
