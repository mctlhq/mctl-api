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

package mcp_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	mcplib "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/mctlhq/mctl-api/internal/api"
	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/collab"
	"github.com/mctlhq/mctl-api/internal/gitops"
	mctlmcp "github.com/mctlhq/mctl-api/internal/mcp"
)

var collabToolNames = []string{
	"mctl_list_collab_projects", "mctl_get_collab_project", "mctl_list_collab_invitations",
	"mctl_list_collab_grants", "mctl_check_collab_access", "mctl_get_collab_identity",
	"mctl_create_collab_project", "mctl_request_collab_invitation", "mctl_request_collab_grant",
	"mctl_revoke_collab_grant", "mctl_leave_collab_project",
}

const (
	cProject = "cprj_00000000000000000000000001"
	cGrant   = "cgr_00000000000000000000000001"
	cInvite  = "cinv_00000000000000000000000001"
	cPrnA    = "prn_0000000000000000000000000A"
	cPrnB    = "prn_0000000000000000000000000B"
	cExpiry  = "2099-01-01T00:00:00Z"
)

func toolNames(m map[string]*server.ServerTool) []string {
	var out []string
	for n := range m {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func sameSet(got, want []string) bool {
	g := append([]string(nil), got...)
	w := append([]string(nil), want...)
	sort.Strings(g)
	sort.Strings(w)
	return strings.Join(g, ",") == strings.Join(w, ",")
}

// fakeStore implements api.CollabStore and records every call.
type fakeStore struct {
	mu      sync.Mutex
	calls   []string
	expires []time.Time
	keys    []string
	members []string
}

func (f *fakeStore) rec(s string) { f.mu.Lock(); f.calls = append(f.calls, s); f.mu.Unlock() }
func (f *fakeStore) callList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}
func (f *fakeStore) project(p string) collab.Project {
	return collab.Project{ID: cProject, OwnerPrincipal: p, OwnerTenant: "ta", Title: "t", AuthorityRevision: 3, CreatedAt: time.Now()}
}
func (f *fakeStore) CreateProject(_ context.Context, owner, tenant, title string) (collab.Project, error) {
	f.rec("CreateProject")
	p := f.project(owner)
	p.OwnerTenant, p.Title = tenant, title
	return p, nil
}
func (f *fakeStore) RenameProject(context.Context, string, string, string) (collab.Project, error) {
	f.rec("RenameProject")
	return collab.Project{}, nil
}
func (f *fakeStore) ArchiveProject(context.Context, string, string) (collab.Project, error) {
	f.rec("ArchiveProject")
	return collab.Project{}, nil
}
func (f *fakeStore) ListProjectsFor(_ context.Context, p string) ([]collab.Project, error) {
	f.rec("ListProjectsFor")
	return []collab.Project{f.project(p)}, nil
}
func (f *fakeStore) GetProjectFor(_ context.Context, _, p string) (collab.Project, error) {
	f.rec("GetProjectFor")
	return f.project(p), nil
}
func (f *fakeStore) RequestInvitation(_ context.Context, pid, inviter, recipient string, exp time.Time, key string) (collab.Invitation, error) {
	f.rec("RequestInvitation")
	f.mu.Lock()
	f.expires, f.keys = append(f.expires, exp), append(f.keys, key)
	f.mu.Unlock()
	return collab.Invitation{ID: cInvite, ProjectID: pid, InviterPrincipal: inviter, RecipientPrincipal: recipient, State: collab.StatePendingOwner, ExpiresAt: exp}, nil
}
func (f *fakeStore) DeclineInvitation(context.Context, string, string) (collab.Invitation, error) {
	f.rec("DeclineInvitation")
	return collab.Invitation{}, nil
}
func (f *fakeStore) RevokeInvitation(context.Context, string, string) (collab.Invitation, int64, error) {
	f.rec("RevokeInvitation")
	return collab.Invitation{}, 0, nil
}
func (f *fakeStore) ListInvitationsFor(context.Context, string) ([]collab.Invitation, error) {
	f.rec("ListInvitationsFor")
	return nil, nil
}
func (f *fakeStore) RemoveMember(_ context.Context, _, member, _ string) (int64, error) {
	f.rec("RemoveMember")
	f.mu.Lock()
	f.members = append(f.members, member)
	f.mu.Unlock()
	return 9, nil
}
func (f *fakeStore) RequestGrant(_ context.Context, pid, _, grantee, op string, exp time.Time, key string) (collab.Grant, error) {
	f.rec("RequestGrant")
	f.mu.Lock()
	f.expires, f.keys = append(f.expires, exp), append(f.keys, key)
	f.mu.Unlock()
	return collab.Grant{ID: cGrant, ProjectID: pid, GranteePrincipal: grantee, Operation: op, ExpiresAt: exp}, nil
}
func (f *fakeStore) RevokeGrant(_ context.Context, id, _ string, _ bool) (collab.Grant, int64, error) {
	f.rec("RevokeGrant")
	return collab.Grant{ID: id, ProjectID: cProject}, 8, nil
}
func (f *fakeStore) ListGrantsFor(context.Context, string) ([]collab.Grant, error) {
	f.rec("ListGrantsFor")
	return []collab.Grant{{ID: cGrant, ProjectID: cProject}}, nil
}
func (f *fakeStore) Access(context.Context, string, string, string, time.Time) (collab.Decision, error) {
	f.rec("Access")
	return collab.Decision{Allowed: true, AuthorityRevision: 3}, nil
}

var _ api.CollabStore = (*fakeStore)(nil)

type fakeRoles struct{}

func (fakeRoles) TryNamespacesForPrincipal(string) (gitops.PrincipalMembership, bool, error) {
	return gitops.PrincipalMembership{}, false, nil
}
func (fakeRoles) LoadPrincipalMembership() {}

func (m fakeRoles) LoadedMemberRolesForPrincipal(ns, prn string) ([][]string, error) {
	return m.MemberRolesForPrincipal(ns, prn)
}

func (fakeRoles) MemberRolesForPrincipal(ns, prn string) ([][]string, error) {
	if ns == "ta" {
		return [][]string{{"owner"}}, nil
	}
	return nil, nil
}

type noAdmins struct{}

func (noAdmins) PrincipalTenants(string) ([]string, []string, error) { return nil, nil, nil }

type recorded struct{ Method, Path, Query, Host, Auth, Body string }

// collabEnv is a real api.NewRouter over a fake store with the Connect MCP mounted.
type collabEnv struct {
	t      *testing.T
	ts     *httptest.Server
	srv    *mctlmcp.Server
	o      *auth.OAuthServer
	store  *fakeStore
	mu     sync.Mutex
	reqs   []recorded
	rewire func(w http.ResponseWriter, r *http.Request) bool // optional backend override
}

type envOpts struct {
	apiToken string
	notReady bool
	noStore  bool
	// writeTimeout is the WriteTimeout of the server under test.
	writeTimeout time.Duration
	// answerBudget replaces the Connect router's answer budget.
	answerBudget time.Duration
	// authDelay is spent in the authentication of POST /mcp.
	authDelay time.Duration
	// streamMCP hands the /mcp body to the router as it arrives, unrecorded.
	streamMCP bool
	// snapshots enables the published-snapshot tools.
	snapshots bool
	// inbox adds the question-inbox tools to the Connect registry.
	inbox bool
}

func newCollabEnv(t *testing.T, eo envOpts) *collabEnv {
	t.Helper()
	t.Setenv("AUTH_REQUIRED", "true")
	e := &collabEnv{t: t, store: &fakeStore{}}
	e.o = auth.NewOAuthServer(isoBase, "gh-client", "gh-secret", []byte(isoSecret), []string{"https://claude.ai/api/mcp/auth_callback"}, auth.NewGitHubValidator(nil))
	e.o.ConnectReady = true
	e.o.PrincipalMode = true
	pa := &auth.PrincipalAuthz{Members: noAdmins{}, Admins: map[string]bool{}}
	mw := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/mcp" {
				time.Sleep(eo.authDelay)
			}
			tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			u, err := e.o.ValidateJWT(tok)
			if err != nil {
				http.Error(w, err.Error(), http.StatusUnauthorized)
				return
			}
			_ = pa.Apply(u)
			next.ServeHTTP(w, r.WithContext(auth.WithToken(auth.WithUser(r.Context(), u), tok)))
		})
	}
	var router http.Handler
	e.ts = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if eo.streamMCP && r.URL.Path == "/mcp" {
			router.ServeHTTP(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(strings.NewReader(string(b)))
		e.mu.Lock()
		e.reqs = append(e.reqs, recorded{r.Method, r.URL.Path, r.URL.RawQuery, r.Host, r.Header.Get("Authorization"), string(b)})
		rewire := e.rewire
		e.mu.Unlock()
		if rewire != nil && rewire(w, r) {
			return
		}
		router.ServeHTTP(w, r)
	}))
	e.ts.Config.WriteTimeout = eo.writeTimeout
	e.ts.Start()
	t.Cleanup(e.ts.Close)
	e.srv = mctlmcp.NewServer(e.ts.URL, eo.apiToken)
	if eo.snapshots {
		e.srv.EnableConnectSnapshots()
	}
	if eo.inbox {
		e.srv.EnableConnectInbox()
	}
	opts := api.Options{OAuthServer: e.o, AuthMiddleware: mw, AuditLog: audit.NewLogger(),
		TenantAuthzMode: api.TenantAuthzPrincipal, PrincipalMembership: fakeRoles{},
		Connect: &api.ConnectRoutes{Ready: !eo.notReady, MCP: e.srv.NewConnectStreamableHTTPHandler(),
			AnswerBudget: eo.answerBudget}}
	if !eo.noStore {
		opts.CollabStore = e.store
	}
	router = api.NewRouter(opts)
	return e
}

func (e *collabEnv) token(prn string, aud ...string) string {
	if len(aud) == 0 {
		aud = []string{auth.ConnectResource}
	}
	enc := base64.RawURLEncoding
	hdr, _ := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	claims := map[string]any{"iss": isoBase, "sub": prn, "pid": prn, "aud": aud, "groups": []string{},
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
	if prn == "" {
		claims["sub"] = "nobody"
		delete(claims, "pid")
	}
	body, _ := json.Marshal(claims)
	in := enc.EncodeToString(hdr) + "." + enc.EncodeToString(body)
	mac := hmac.New(sha256.New, []byte(isoSecret))
	mac.Write([]byte(in))
	return in + "." + enc.EncodeToString(mac.Sum(nil))
}

func (e *collabEnv) requests() []recorded {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]recorded(nil), e.reqs...)
}

// loopback returns the recorded requests other than the outer /mcp call.
func (e *collabEnv) loopback() []recorded {
	var out []recorded
	for _, r := range e.requests() {
		if r.Path != "/mcp" {
			out = append(out, r)
		}
	}
	return out
}

// call runs a tool through the real HTTP /mcp endpoint.
func (e *collabEnv) call(tok, name string, args map[string]any) (isErr bool, text string) {
	e.t.Helper()
	code, body := isoRPC(e.t, e.ts.URL, auth.ConnectHost, "/mcp", tok, "tools/call", map[string]any{"name": name, "arguments": args})
	if code != http.StatusOK {
		return true, body
	}
	if i := strings.Index(body, "data:"); i >= 0 {
		body = strings.TrimSpace(body[i+5:])
	}
	var rpc struct {
		Result *mcplib.CallToolResult `json:"result"`
		Error  *struct{ Message string }
	}
	if err := json.Unmarshal([]byte(body), &rpc); err != nil {
		e.t.Fatalf("decode %s: %v", body, err)
	}
	if rpc.Error != nil {
		return true, rpc.Error.Message
	}
	var sb strings.Builder
	for _, c := range rpc.Result.Content {
		if tc, ok := c.(mcplib.TextContent); ok {
			sb.WriteString(tc.Text)
		}
	}
	return rpc.Result.IsError, sb.String()
}

func validArgs(name string) map[string]any {
	switch name {
	case "mctl_get_collab_project":
		return map[string]any{"project_id": cProject}
	case "mctl_check_collab_access":
		return map[string]any{"project_id": cProject, "operation": "deploy"}
	case "mctl_create_collab_project":
		return map[string]any{"tenant": "ta", "title": "t"}
	case "mctl_request_collab_invitation":
		return map[string]any{"project_id": cProject, "recipient_principal": cPrnB, "expires_at": cExpiry, "idempotency_key": "k1"}
	case "mctl_request_collab_grant":
		return map[string]any{"project_id": cProject, "grantee_principal": cPrnB, "operation": "deploy", "expires_at": cExpiry, "idempotency_key": "k2"}
	case "mctl_revoke_collab_grant":
		return map[string]any{"grant_id": cGrant}
	case "mctl_leave_collab_project":
		return map[string]any{"project_id": cProject}
	}
	return map[string]any{}
}

func TestConnectRegistryExactToolSet(t *testing.T) {
	conn := mctlmcp.NewServer("", "").NewConnectMCPServer().ListTools()
	if got := toolNames(conn); !sameSet(got, collabToolNames) {
		t.Fatalf("Connect registry = %v", got)
	}
	main := mctlmcp.NewServer("", "").NewMCPServer().ListTools()
	for n := range main {
		if strings.Contains(n, "collab") {
			t.Fatalf("main registry lists %s", n)
		}
	}
	for n := range conn {
		if _, ok := main[n]; ok {
			t.Fatalf("Connect registry lists main tool %s", n)
		}
		for _, bad := range []string{"confirm", "accept", "approve", "activate", "decline"} {
			if strings.Contains(n, bad) {
				t.Fatalf("tool %s can decide", n)
			}
		}
	}
}

func TestCollabToolsRoundTrip(t *testing.T) {
	e := newCollabEnv(t, envOpts{})
	tok := e.token(cPrnA)
	want := map[string]string{
		"mctl_list_collab_projects": "GET /api/v1/collab/projects", "mctl_get_collab_project": "GET /api/v1/collab/projects/" + cProject,
		"mctl_list_collab_invitations": "GET /api/v1/collab/invitations", "mctl_list_collab_grants": "GET /api/v1/collab/grants",
		"mctl_check_collab_access": "GET /api/v1/collab/projects/" + cProject + "/access", "mctl_get_collab_identity": "GET /api/v1/collab/identity",
		"mctl_create_collab_project": "POST /api/v1/collab/projects", "mctl_request_collab_invitation": "POST /api/v1/collab/projects/" + cProject + "/invitations",
		"mctl_request_collab_grant": "POST /api/v1/collab/projects/" + cProject + "/grants", "mctl_revoke_collab_grant": "DELETE /api/v1/collab/grants/" + cGrant,
		"mctl_leave_collab_project": "DELETE /api/v1/collab/projects/" + cProject + "/members/" + cPrnA,
	}
	for _, name := range collabToolNames {
		before := len(e.loopback())
		isErr, text := e.call(tok, name, validArgs(name))
		if isErr {
			t.Fatalf("%s failed: %s", name, text)
		}
		got := e.loopback()[before:]
		if len(got) != 1 {
			t.Fatalf("%s made %d loopback requests", name, len(got))
		}
		if got[0].Method+" "+got[0].Path != want[name] || got[0].Host != auth.ConnectHost {
			t.Fatalf("%s reached %+v, want %s on %s", name, got[0], want[name], auth.ConnectHost)
		}
		if got[0].Auth != "Bearer "+tok {
			t.Fatalf("%s sent a different bearer", name)
		}
		if !strings.HasPrefix(strings.TrimSpace(text), "{") {
			t.Fatalf("%s result is not the REST body: %s", name, text)
		}
	}
	if m := e.store.members; len(m) != 1 || m[0] != cPrnA {
		t.Fatalf("members removed = %v", m)
	}
	_, text := e.call(tok, "mctl_request_collab_grant", validArgs("mctl_request_collab_grant"))
	if !strings.Contains(text, auth.ConnectBaseURL+"/collab/grants/"+cGrant) {
		t.Fatalf("decide_url missing from %s", text)
	}
}

func TestCollabToolsAudienceAndHost(t *testing.T) {
	e := newCollabEnv(t, envOpts{})
	def := e.token(cPrnA, isoBase)
	if isErr, text := e.call(def, "mctl_list_collab_projects", nil); !isErr || !strings.Contains(text, "collab_audience_refused") {
		t.Fatalf("default audience at the gate: %v %s", isErr, text)
	}
	du, err := e.o.ValidateJWT(def)
	if err != nil {
		t.Fatal(err)
	}
	msg, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "mctl_list_collab_projects", "arguments": map[string]any{}}})
	out, _ := json.Marshal(e.srv.NewConnectMCPServer().HandleMessage(auth.WithToken(auth.WithUser(context.Background(), du), def), msg))
	if !strings.Contains(string(out), "collab_audience_refused") {
		t.Fatalf("registry accepted a default audience: %s", out)
	}
	good := e.token(cPrnA)
	if code, _ := isoRPC(t, e.ts.URL, "api.example", "/mcp", good, "tools/call", map[string]any{"name": "mctl_list_collab_projects", "arguments": map[string]any{}}); code == http.StatusOK {
		t.Fatal("a Connect token on the main host reached a tool")
	}
	if c := e.store.callList(); len(c) != 0 {
		t.Fatalf("store called: %v", c)
	}
}

func TestCollabToolsNeverReachDecideOrConfirmRoutes(t *testing.T) {
	e := newCollabEnv(t, envOpts{})
	tok := e.token(cPrnA)
	for _, name := range collabToolNames {
		if isErr, text := e.call(tok, name, validArgs(name)); isErr {
			t.Fatalf("%s: %s", name, text)
		}
	}
	reqs := e.loopback()
	if len(reqs) != len(collabToolNames) {
		t.Fatalf("recorded %d requests, want %d", len(reqs), len(collabToolNames))
	}
	for _, r := range reqs {
		if !strings.HasPrefix(r.Path, "/api/v1/collab/") || r.Method == http.MethodPatch {
			t.Fatalf("unexpected request %+v", r)
		}
		for _, bad := range []string{"confirm", "accept", "decline"} {
			if strings.Contains(r.Path, bad) {
				t.Fatalf("request %+v reaches a decide route", r)
			}
		}
		if strings.HasPrefix(r.Path, "/collab/") {
			t.Fatalf("page route %s", r.Path)
		}
	}
	for _, c := range e.store.callList() {
		if strings.Contains(c, "Confirm") || strings.Contains(c, "Accept") || c == "DeclineInvitation" {
			t.Fatalf("store decided: %s", c)
		}
	}
}

func TestConnectCallHelperProperties(t *testing.T) {
	ctx := func(tok string) context.Context { return auth.WithToken(context.Background(), tok) }
	newBackend := func(h http.HandlerFunc) (*mctlmcp.Server, *httptest.Server) {
		b := httptest.NewServer(h)
		t.Cleanup(b.Close)
		return mctlmcp.NewServer(b.URL, "SERVICE"), b
	}
	t.Run("json body", func(t *testing.T) {
		var ct, body, host string
		s, _ := newBackend(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			ct, body, host = r.Header.Get("Content-Type"), string(b), r.Host
			_, _ = w.Write([]byte(`{}`))
		})
		if _, err := s.ConnectCall(ctx("tok"), "POST", "/x", map[string]string{"a": "b"}); err != nil {
			t.Fatal(err)
		}
		if ct != "application/json" || body != `{"a":"b"}` || host != auth.ConnectHost {
			t.Fatalf("ct=%q body=%q host=%q", ct, body, host)
		}
	})
	t.Run("error text", func(t *testing.T) {
		s, _ := newBackend(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"error":"nope","code":"collab_not_owner"}`))
		})
		if _, err := s.ConnectCall(ctx("tok"), "GET", "/x", nil); err == nil || err.Error() != "collab_not_owner: nope" {
			t.Fatalf("err = %v", err)
		}
		s, _ = newBackend(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500); _, _ = w.Write([]byte("boom")) })
		if _, err := s.ConnectCall(ctx("tok"), "GET", "/x", nil); err == nil || err.Error() != "http_500: boom" {
			t.Fatalf("fallback err = %v", err)
		}
	})
	t.Run("redirect not followed", func(t *testing.T) {
		hits := 0
		target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
		defer target.Close()
		s, _ := newBackend(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, http.StatusFound) })
		if _, err := s.ConnectCall(ctx("tok"), "GET", "/x", nil); err == nil || hits != 0 {
			t.Fatalf("err=%v hits=%d", err, hits)
		}
	})
	t.Run("only the context token", func(t *testing.T) {
		var got string
		s, _ := newBackend(func(w http.ResponseWriter, r *http.Request) {
			got = r.Header.Get("Authorization")
			_, _ = w.Write([]byte(`{}`))
		})
		if _, err := s.ConnectCall(ctx("caller"), "GET", "/x", nil); err != nil || got != "Bearer caller" {
			t.Fatalf("err=%v auth=%q", err, got)
		}
	})
	t.Run("empty token sends nothing", func(t *testing.T) {
		hits := 0
		s, _ := newBackend(func(http.ResponseWriter, *http.Request) { hits++ })
		if _, err := s.ConnectCall(context.Background(), "GET", "/x", nil); err == nil || hits != 0 {
			t.Fatalf("err=%v hits=%d", err, hits)
		}
		if _, err := s.ConnectRequest(context.Background(), "GET", "/x"); err == nil || hits != 0 {
			t.Fatalf("ConnectRequest err=%v hits=%d", err, hits)
		}
	})
}

func TestCollabToolArgumentValidation(t *testing.T) {
	e := newCollabEnv(t, envOpts{})
	tok := e.token(cPrnA)
	cases := []struct {
		tool string
		mut  func(map[string]any)
	}{
		{"mctl_get_collab_project", func(a map[string]any) { delete(a, "project_id") }},
		{"mctl_get_collab_project", func(a map[string]any) { a["project_id"] = 5 }},
		{"mctl_get_collab_project", func(a map[string]any) { a["project_id"] = "cprj_short" }},
		{"mctl_get_collab_project", func(a map[string]any) { a["project_id"] = "../grants" }},
		{"mctl_get_collab_project", func(a map[string]any) { a["project_id"] = cProject + "/access" }},
		{"mctl_check_collab_access", func(a map[string]any) { a["operation"] = "" }},
		{"mctl_request_collab_invitation", func(a map[string]any) { a["expires_at"] = "tomorrow" }},
		{"mctl_request_collab_invitation", func(a map[string]any) { delete(a, "expires_at") }},
		{"mctl_request_collab_invitation", func(a map[string]any) { a["idempotency_key"] = "" }},
		{"mctl_request_collab_invitation", func(a map[string]any) { a["recipient_principal"] = "dan" }},
		{"mctl_request_collab_grant", func(a map[string]any) { a["grantee_principal"] = cProject }},
		{"mctl_request_collab_grant", func(a map[string]any) { delete(a, "idempotency_key") }},
		{"mctl_revoke_collab_grant", func(a map[string]any) { a["grant_id"] = cProject }},
		{"mctl_create_collab_project", func(a map[string]any) { delete(a, "title") }},
	}
	for i, c := range cases {
		args := validArgs(c.tool)
		c.mut(args)
		if isErr, text := e.call(tok, c.tool, args); !isErr {
			t.Fatalf("case %d %s: accepted: %s", i, c.tool, text)
		}
	}
	if n := len(e.loopback()); n != 0 {
		t.Fatalf("invalid calls made %d REST calls", n)
	}
	// Valid pass-through, byte-identical, with forged owner fields never sent.
	args := validArgs("mctl_request_collab_invitation")
	args["expires_at"], args["idempotency_key"] = "2099-01-01T01:02:03+02:00", "key with spaces/and=odd"
	args["owner_principal"], args["owner_tenant"] = cPrnB, "evil"
	if isErr, text := e.call(tok, "mctl_request_collab_invitation", args); isErr {
		t.Fatal(text)
	}
	if e.store.keys[0] != "key with spaces/and=odd" || !e.store.expires[0].Equal(time.Date(2099, 1, 1, 1, 2, 3, 0, time.FixedZone("", 7200))) {
		t.Fatalf("store saw %v %v", e.store.keys, e.store.expires)
	}
	for _, name := range collabToolNames {
		e.call(tok, name, validArgs(name))
	}
	for _, r := range e.loopback() {
		if strings.Contains(r.Body+r.Query, "owner_principal") || strings.Contains(r.Body+r.Query, "owner_tenant") {
			t.Fatalf("owner field sent: %+v", r)
		}
	}
}

func TestLeaveUsesCallersOwnPrincipal(t *testing.T) {
	e := newCollabEnv(t, envOpts{})
	args := validArgs("mctl_leave_collab_project")
	args["member"], args["principal"] = cPrnB, cPrnB
	if isErr, text := e.call(e.token(cPrnA), "mctl_leave_collab_project", args); isErr {
		t.Fatal(text)
	}
	lb := e.loopback()
	if len(lb) != 1 || !strings.HasSuffix(lb[0].Path, "/members/"+cPrnA) {
		t.Fatalf("requests = %+v", lb)
	}
}

// decideEnv answers every non-/mcp request with one fixed JSON body.
func decideEnv(t *testing.T, body string) *collabEnv {
	t.Helper()
	e := newCollabEnv(t, envOpts{})
	e.rewire = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/mcp" {
			return false
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(body))
		return true
	}
	return e
}

// callBlocks returns the text content blocks of one tool call.
func (e *collabEnv) callBlocks(tok, name string, args map[string]any) (bool, []string) {
	e.t.Helper()
	code, body := isoRPC(e.t, e.ts.URL, auth.ConnectHost, "/mcp", tok, "tools/call", map[string]any{"name": name, "arguments": args})
	if code != http.StatusOK {
		return true, []string{body}
	}
	if i := strings.Index(body, "data:"); i >= 0 {
		body = strings.TrimSpace(body[i+5:])
	}
	var rpc struct {
		Result *mcplib.CallToolResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(body), &rpc); err != nil || rpc.Result == nil {
		e.t.Fatalf("decode %s: %v", body, err)
	}
	var out []string
	for _, c := range rpc.Result.Content {
		if tc, ok := c.(mcplib.TextContent); ok {
			out = append(out, tc.Text)
		}
	}
	return rpc.Result.IsError, out
}

func TestCollabDecideURLOnlyFromRESTWithConnectPrefix(t *testing.T) {
	const inv, grant = "mctl_request_collab_invitation", "mctl_request_collab_grant"
	invURL := auth.ConnectBaseURL + "/collab/invitations/" + cInvite
	grantURL := auth.ConnectBaseURL + "/collab/grants/" + cGrant
	bad := []struct{ tool, url string }{
		{grant, "https://evil.example/collab/grants/" + cGrant},
		{grant, auth.ConnectBaseURL + "/other"},
		{grant, auth.ConnectBaseURL + "/collab/anything"},
		{grant, auth.ConnectBaseURL + "/collab/grants/cgr_1"},
		{grant, grantURL + "?next=https://evil.example"},
		{grant, grantURL + "#x"},
		{grant, grantURL + "/extra"},
		{grant, "http://connect.mctl.ai/collab/grants/" + cGrant},
		{grant, "https://connect.mctl.ai:8443/collab/grants/" + cGrant},
		{grant, "https://user@connect.mctl.ai/collab/grants/" + cGrant},
		{grant, "https://connect.mctl.ai.evil.example/collab/grants/" + cGrant},
		{grant, "https://CONNECT.mctl.ai/collab/grants/" + cGrant},
		{grant, invURL}, // the right host and shape, the wrong kind for this tool
		{inv, grantURL},
		{inv, auth.ConnectBaseURL + "/collab/invitations/cinv_1"},
		{inv, invURL + "?x=1"},
	}
	for _, c := range bad {
		e := decideEnv(t, `{"id":"x","decide_url":"`+c.url+`"}`)
		isErr, text := e.call(e.token(cPrnA), c.tool, validArgs(c.tool))
		if !isErr || strings.Contains(text, "evil.example") || strings.Contains(text, "/collab/") {
			t.Fatalf("%s accepted decide_url %q: err=%v text=%s", c.tool, c.url, isErr, text)
		}
	}
	for _, tool := range []string{grant, inv} {
		e := decideEnv(t, `{"id":"cgr_1"}`)
		if isErr, _ := e.call(e.token(cPrnA), tool, validArgs(tool)); !isErr {
			t.Fatalf("%s accepted a body without decide_url", tool)
		}
	}
	for _, c := range []struct{ tool, url string }{{grant, grantURL}, {inv, invURL}} {
		e := decideEnv(t, `{"id":"x","decide_url":"`+c.url+`"}`)
		if isErr, text := e.call(e.token(cPrnA), c.tool, validArgs(c.tool)); isErr {
			t.Fatalf("%s refused its own decide page %q: %s", c.tool, c.url, text)
		}
	}
}

func TestCollabRequestToolsCarryMustOpenNoteEveryCall(t *testing.T) {
	grantURL := auth.ConnectBaseURL + "/collab/grants/" + cGrant
	invURL := auth.ConnectBaseURL + "/collab/invitations/" + cInvite
	for _, c := range []struct{ tool, url string }{{"mctl_request_collab_grant", grantURL}, {"mctl_request_collab_invitation", invURL}} {
		body := `{"id":"x","decide_url":"` + c.url + `"}`
		e := decideEnv(t, body)
		isErr, blocks := e.callBlocks(e.token(cPrnA), c.tool, validArgs(c.tool))
		if isErr || len(blocks) != 2 {
			t.Fatalf("%s: err=%v blocks=%q", c.tool, isErr, blocks)
		}
		if blocks[0] != body {
			t.Fatalf("%s: first block is not the REST body unchanged: %q", c.tool, blocks[0])
		}
		if blocks[1] != mctlmcp.CollabRequestNote || !strings.Contains(blocks[1], "must open") || !strings.Contains(blocks[1], "cannot confirm") {
			t.Fatalf("%s: second block = %q", c.tool, blocks[1])
		}
	}
	// A read tool gets exactly one block: the note belongs to the request tools.
	e := newCollabEnv(t, envOpts{})
	if isErr, blocks := e.callBlocks(e.token(cPrnA), "mctl_list_collab_projects", map[string]any{}); isErr || len(blocks) != 1 {
		t.Fatalf("list tool: err=%v blocks=%q", isErr, blocks)
	}
}

func TestConnectDarkInvariant(t *testing.T) {
	e := newCollabEnv(t, envOpts{notReady: true})
	tok := e.token(cPrnA)
	for _, m := range []string{"tools/list", "tools/call"} {
		code, body := isoRPC(t, e.ts.URL, auth.ConnectHost, "/mcp", tok, m, map[string]any{"name": "mctl_list_collab_projects", "arguments": map[string]any{}})
		if code != http.StatusServiceUnavailable || !strings.Contains(body, "connect_unavailable") {
			t.Fatalf("%s while dark = %d %s", m, code, body)
		}
	}
	// Ready, MCP mounted, no collaboration handler: every tool fails closed.
	e = newCollabEnv(t, envOpts{noStore: true})
	tok = e.token(cPrnA)
	for _, name := range collabToolNames {
		if isErr, text := e.call(tok, name, validArgs(name)); !isErr {
			t.Fatalf("%s reported success without a collab handler: %s", name, text)
		}
	}
}
