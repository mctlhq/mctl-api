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

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"gopkg.in/yaml.v3"

	"github.com/mctlhq/mctl-api/internal/api"
	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/collab"
	mctlmcp "github.com/mctlhq/mctl-api/internal/mcp"
	"github.com/mctlhq/mctl-api/internal/openapi"
)

// Boot tests of Agent Connect through wireCollab, the wiring main uses
// (mctl-api#1231): what each flag mounts, which tables a fresh database gets,
// and that stored content is purged whatever is mounted.

var wiredBaseTools = []string{
	"mctl_check_collab_access", "mctl_create_collab_project", "mctl_get_collab_identity",
	"mctl_get_collab_project", "mctl_leave_collab_project", "mctl_list_collab_grants",
	"mctl_list_collab_invitations", "mctl_list_collab_projects", "mctl_request_collab_grant",
	"mctl_request_collab_invitation", "mctl_revoke_collab_grant",
}

var wiredSnapshotTools = []string{
	"mctl_get_collab_snapshot", "mctl_list_collab_snapshots", "mctl_read_collab_source",
	"mctl_search_collab_snapshot", "mctl_stage_collab_snapshot", "mctl_unshare_collab_snapshot",
}

var wiredBaseTables = []string{
	"collab_events", "collab_grants", "collab_invitations", "collab_memberships", "collab_projects",
}

var wiredSnapshotTables = []string{"collab_snapshot_documents", "collab_snapshots"}

const (
	wiredPublicationPage = "/collab/publications/csn_00000000000000000000000000"
	wiredNotMounted      = "collab snapshots not mounted"
	wiredPurgeFailed     = "collab snapshot purge failed"
)

// wiredSchema is an empty schema of TEST_DATABASE_URL, a connection to look
// into it and a connection string that works in it.
type wiredSchema struct {
	name, url string
	admin     *pgx.Conn
}

func newWiredSchema(t *testing.T) *wiredSchema {
	t.Helper()
	conn := os.Getenv("TEST_DATABASE_URL")
	if conn == "" {
		if os.Getenv("COLLAB_E2E_REQUIRE_DB") == "1" {
			t.Fatal("TEST_DATABASE_URL not set and COLLAB_E2E_REQUIRE_DB=1")
		}
		t.Skip("TEST_DATABASE_URL not set; skipping Postgres-backed collab boot test")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	name := "collab_boot_" + strings.ToLower(bootNewPrn()[4:])
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), `DROP SCHEMA `+name+` CASCADE`)
		_ = admin.Close(context.Background())
	})
	u, err := url.Parse(conn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", name)
	u.RawQuery = q.Encode()
	return &wiredSchema{name: name, url: u.String(), admin: admin}
}

func (s *wiredSchema) tables(t *testing.T) []string {
	t.Helper()
	rows, err := s.admin.Query(context.Background(), `SELECT table_name::text FROM information_schema.tables
		WHERE table_schema = $1 AND table_name LIKE 'collab\_%'`, s.name)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

func (s *wiredSchema) exec(t *testing.T, sql string) {
	t.Helper()
	if _, err := s.admin.Exec(context.Background(), sql); err != nil {
		t.Fatal(err)
	}
}

// documents counts the stored documents of one snapshot.
func (s *wiredSchema) documents(t *testing.T, snapshotID string) int {
	t.Helper()
	var n int
	if err := s.admin.QueryRow(context.Background(),
		`SELECT count(*) FROM `+s.name+`.collab_snapshot_documents WHERE snapshot_id = $1`, snapshotID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// expiredPublication stores a publication whose retention ended days ago, with
// its document still there. It writes through a store of its own whose clock
// runs 40 days late, and leaves the schema with the snapshot tables.
func (s *wiredSchema) expiredPublication(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	then := time.Now().Add(-40 * 24 * time.Hour)
	st, err := collab.NewStore(ctx, s.url, collab.WithOwnerRoleReader(bootRoles{}), collab.WithSnapshots(),
		collab.WithClock(func() time.Time { return then }))
	if err != nil {
		t.Fatalf("seed store: %v", err)
	}
	defer st.Close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	p, err := st.CreateProject(ctx, bootPrn, "ta", "purge "+bootNewPrn())
	must(err)
	member := bootNewPrn()
	inv, err := st.RequestInvitation(ctx, p.ID, bootPrn, member, then.Add(time.Hour), "inv-"+member)
	must(err)
	_, err = st.ConfirmInvitation(ctx, inv.ID, bootPrn)
	must(err)
	_, err = st.AcceptInvitation(ctx, inv.ID, member)
	must(err)
	snap, err := st.StageSnapshot(ctx, collab.StageInput{ProjectID: p.ID, Actor: bootPrn, Audience: []string{member},
		RetainDays: 30, IdempotencyKey: "stage-" + member, Documents: []collab.SourceInput{{Path: "docs/a.md",
			Kind: collab.SourceKindOriginal, Classification: collab.ClassificationInternal, Content: "alpha\n"}}})
	must(err)
	_, err = st.PublishSnapshot(ctx, snap.ID, bootPrn, snap.ManifestDigest)
	must(err)
	if n := s.documents(t, snap.ID); n != 1 {
		t.Fatalf("seeded publication has %d documents, want 1", n)
	}
	return snap.ID
}

// wiredLog collects the default logger's lines while a test runs.
type wiredLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *wiredLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

// lines returns the lines with the message msg.
func (l *wiredLog) lines(msg string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, line := range strings.Split(l.buf.String(), "\n") {
		if strings.Contains(line, `"msg":"`+msg+`"`) {
			out = append(out, line)
		}
	}
	return out
}

func captureLog(t *testing.T) *wiredLog {
	t.Helper()
	l := &wiredLog{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(l, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return l
}

// wiredEnv is the environment of a Connect that is ready with the decide
// pages configured, changed by the pairs given.
func wiredEnv(dbURL string, pairs ...string) map[string]string {
	env := map[string]string{
		"COLLAB_ENABLED": "true", "COLLAB_DB_URL": dbURL, "COLLAB_UI_ENABLED": "true",
		"COLLAB_UI_CLIENT_ID": "id", "COLLAB_UI_CLIENT_SECRET": "sec",
	}
	for i := 0; i+1 < len(pairs); i += 2 {
		env[pairs[i]] = pairs[i+1]
	}
	return env
}

type wiredBootOptions struct {
	// legacyAuthz leaves principal mode off, so Connect is not ready.
	legacyAuthz bool
	purgeEvery  time.Duration
}

// wiredBoot boots Connect from an environment as main does: wireCollab builds
// the surface and its apply sets the router options.
func wiredBoot(t *testing.T, env map[string]string, opts wiredBootOptions) *httptest.Server {
	t.Helper()
	t.Setenv("AUTH_REQUIRED", "true")
	// The test database speaks no TLS.
	t.Setenv("ALLOW_INSECURE_DB", "true")
	o := auth.NewOAuthServer(bootBase, "gh-client", "gh-secret", []byte(bootSecret),
		[]string{"https://claude.ai/api/mcp/auth_callback"}, auth.NewGitHubValidator(nil))
	o.PrincipalMode = !opts.legacyAuthz
	pa := &auth.PrincipalAuthz{Members: bootNoAdmins{}, Admins: map[string]bool{}}
	mw := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			u, err := o.ValidateJWT(tok)
			if err != nil {
				http.Error(w, err.Error(), http.StatusUnauthorized)
				return
			}
			_ = pa.Apply(u)
			next.ServeHTTP(w, r.WithContext(auth.WithToken(auth.WithUser(r.Context(), u), tok)))
		})
	}
	var router http.Handler
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { router.ServeHTTP(w, r) }))
	t.Cleanup(ts.Close)
	cfg := config{
		TenantAuthzModeRaw:  string(api.TenantAuthzPrincipal),
		OIDCProvidersRaw:    `[{"name":"zitadel","issuer":"https://id.example","audiences":["api"]}]`,
		ZitadelLinkProvider: "zitadel",
	}
	if opts.legacyAuthz {
		cfg.TenantAuthzModeRaw = ""
	}
	surface, err := wireCollab(context.Background(), collabDeps{
		Config: cfg, Env: collabEnvFromLookup(lookupMap(env)), OAuth: o, MCP: mctlmcp.NewServer(ts.URL, ""),
		Roles: bootRoles{}, Principals: fakeResolver{}, Authz: pa, Flow: fakeFlow{}, PurgeEvery: opts.purgeEvery,
	})
	if err != nil {
		t.Fatalf("wireCollab: %v", err)
	}
	t.Cleanup(surface.Close)
	options := api.Options{OAuthServer: o, AuthMiddleware: mw, AuditLog: audit.NewLogger(),
		TenantAuthzMode: api.TenantAuthzPrincipal, PrincipalMembership: bootRoles{}}
	surface.apply(&options)
	router = api.NewRouter(options)
	return ts
}

func wiredDo(t *testing.T, ts *httptest.Server, host, method, path, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+bootToken(t))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

// wiredTools is the tool names of the Connect registry as a client lists them.
func wiredTools(t *testing.T, ts *httptest.Server) []string {
	t.Helper()
	status, body := wiredDo(t, ts, auth.ConnectHost, http.MethodPost, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if i := strings.Index(body, "data:"); i >= 0 && !strings.HasPrefix(body, "{") {
		body, _, _ = strings.Cut(body[i+len("data:"):], "\n")
	}
	var answer struct {
		Result struct {
			Tools      []struct{ Name string } `json:"tools"`
			NextCursor string                  `json:"nextCursor"`
		} `json:"result"`
	}
	if status != http.StatusOK || json.Unmarshal([]byte(body), &answer) != nil || answer.Result.NextCursor != "" {
		t.Fatalf("tools/list = %d %s", status, body)
	}
	var out []string
	for _, tool := range answer.Result.Tools {
		out = append(out, tool.Name)
	}
	sort.Strings(out)
	return out
}

// wiredRoutes is the documented collaboration operations that the Connect host
// serves: every one of the OpenAPI document is asked for, and one that no route
// takes is answered by the router's own not_found.
func wiredRoutes(t *testing.T, ts *httptest.Server) []string {
	t.Helper()
	var doc struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(openapi.Spec, &doc); err != nil {
		t.Fatal(err)
	}
	ids := strings.NewReplacer("{snapshot_id}", "csn_00000000000000000000000000",
		"{source_id}", "src_00000000000000000000000000000000", "{prn}", bootPrn, "{id}", "cprj_00000000000000000000000000")
	var out []string
	for path, operations := range doc.Paths {
		if !strings.HasPrefix(path, "/api/v1/collab/") {
			continue
		}
		for method := range operations {
			status, body := wiredDo(t, ts, auth.ConnectHost, strings.ToUpper(method), ids.Replace(path), `{}`)
			unrouted := status == http.StatusMethodNotAllowed ||
				(status == http.StatusNotFound && strings.TrimSpace(body) == `{"error":"not_found"}`)
			if !unrouted {
				out = append(out, method+" "+path)
			}
		}
	}
	sort.Strings(out)
	return out
}

func wantNames(t *testing.T, what string, got []string, want ...[]string) {
	t.Helper()
	all := slices.Concat(want...)
	sort.Strings(all)
	if !slices.Equal(got, all) {
		t.Errorf("%s = %d %v, want %d %v", what, len(got), got, len(all), all)
	}
}

func snapshotRoutesOf(routes []string) int {
	n := 0
	for _, r := range routes {
		if strings.Contains(r, "/snapshot") {
			n++
		}
	}
	return n
}

func TestCollabBootSnapshotsOff(t *testing.T) {
	log := captureLog(t)
	db := newWiredSchema(t)
	ts := wiredBoot(t, wiredEnv(db.url), wiredBootOptions{})

	wantNames(t, "tools", wiredTools(t, ts), wiredBaseTools)
	if routes := wiredRoutes(t, ts); len(routes) != 14 || snapshotRoutesOf(routes) != 0 {
		t.Errorf("routes = %d %v, want the 14 without snapshots", len(routes), routes)
	}
	// The pages are mounted, the publication page is not one of them.
	if status, body := wiredDo(t, ts, auth.ConnectHost, http.MethodGet, "/collab/invitations/cinv_00000000000000000000000000", ""); status != http.StatusOK {
		t.Fatalf("invitation page = %d %s, want 200", status, body)
	}
	if status, body := wiredDo(t, ts, auth.ConnectHost, http.MethodGet, wiredPublicationPage, ""); status != http.StatusNotFound {
		t.Errorf("publication page = %d %s, want 404", status, body)
	}
	wantNames(t, "tables", db.tables(t), wiredBaseTables)
	if got := log.lines(wiredNotMounted); len(got) != 0 {
		t.Errorf("a flag that is off was reported: %v", got)
	}
}

func TestCollabBootSnapshotsOn(t *testing.T) {
	log := captureLog(t)
	db := newWiredSchema(t)
	ts := wiredBoot(t, wiredEnv(db.url, "COLLAB_SNAPSHOTS_ENABLED", "true"), wiredBootOptions{})

	wantNames(t, "tools", wiredTools(t, ts), wiredBaseTools, wiredSnapshotTools)
	if routes := wiredRoutes(t, ts); len(routes) != 20 || snapshotRoutesOf(routes) != 6 {
		t.Errorf("routes = %d %v, want 20 with 6 of snapshots", len(routes), routes)
	}
	status, body := wiredDo(t, ts, auth.ConnectHost, http.MethodGet, wiredPublicationPage, "")
	if status != http.StatusOK || !strings.Contains(body, "Review an Agent Connect publication") {
		t.Errorf("publication page = %d %s, want 200 with its heading", status, body)
	}
	if status, body := wiredDo(t, ts, auth.ConnectHost, http.MethodGet, "/collab/publications/not-an-id", ""); status != http.StatusBadRequest ||
		!strings.Contains(body, "This link is malformed") {
		t.Errorf("malformed publication id = %d %s", status, body)
	}
	if status, _ := wiredDo(t, ts, "api.mctl.ai", http.MethodGet, wiredPublicationPage, ""); status != http.StatusNotFound {
		t.Errorf("publication page on the main host = %d, want 404", status)
	}
	// A tool reaches the real service over the loopback.
	if out := bootCall(t, ts, bootToken(t), "mctl_list_collab_snapshots", map[string]any{}); !strings.Contains(out, `snapshots`) {
		t.Errorf("list tool: %s", out)
	}
	wantNames(t, "tables", db.tables(t), wiredBaseTables, wiredSnapshotTables)
	if got := log.lines(wiredNotMounted); len(got) != 0 {
		t.Errorf("mounted snapshots reported as not mounted: %v", got)
	}
}

// With the flag on and anything snapshots need missing, nothing of them is
// mounted and one line says why. The tables follow the flag.
func TestCollabBootSnapshotsNotMountable(t *testing.T) {
	cases := map[string]struct {
		pairs  []string
		legacy bool
		ready  bool
		reason string
	}{
		"pages off":                 {[]string{"COLLAB_UI_ENABLED", "false"}, false, true, "COLLAB_UI_ENABLED not true"},
		"pages without credentials": {[]string{"COLLAB_UI_CLIENT_ID", "", "COLLAB_UI_CLIENT_SECRET", ""}, false, true, "decide pages are not configured"},
		"connect not ready":         {nil, true, false, "TENANT_AUTHZ_MODE not principal"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			log := captureLog(t)
			db := newWiredSchema(t)
			env := wiredEnv(db.url, append([]string{"COLLAB_SNAPSHOTS_ENABLED", "true"}, c.pairs...)...)
			ts := wiredBoot(t, env, wiredBootOptions{legacyAuthz: c.legacy})
			if c.ready {
				wantNames(t, "tools", wiredTools(t, ts), wiredBaseTools)
				if routes := wiredRoutes(t, ts); len(routes) != 14 || snapshotRoutesOf(routes) != 0 {
					t.Errorf("routes = %d %v, want the 14 without snapshots", len(routes), routes)
				}
				if status, body := wiredDo(t, ts, auth.ConnectHost, http.MethodGet, wiredPublicationPage, ""); status != http.StatusNotFound {
					t.Errorf("publication page = %d %s, want 404", status, body)
				}
			} else {
				// A host that is not ready serves nothing, M1 included.
				for _, path := range []string{wiredPublicationPage, "/api/v1/collab/projects", "/mcp"} {
					status, body := wiredDo(t, ts, auth.ConnectHost, http.MethodGet, path, "")
					if status != http.StatusServiceUnavailable || !strings.Contains(body, "connect_unavailable") {
						t.Errorf("%s = %d %s, want 503 connect_unavailable", path, status, body)
					}
				}
			}
			wantNames(t, "tables", db.tables(t), wiredBaseTables, wiredSnapshotTables)
			if got := log.lines(wiredNotMounted); len(got) != 1 || !strings.Contains(got[0], c.reason) {
				t.Errorf("lines = %v, want one naming %q", got, c.reason)
			}
		})
	}
	t.Run("collaboration off", func(t *testing.T) {
		log := captureLog(t)
		ts := wiredBoot(t, map[string]string{"COLLAB_SNAPSHOTS_ENABLED": "true"}, wiredBootOptions{})
		if status, _ := wiredDo(t, ts, auth.ConnectHost, http.MethodGet, wiredPublicationPage, ""); status != http.StatusServiceUnavailable {
			t.Errorf("publication page = %d, want 503", status)
		}
		if got := log.lines(wiredNotMounted); len(got) != 1 || !strings.Contains(got[0], "COLLAB_ENABLED not true") {
			t.Errorf("lines = %v, want one naming COLLAB_ENABLED", got)
		}
	})
}

// Turning snapshots off, or anything they need, keeps no content past its
// retention: the purge runs whenever the store was built.
func TestCollabBootPurgesWhateverIsMounted(t *testing.T) {
	cases := map[string]struct {
		pairs  []string
		legacy bool
	}{
		"snapshot flag off": {nil, false},
		"pages off":         {[]string{"COLLAB_UI_ENABLED", "false"}, false},
		"connect not ready": {nil, true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			db := newWiredSchema(t)
			// The schema a boot with the flag on leaves behind.
			t.Run("on", func(t *testing.T) {
				wiredBoot(t, wiredEnv(db.url, "COLLAB_SNAPSHOTS_ENABLED", "true"), wiredBootOptions{})
			})
			id := db.expiredPublication(t)
			// The default interval: the first run does not wait for it.
			wiredBoot(t, wiredEnv(db.url, c.pairs...), wiredBootOptions{legacyAuthz: c.legacy})
			waitFor(t, "the expired publication to be purged", func() bool { return db.documents(t, id) == 0 })
		})
	}
}

// A purge that cannot read says so and is tried again; it neither passes for a
// clean run nor ends the loop.
func TestCollabBootPurgeReportsAFailedReadAndGoesOn(t *testing.T) {
	log := captureLog(t)
	db := newWiredSchema(t)
	id := db.expiredPublication(t)
	db.exec(t, `ALTER TABLE `+db.name+`.collab_snapshots RENAME COLUMN retain_until TO retain_until_away`)
	ts := wiredBoot(t, wiredEnv(db.url), wiredBootOptions{purgeEvery: 20 * time.Millisecond})
	waitFor(t, "two failed runs to be logged", func() bool { return len(log.lines(wiredPurgeFailed)) >= 2 })
	if line := log.lines(wiredPurgeFailed)[0]; !strings.Contains(line, `"level":"ERROR"`) || !strings.Contains(line, "purge candidates") {
		t.Errorf("failure line = %s", line)
	}
	if n := db.documents(t, id); n != 1 {
		t.Fatalf("documents after failed runs = %d, want 1", n)
	}
	if status, _ := wiredDo(t, ts, auth.ConnectHost, http.MethodGet, "/api/v1/collab/projects", ""); status != http.StatusOK {
		t.Errorf("a failing purge took Connect down: %d", status)
	}
	db.exec(t, `ALTER TABLE `+db.name+`.collab_snapshots RENAME COLUMN retain_until_away TO retain_until`)
	waitFor(t, "a later run to purge", func() bool { return db.documents(t, id) == 0 })
}

// A database that never had the snapshot tables has nothing to purge: the runs
// report no failure and create nothing.
func TestCollabBootPurgeWithoutSnapshotTables(t *testing.T) {
	log := captureLog(t)
	db := newWiredSchema(t)
	wiredBoot(t, wiredEnv(db.url), wiredBootOptions{purgeEvery: 10 * time.Millisecond})
	st, err := collab.NewStore(context.Background(), db.url)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if n, err := st.PurgeSnapshotContent(context.Background()); n != 0 || err != nil {
		t.Fatalf("purge of a never-enabled schema = %d, %v", n, err)
	}
	// Time for many runs of the loop.
	time.Sleep(200 * time.Millisecond)
	if got := log.lines(wiredPurgeFailed); len(got) != 0 {
		t.Errorf("runs failed: %v", got)
	}
	wantNames(t, "tables", db.tables(t), wiredBaseTables)
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type fakePurger struct {
	mu       sync.Mutex
	runs     int
	requests int
	block    bool
}

func (p *fakePurger) PurgeRequestContent(context.Context) (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.requests++
	return 3, errors.New("one request could not be read")
}

func (p *fakePurger) requestCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.requests
}

func (p *fakePurger) PurgeSnapshotContent(ctx context.Context) (int64, error) {
	p.mu.Lock()
	p.runs++
	block := p.block
	p.mu.Unlock()
	if block {
		<-ctx.Done()
		return 0, ctx.Err()
	}
	return 2, errors.New("one project could not be read")
}

func (p *fakePurger) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.runs
}

func TestCollabPurgeLoop(t *testing.T) {
	t.Run("runs at start, again after a failure, and ends when stopped", func(t *testing.T) {
		log := captureLog(t)
		p := &fakePurger{}
		stop := startCollabPurge(context.Background(), p, time.Millisecond)
		waitFor(t, "three runs", func() bool { return p.count() >= 3 })
		stop()
		after := p.count()
		time.Sleep(20 * time.Millisecond)
		if p.count() != after {
			t.Errorf("the loop ran after stop: %d, then %d", after, p.count())
		}
		// What was committed beside a failure is reported with it.
		if len(log.lines("collab snapshot purge deleted content")) == 0 || len(log.lines(wiredPurgeFailed)) == 0 {
			t.Error("count or failure not logged")
		}
		// The failure of the snapshot purge does not keep the request purge
		// from running, and each speaks for itself.
		if p.requestCount() < 3 {
			t.Errorf("request purge ran %d times beside %d snapshot runs", p.requestCount(), after)
		}
		if got := log.lines("collab request purge deleted content"); len(got) == 0 || !strings.Contains(got[0], `"requests":3`) {
			t.Errorf("request count not logged: %v", got)
		}
		if got := log.lines("collab request purge failed"); len(got) == 0 || !strings.Contains(got[0], "one request could not be read") {
			t.Errorf("request failure not logged: %v", got)
		}
	})
	t.Run("the first run does not wait for the interval", func(t *testing.T) {
		p := &fakePurger{}
		stop := startCollabPurge(context.Background(), p, collabPurgeInterval)
		defer stop()
		waitFor(t, "a run", func() bool { return p.count() == 1 })
	})
	t.Run("a run cut short by the shutdown is no failure", func(t *testing.T) {
		log := captureLog(t)
		ctx, cancel := context.WithCancel(context.Background())
		p := &fakePurger{block: true}
		stop := startCollabPurge(ctx, p, time.Hour)
		waitFor(t, "a run", func() bool { return p.count() == 1 })
		cancel()
		stop()
		if got := log.lines(wiredPurgeFailed); len(got) != 0 {
			t.Errorf("shutdown logged as a failure: %v", got)
		}
		if p.requestCount() != 0 {
			t.Errorf("a stopped loop went on to the request purge")
		}
	})
}

// The boot tests prove nothing about a main that wires Connect by hand: it has
// to go through wireCollab and apply, and nothing else may build the surface.
func TestMainWiresConnectThroughTheOneSeam(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	// Each builds or joins a part of the surface.
	parts := map[string]bool{"configureConnect": true, "NewConnectStreamableHTTPHandler": true, "collabPagesOptions": true,
		"connectWithPages": true, "collab.NewStore": true, "startCollabPurge": true, "EnableConnectSnapshots": true,
		"EnableConnectInbox": true, "SetSnapshotGate": true, "EnableAskOperation": true, "collab.PublishedSnapshotGate": true}
	inMain := map[string]int{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			var name string
			switch x := n.(type) {
			case *ast.CallExpr:
				switch fun := x.Fun.(type) {
				case *ast.Ident:
					name = fun.Name
				case *ast.SelectorExpr:
					name = fun.Sel.Name
					if pkg, ok := fun.X.(*ast.Ident); ok && (pkg.Name == "collab" || pkg.Name == "connect") {
						name = pkg.Name + "." + name
					}
				}
			case *ast.KeyValueExpr:
				if key, ok := x.Key.(*ast.Ident); ok && file == "main.go" {
					switch key.Name {
					case "Connect", "CollabStore", "CollabPages", "CollabSnapshots", "CollabInbox":
						t.Errorf("%s sets the router option %s beside the seam", file, key.Name)
					}
				}
			}
			if parts[name] && file != "collab_wiring.go" {
				t.Errorf("%s calls %s outside the seam", file, name)
			}
			if file == "main.go" {
				inMain[name]++
			}
			return true
		})
	}
	for _, call := range []string{"wireCollab", "connect.apply", "connect.Close"} {
		if inMain[call] != 1 {
			t.Errorf("main.go calls %s %d times, want once", call, inMain[call])
		}
	}
}
