package api_test

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	mctlapi "github.com/mctlhq/mctl-api/internal/api"
	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/operations"
	"github.com/mctlhq/mctl-api/internal/portalallowlist"
	"github.com/mctlhq/mctl-api/internal/workitems"
)

const allowlistFixtureJSON = `{
  "$comment": "fixture comment that states the mutatingOnPortal rule for this test",
  "portal": "mcp",
  "server": "api",
  "default_disabled": true,
  "tools": [
    {"name": "mctl_list_tenants", "enabled": false, "reason": "Lists the caller's own tenants and nothing about anyone else on this surface."},
    {"name": "mctl_deploy_service", "enabled": true, "reason": "Changes what runs in production for a team and a service, vouched separately."}
  ]
}
`

const allowlistReason = "Lists the caller's own tenants and nothing about anyone else; fine on the shared portal."

type fakeAllowlistGit struct {
	mu       sync.Mutex
	current  []byte
	commit   string
	opened   []byte
	prURL    string
	vendored []byte
	sources  string            // empty: names sourceCommit
	baseline string            // empty: names both fixture tools
	sourceAt map[string][]byte // empty: the vendored bytes
	opens    int
	permErr  bool
	branch   bool
}

func (f *fakeAllowlistGit) Current(context.Context) (portalallowlist.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.permErr {
		return portalallowlist.Snapshot{}, fmt.Errorf("%w: github answered 404 reading mctlhq/mctl-api main. A repository outside this token's repository list is 404, not 403. Opening the allowlist pull request needs contents:write and pull-requests:write on mctlhq/mctl-api", portalallowlist.ErrAppPermission)
	}
	return portalallowlist.Snapshot{Content: append([]byte(nil), f.current...), Commit: f.commit, Tree: strings.Repeat("e", 40)}, nil
}

func (f *fakeAllowlistGit) OpenPullRequest(_ context.Context, _ portalallowlist.Snapshot, content []byte, _, _ string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opens++
	f.opened = append([]byte(nil), content...)
	if f.permErr {
		return "", fmt.Errorf("%w: github answered 403 creating the pull request (needs contents:write and pull-requests:write on mctlhq/mctl-api)", portalallowlist.ErrAppPermission)
	}
	if f.branch {
		return "", fmt.Errorf("%w: portal-allowlist/abc", portalallowlist.ErrBranchConflict)
	}
	return f.prURL, nil
}

const (
	sourceCommit  = "5555555555555555555555555555555555555555"
	gitopsCommit  = "6666666666666666666666666666666666666666"
	goodSources   = `{"servers":{"api":{"repo":"mctlhq/mctl-api","path":"docs/portal-allowlist.json","ref":"main","sha":"` + sourceCommit + `"}}}`
	goodBaseline  = `{"servers":{"api":{"tools_enabled":2,"enabled_tools":["mctl_deploy_service","mctl_list_tenants"]}}}`
	staleBaseline = `{"servers":{"api":{"tools_enabled":1,"enabled_tools":["mctl_deploy_service"]}}}`
)

func (f *fakeAllowlistGit) Vendored(context.Context) (portalallowlist.Vendored, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v := portalallowlist.Vendored{Commit: gitopsCommit, Content: append([]byte(nil), f.vendored...),
		Sources: []byte(goodSources), Baseline: []byte(goodBaseline)}
	if f.sources != "" {
		v.Sources = []byte(f.sources)
	}
	if f.baseline != "" {
		v.Baseline = []byte(f.baseline)
	}
	return v, nil
}

func (f *fakeAllowlistGit) SourceAt(_ context.Context, commit string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sourceAt == nil {
		return append([]byte(nil), f.vendored...), nil
	}
	b, ok := f.sourceAt[commit]
	if !ok {
		return nil, portalallowlist.ErrGitUnavailable
	}
	return b, nil
}

func (f *fakeAllowlistGit) setVendored(b []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.vendored = append([]byte(nil), b...)
}

func (f *fakeAllowlistGit) openedBytes() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]byte(nil), f.opened...)
}

type allowlistFixture struct {
	router   http.Handler
	wi       *workitems.Store
	git      *fakeAllowlistGit
	dispatch *recordingDispatcher
}

func newAllowlistFixture(t *testing.T) *allowlistFixture {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("TEST_DATABASE_URL is unset in CI: the cloudflare-apply grant tests must run, not skip")
		}
		t.Skip("TEST_DATABASE_URL not set")
	}
	t.Setenv("AUTH_REQUIRED", "false")
	ctx := context.Background()
	wi, err := workitems.NewStore(ctx, dsn)
	if err != nil {
		t.Fatalf("workitems.NewStore: %v", err)
	}
	clean := func() {
		if pool, err := pgxpool.New(ctx, dsn); err == nil {
			_, _ = pool.Exec(ctx, `DELETE FROM action_approval_requests WHERE action_kind=$1`, workitems.ActionKindCloudflareApply)
			pool.Close()
		}
	}
	clean()
	t.Cleanup(func() { clean(); wi.Close() })
	f := &allowlistFixture{
		wi: wi,
		git: &fakeAllowlistGit{
			current: []byte(allowlistFixtureJSON), commit: strings.Repeat("a", 40),
			prURL: "https://github.com/mctlhq/mctl-api/pull/42", vendored: []byte(allowlistFixtureJSON),
		},
		dispatch: &recordingDispatcher{},
	}
	f.router = mctlapi.NewRouter(mctlapi.Options{
		Registry: operations.NewRegistry(), GitReader: &fakeGitReader{}, AuditLog: audit.NewLogger(),
		Executor: &fakeExecutor{}, WorkItems: wi, WorkflowDispatcher: f.dispatch,
		CloudflareApply: &mctlapi.CloudflareApplyOptions{
			Git: f.git, ReadOnly: map[string]struct{}{"mctl_list_tenants": {}},
			VouchedMutating: map[string]struct{}{"mctl_deploy_service": {}},
		},
	})
	return f
}

func allowlistBody() map[string]any {
	return map[string]any{"kind": "cloudflare-apply", "enable": []string{"mctl_list_tenants"}, "disable": []string{}, "reason": allowlistReason}
}

func TestCloudflareApplyGrantOpensAPRAndDoesNotDispatchUntilVendored(t *testing.T) {
	f := newAllowlistFixture(t)
	w := postAsRaw(t, f.router, "/api/v1/release/grants", allowlistBody(), adminUser)
	assertStatus(t, w, http.StatusCreated)
	got := decodeJSON(t, w)
	if got["pull_request_url"] != "https://github.com/mctlhq/mctl-api/pull/42" {
		t.Fatalf("pull request %v", got["pull_request_url"])
	}
	if got["root"] != "infrastructure/cloudflare/portal" || got["allow_destroy"] != false {
		t.Fatalf("pin %v %v", got["root"], got["allow_destroy"])
	}
	id, _ := got["grant_id"].(string)
	if !strings.HasPrefix(id, "aar_") {
		t.Fatalf("grant id %v", got["grant_id"])
	}
	enable, _ := got["enable"].([]any)
	if len(enable) != 1 || enable[0] != "mctl_list_tenants" {
		t.Fatalf("enable %v", got["enable"])
	}
	if f.dispatch.count() != 0 {
		t.Fatal("a pending grant dispatched")
	}
	opened := f.git.openedBytes()
	if portalallowlist.ContentSHA256(opened) != got["content_sha256"] {
		t.Fatal("the grant hash is not the pull request bytes")
	}
	if !strings.Contains(string(opened), `"default_disabled": true`) {
		t.Fatal("default_disabled moved")
	}

	// Replay returns the same grant. The pull-request call runs again and
	// resolves the existing one; it does not mint a second grant.
	w = postAsRaw(t, f.router, "/api/v1/release/grants", allowlistBody(), adminUser)
	assertStatus(t, w, http.StatusOK)
	if decodeJSON(t, w)["grant_id"] != id {
		t.Fatalf("replay grant %v", decodeJSON(t, w)["grant_id"])
	}

	// Not decided yet.
	w = postAsRaw(t, f.router, "/api/v1/release/grants/"+id+"/execute", map[string]any{}, adminUser)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "cloudflare_apply_not_decided") {
		t.Fatalf("execute pending: %d %s", w.Code, w.Body)
	}

	a, err := f.wi.ActionApproval(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.wi.DecideCloudflareApplyApproval(context.Background(), workitems.ReleaseDecisionInput{
		ID: id, DecidedBy: "oidc:owner", DecidedByPrincipalID: "prn_owner", Approve: true,
		Evidence: workitems.ReleaseEvidence{Schema: workitems.ReleaseEvidenceSchema, ArgsDigest: a.ArgsDigest,
			Issuer: "https://auth.example", Subject: "owner", ClientID: "release-page", AuthTime: 1_800_000_000, AMR: []string{"mfa"}},
	}); err != nil {
		t.Fatal(err)
	}

	// Approved, but gitops still has the old file.
	w = postAsRaw(t, f.router, "/api/v1/release/grants/"+id+"/execute", map[string]any{}, adminUser)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "cloudflare_apply_not_vendored") {
		t.Fatalf("not vendored: %d %s", w.Code, w.Body)
	}
	if f.dispatch.count() != 0 {
		t.Fatal("dispatched before the vendor pull request merged")
	}
	if st := allowlistState(t, f, id); st != workitems.ApprovalApproved {
		t.Fatalf("state %s, want approved", st)
	}

	f.git.setVendored(opened)
	w = postAsRaw(t, f.router, "/api/v1/release/grants/"+id+"/execute", map[string]any{}, adminUser)
	assertStatus(t, w, http.StatusOK)
	dispatched := decodeJSON(t, w)
	if dispatched["status"] != "dispatched" || dispatched["runs_url"] != "https://github.com/mctlhq/mctl-gitops/actions/workflows/cloudflare-apply.yml" {
		t.Fatalf("dispatch response %v", dispatched)
	}
	if f.dispatch.count() != 1 {
		t.Fatalf("%d dispatches", f.dispatch.count())
	}
	c := f.dispatch.calls[0]
	if c.owner != "mctlhq" || c.repo != "mctl-gitops" || c.workflow != "cloudflare-apply.yml" || c.ref != "main" {
		t.Fatalf("target %s/%s %s@%s", c.owner, c.repo, c.workflow, c.ref)
	}
	if c.inputs["root"] != "infrastructure/cloudflare/portal" || c.inputs["allow_destroy"] != "false" || len(c.inputs) != 2 {
		t.Fatalf("inputs %v", c.inputs)
	}
	if st := allowlistState(t, f, id); st != workitems.ApprovalExecuted {
		t.Fatalf("state %s, want executed", st)
	}

	w = postAsRaw(t, f.router, "/api/v1/release/grants/"+id+"/execute", map[string]any{}, adminUser)
	if w.Code != http.StatusConflict || f.dispatch.count() != 1 {
		t.Fatalf("second execute %d dispatches %d body %s", w.Code, f.dispatch.count(), w.Body)
	}
}

func TestCloudflareApplyGrantRejectsMutatingEnableAndCallerRoot(t *testing.T) {
	f := newAllowlistFixture(t)
	w := postAsRaw(t, f.router, "/api/v1/release/grants", map[string]any{
		"kind": "cloudflare-apply", "enable": []string{"mctl_deploy_service"}, "reason": allowlistReason,
	}, adminUser)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "cloudflare_apply_mutating_tool") {
		t.Fatalf("mutating enable: %d %s", w.Code, w.Body)
	}
	if f.git.opens != 0 {
		t.Fatal("a refused enable opened a pull request")
	}
	w = postAsRaw(t, f.router, "/api/v1/release/grants", map[string]any{
		"kind": "cloudflare-apply", "enable": []string{"mctl_list_tenants"}, "reason": allowlistReason,
		"root": "infrastructure/cloudflare/account", "allow_destroy": true,
	}, adminUser)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("caller root: %d %s", w.Code, w.Body)
	}
	if f.git.opens != 0 || f.dispatch.count() != 0 {
		t.Fatal("a body that named root or allow_destroy was accepted")
	}
}

func TestCloudflareApplyFailedDispatchReturnsTheGrant(t *testing.T) {
	f := newAllowlistFixture(t)
	w := postAsRaw(t, f.router, "/api/v1/release/grants", allowlistBody(), adminUser)
	assertStatus(t, w, http.StatusCreated)
	id := decodeJSON(t, w)["grant_id"].(string)
	a, err := f.wi.ActionApproval(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.wi.DecideCloudflareApplyApproval(context.Background(), workitems.ReleaseDecisionInput{
		ID: id, DecidedBy: "oidc:owner", DecidedByPrincipalID: "prn_owner", Approve: true,
		Evidence: workitems.ReleaseEvidence{Schema: workitems.ReleaseEvidenceSchema, ArgsDigest: a.ArgsDigest,
			Issuer: "https://auth.example", Subject: "owner", ClientID: "release-page", AuthTime: 1_800_000_000, AMR: []string{"mfa"}},
	}); err != nil {
		t.Fatal(err)
	}
	f.git.setVendored(f.git.openedBytes())
	f.dispatch.setErr(context.DeadlineExceeded)
	w = postAsRaw(t, f.router, "/api/v1/release/grants/"+id+"/execute", map[string]any{}, adminUser)
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "cloudflare_apply_dispatch_failed") {
		t.Fatalf("failed dispatch: %d %s", w.Code, w.Body)
	}
	if st := allowlistState(t, f, id); st != workitems.ApprovalApproved {
		t.Fatalf("state after failure %s, want approved", st)
	}
	f.dispatch.setErr(nil)
	w = postAsRaw(t, f.router, "/api/v1/release/grants/"+id+"/execute", map[string]any{}, adminUser)
	assertStatus(t, w, http.StatusOK)
	if f.dispatch.count() != 2 {
		t.Fatalf("retry dispatches %d, want 2 (the failed one and the accepted one)", f.dispatch.count())
	}
}

// The vendored bytes match, but gitops main does not stand behind them: the
// decision is kept and nothing is dispatched until it does.
func TestCloudflareApplyDispatchNeedsProvenanceAndBaseline(t *testing.T) {
	f := newAllowlistFixture(t)
	w := postAsRaw(t, f.router, "/api/v1/release/grants", allowlistBody(), adminUser)
	assertStatus(t, w, http.StatusCreated)
	id := decodeJSON(t, w)["grant_id"].(string)
	a, err := f.wi.ActionApproval(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.wi.DecideCloudflareApplyApproval(context.Background(), workitems.ReleaseDecisionInput{
		ID: id, DecidedBy: "oidc:owner", DecidedByPrincipalID: "prn_owner", Approve: true,
		Evidence: workitems.ReleaseEvidence{Schema: workitems.ReleaseEvidenceSchema, ArgsDigest: a.ArgsDigest,
			Issuer: "https://auth.example", Subject: "owner", ClientID: "release-page", AuthTime: 1_800_000_000, AMR: []string{"mfa"}},
	}); err != nil {
		t.Fatal(err)
	}
	opened := f.git.openedBytes()
	f.git.setVendored(opened)
	for _, c := range []struct {
		name, sources, baseline string
		sourceAt                map[string][]byte
		status                  int
		code                    string
	}{
		{name: "no source entry", sources: `{"servers":{}}`, status: http.StatusConflict, code: "cloudflare_apply_provenance"},
		{name: "source commit carries other bytes", sourceAt: map[string][]byte{sourceCommit: []byte(allowlistFixtureJSON)},
			status: http.StatusConflict, code: "cloudflare_apply_provenance"},
		{name: "source commit unreadable", sourceAt: map[string][]byte{}, status: http.StatusServiceUnavailable, code: "cloudflare_apply_unavailable"},
		{name: "baseline not widened", baseline: staleBaseline, status: http.StatusConflict, code: "cloudflare_apply_baseline"},
	} {
		f.git.sources, f.git.baseline, f.git.sourceAt = c.sources, c.baseline, c.sourceAt
		w := postAsRaw(t, f.router, "/api/v1/release/grants/"+id+"/execute", map[string]any{}, adminUser)
		if w.Code != c.status || !strings.Contains(w.Body.String(), c.code) {
			t.Errorf("%s: %d %s", c.name, w.Code, w.Body)
		}
		if n, st := f.dispatch.count(), allowlistState(t, f, id); n != 0 || st != workitems.ApprovalApproved {
			t.Fatalf("%s: %d dispatches, state %s", c.name, n, st)
		}
	}
	f.git.sources, f.git.baseline, f.git.sourceAt = "", "", map[string][]byte{sourceCommit: opened}
	w = postAsRaw(t, f.router, "/api/v1/release/grants/"+id+"/execute", map[string]any{}, adminUser)
	assertStatus(t, w, http.StatusOK)
	if f.dispatch.count() != 1 || !strings.Contains(w.Body.String(), gitopsCommit) {
		t.Fatalf("converged: %d dispatches %s", f.dispatch.count(), w.Body)
	}
}

// Dark: without the options the execute route is not mounted, and the kind
// is refused even where release grants keep the shared route mounted.
func TestCloudflareApplyGrantIsDarkByDefault(t *testing.T) {
	f := newAllowlistFixture(t)
	opts := mctlapi.Options{
		Registry: operations.NewRegistry(), GitReader: &fakeGitReader{}, AuditLog: audit.NewLogger(),
		Executor: &fakeExecutor{}, WorkItems: f.wi, WorkflowDispatcher: f.dispatch,
	}
	const execute = "/api/v1/release/grants/aar_01J00000000000000000000000/execute"
	dark := mctlapi.NewRouter(opts)
	for _, path := range []string{"/api/v1/release/grants", execute} {
		if w := postAsRaw(t, dark, path, allowlistBody(), adminUser); w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "cloudflare_apply") {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	opts.ReleaseGrants = &mctlapi.ReleaseGrantOptions{Resolver: &fakeReleaseResolver{}, Repositories: []string{"mctlhq/mctl-api"}, ReaderRepository: "mctlhq/mctl-gitops"}
	shared := mctlapi.NewRouter(opts)
	if w := postAsRaw(t, shared, "/api/v1/release/grants", allowlistBody(), adminUser); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "cloudflare_apply_not_enabled") {
		t.Fatalf("shared route: %d %s", w.Code, w.Body)
	}
	if w := postAsRaw(t, shared, execute, map[string]any{}, adminUser); w.Code != http.StatusNotFound {
		t.Fatalf("shared execute: %d %s", w.Code, w.Body)
	}
	if f.dispatch.count() != 0 {
		t.Fatal("a dark server dispatched")
	}
}

func TestCloudflareApplyReplayReportsTheGrantExecuted(t *testing.T) {
	f := newAllowlistFixture(t)
	w := postAsRaw(t, f.router, "/api/v1/release/grants", allowlistBody(), adminUser)
	assertStatus(t, w, http.StatusCreated)
	id := decodeJSON(t, w)["grant_id"].(string)
	a, err := f.wi.ActionApproval(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.wi.DecideCloudflareApplyApproval(context.Background(), workitems.ReleaseDecisionInput{
		ID: id, DecidedBy: "oidc:owner", DecidedByPrincipalID: "prn_owner", Approve: true,
		Evidence: workitems.ReleaseEvidence{Schema: workitems.ReleaseEvidenceSchema, ArgsDigest: a.ArgsDigest,
			Issuer: "https://auth.example", Subject: "owner", ClientID: "release-page", AuthTime: 1_800_000_000, AMR: []string{"mfa"}},
	}); err != nil {
		t.Fatal(err)
	}
	f.git.setVendored(f.git.openedBytes())
	w = postAsRaw(t, f.router, "/api/v1/release/grants", allowlistBody(), adminUser)
	assertStatus(t, w, http.StatusOK)
	got := decodeJSON(t, w)
	if got["state"] != workitems.ApprovalExecuted || got["dispatch_status"] != "dispatched" || f.dispatch.count() != 1 {
		t.Fatalf("replay after approval: state %v status %v dispatches %d", got["state"], got["dispatch_status"], f.dispatch.count())
	}
}

func TestCloudflareApplyGrantNamesAMissingAppPermission(t *testing.T) {
	f := newAllowlistFixture(t)
	f.git.permErr = true
	w := postAsRaw(t, f.router, "/api/v1/release/grants", allowlistBody(), adminUser)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "github_app_missing_permission") ||
		!strings.Contains(w.Body.String(), "contents:write") || !strings.Contains(w.Body.String(), "pull-requests:write") {
		t.Fatalf("missing permission: %d %s", w.Code, w.Body)
	}
}

func TestCloudflareApplyGrantRefusesTheOtherPaths(t *testing.T) {
	f := newAllowlistFixture(t)
	if w := post(t, f.router, "/api/v1/release/grants", allowlistBody()); w.Code != http.StatusUnauthorized {
		t.Fatalf("no user: %d %s", w.Code, w.Body)
	}
	if w := postAsRaw(t, f.router, "/api/v1/release/grants/not-an-id/execute", map[string]any{}, adminUser); w.Code != http.StatusBadRequest {
		t.Fatalf("malformed id: %d %s", w.Code, w.Body)
	}
	f.git.branch = true
	if w := postAsRaw(t, f.router, "/api/v1/release/grants", allowlistBody(), adminUser); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "cloudflare_apply_branch_conflict") {
		t.Fatalf("branch conflict: %d %s", w.Code, w.Body)
	}
	f.git.branch = false
	w := postAsRaw(t, f.router, "/api/v1/release/grants", map[string]any{
		"kind": "cloudflare-apply", "disable": []string{"mctl_deploy_service"}, "reason": allowlistReason,
	}, adminUser)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "cloudflare_apply_mutating_tool") {
		t.Fatalf("vouched disable: %d %s", w.Code, w.Body)
	}
}

func TestCloudflareApplyGrantRefusesTheWrongCaller(t *testing.T) {
	f := newAllowlistFixture(t)
	if w := postAsRaw(t, f.router, "/api/v1/release/grants", allowlistBody(), ownerUser); w.Code != http.StatusForbidden {
		t.Fatalf("non-admin: %d %s", w.Code, w.Body)
	}
	if w := postAsRaw(t, f.router, "/api/v1/release/grants", allowlistBody(), gitopsCI(gitopsMainWorkflow)); w.Code != http.StatusForbidden {
		t.Fatalf("CI: %d %s", w.Code, w.Body)
	}
	if f.git.opens != 0 {
		t.Fatal("a refused caller opened a pull request")
	}

	w := postAsRaw(t, f.router, "/api/v1/release/grants", allowlistBody(), adminUser)
	assertStatus(t, w, http.StatusCreated)
	id := decodeJSON(t, w)["grant_id"].(string)
	a, err := f.wi.ActionApproval(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.wi.DecideCloudflareApplyApproval(context.Background(), workitems.ReleaseDecisionInput{
		ID: id, DecidedBy: "oidc:owner", DecidedByPrincipalID: "prn_owner", Approve: true,
		Evidence: workitems.ReleaseEvidence{Schema: workitems.ReleaseEvidenceSchema, ArgsDigest: a.ArgsDigest,
			Issuer: "https://auth.example", Subject: "owner", ClientID: "release-page", AuthTime: 1_800_000_000, AMR: []string{"mfa"}},
	}); err != nil {
		t.Fatal(err)
	}
	f.git.setVendored(f.git.openedBytes())
	w = postAsRaw(t, f.router, "/api/v1/release/grants/"+id+"/execute", map[string]any{}, otherAdmin)
	if w.Code != http.StatusNotFound || f.dispatch.count() != 0 {
		t.Fatalf("another admin execute: %d dispatches %d %s", w.Code, f.dispatch.count(), w.Body)
	}
}

func allowlistState(t *testing.T, f *allowlistFixture, id string) string {
	t.Helper()
	a, err := f.wi.ActionApproval(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return a.State
}
