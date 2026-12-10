package api

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/mctlhq/mctl-api/internal/portalallowlist"
	"github.com/mctlhq/mctl-api/internal/workitems"
)

// The approval page shows the exact enable/disable diff, and approving
// dispatches only when the vendored bytes match. A release grant row is not
// decided here.

type pageApplyGit struct {
	mu       sync.Mutex
	vendored []byte
}

func (g *pageApplyGit) Current(context.Context) (portalallowlist.Snapshot, error) {
	return portalallowlist.Snapshot{}, portalallowlist.ErrGitUnavailable
}

func (g *pageApplyGit) OpenPullRequest(context.Context, portalallowlist.Snapshot, []byte, string, string) (string, error) {
	return "", portalallowlist.ErrGitUnavailable
}

func (g *pageApplyGit) Vendored(context.Context) (portalallowlist.Vendored, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return portalallowlist.Vendored{
		Commit: strings.Repeat("6", 40), Content: append([]byte(nil), g.vendored...),
		Sources:  []byte(`{"servers":{"api":{"repo":"mctlhq/mctl-api","path":"docs/portal-allowlist.json","ref":"main","sha":"` + strings.Repeat("5", 40) + `"}}}`),
		Baseline: []byte(`{"servers":{"api":{"tools_enabled":1,"enabled_tools":["mctl_list_tenants"]}}}`),
	}, nil
}

func (g *pageApplyGit) SourceAt(context.Context, string) ([]byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]byte(nil), g.vendored...), nil
}

type pageApplyDispatch struct {
	mu    sync.Mutex
	calls []map[string]string
}

func (d *pageApplyDispatch) Dispatch(_ context.Context, owner, repo, workflow, ref string, inputs map[string]string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	got := map[string]string{"owner": owner, "repo": repo, "workflow": workflow, "ref": ref}
	for k, v := range inputs {
		got[k] = v
	}
	d.calls = append(d.calls, got)
	return nil
}

func TestCloudflareApplyPageShowsTheDiffAndWaitsForGitops(t *testing.T) {
	e := newCloudflareApplyPageEnv(t)
	id := e.pendingApply(t, "not-the-bytes")
	rec, ck, form := e.signIn(id, deciderClaims())
	body := rec.Body.String()
	for _, want := range []string{
		"mctl_list_tenants", "disabled -&gt; enabled",
		"mctl_whoami", "enabled -&gt; disabled",
		"infrastructure/cloudflare/portal",
		"allow_destroy: false",
		"https://github.com/mctlhq/mctl-api/pull/7",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("decide page missing %q\n%s", want, body)
		}
	}
	// The link page, before sign-in, does not show the diff. Re-fetch it.
	link := e.send(http.MethodGet, cloudflareApplyPagePrefix+id, nil, nil)
	if strings.Contains(link.Body.String(), "mctl_list_tenants") {
		t.Fatal("the link page showed the diff before sign-in")
	}
	done := e.confirm(ck, form, "approve")
	if done.Code != http.StatusOK || !strings.Contains(done.Body.String(), "was not dispatched") {
		t.Fatalf("approve while unvendored: %d %s", done.Code, done.Body)
	}
	if e.dispatch.calls != nil {
		t.Fatalf("dispatched before gitops matched: %v", e.dispatch.calls)
	}
	if st := e.approval(id).State; st != workitems.ApprovalApproved {
		t.Fatalf("state %s, want approved", st)
	}
}

func TestCloudflareApplyPageDispatchesWhenVendored(t *testing.T) {
	e := newCloudflareApplyPageEnv(t)
	raw := []byte(`{"tools":[{"name":"mctl_list_tenants","enabled":true},{"name":"mctl_whoami","enabled":false}]}`)
	e.git.vendored = raw
	id := e.pendingApply(t, string(raw))
	_, ck, form := e.signIn(id, deciderClaims())
	done := e.confirm(ck, form, "approve")
	if done.Code != http.StatusOK || !strings.Contains(done.Body.String(), "was dispatched") || !strings.Contains(done.Body.String(), "(consumed)") {
		t.Fatalf("approve: %d %s", done.Code, done.Body)
	}
	if !strings.Contains(done.Body.String(), portalServerAuthRunsURL) {
		t.Fatalf("no run list link: %s", done.Body)
	}
	if len(e.dispatch.calls) != 1 {
		t.Fatalf("calls %v", e.dispatch.calls)
	}
	c := e.dispatch.calls[0]
	if c["owner"] != "mctlhq" || c["repo"] != "mctl-gitops" || c["workflow"] != "cloudflare-apply.yml" || c["ref"] != "main" ||
		c["root"] != "infrastructure/cloudflare/portal" || c["allow_destroy"] != "false" {
		t.Fatalf("dispatch %v", c)
	}
	if st := e.approval(id).State; st != workitems.ApprovalExecuted {
		t.Fatalf("state %s, want executed", st)
	}
}

func TestCloudflareApplyPageRejectDoesNotDispatch(t *testing.T) {
	e := newCloudflareApplyPageEnv(t)
	id := e.pendingApply(t, "reject-these-bytes")
	_, ck, form := e.signIn(id, deciderClaims())
	done := e.confirm(ck, form, "reject")
	if done.Code != http.StatusOK || !strings.Contains(done.Body.String(), "Allowlist change rejected") {
		t.Fatalf("reject: %d %s", done.Code, done.Body)
	}
	if len(e.dispatch.calls) != 0 {
		t.Fatalf("reject dispatched: %v", e.dispatch.calls)
	}
	if st := e.approval(id).State; st != workitems.ApprovalDenied {
		t.Fatalf("state %s, want denied", st)
	}
}

func TestCloudflareApplyPageRefusesSignIns(t *testing.T) {
	e := newCloudflareApplyPageEnv(t)
	id := e.pendingApply(t, "refusals")
	with := func(over map[string]any) map[string]any {
		c := deciderClaims()
		for k, v := range over {
			c[k] = v
		}
		return c
	}
	cases := []struct {
		name   string
		claims map[string]any
		idp    func(*fakeIdP)
		deci   []string
		want   int
		body   string
	}{
		{name: "not an admin", claims: with(map[string]any{"sub": "z-owner"}), want: http.StatusNotFound},
		{name: "admin not a decider", claims: deciderClaims(), deci: []string{glovoOwnerPRN}, want: http.StatusNotFound},
		{name: "no amr", claims: with(map[string]any{"amr": nil}), want: http.StatusForbidden, body: "amr: none"},
		{name: "password only", claims: with(map[string]any{"amr": []string{"pwd", "user"}}), want: http.StatusForbidden, body: "amr: pwd, user"},
		{name: "several audiences without azp", claims: with(map[string]any{"aud": []string{"release-client", "mcp-client"}}), want: http.StatusBadRequest},
		{name: "authorized party is another client", claims: with(map[string]any{"azp": "mcp-client"}), want: http.StatusBadRequest},
		{name: "audience is another client", claims: with(map[string]any{"aud": "mcp-client"}), want: http.StatusBadRequest},
		{name: "stale sign-in", claims: deciderClaims(), idp: func(f *fakeIdP) { f.authTime = time.Now().Add(-time.Hour) }, want: http.StatusBadRequest},
		{name: "other nonce", claims: deciderClaims(), idp: func(f *fakeIdP) { f.nonceOverride = "someone-elses" }, want: http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e.idp.mu.Lock()
			at, no := e.idp.authTime, e.idp.nonceOverride
			if c.idp != nil {
				c.idp(e.idp)
			}
			e.idp.mu.Unlock()
			if c.deci != nil {
				prev := e.ropts.Deciders
				e.ropts.Deciders = c.deci
				t.Cleanup(func() { e.ropts.Deciders = prev })
			}
			rec, _, form := e.signIn(id, c.claims)
			e.idp.mu.Lock()
			e.idp.authTime, e.idp.nonceOverride = at, no
			e.idp.mu.Unlock()
			b := rec.Body.String()
			if rec.Code != c.want || form.Get("csrf") != "" || strings.Contains(b, "mctl_list_tenants") {
				t.Fatalf("%d %s", rec.Code, b)
			}
			if c.body != "" && !strings.Contains(b, c.body) {
				t.Fatalf("body %s, want %q", b, c.body)
			}
		})
	}
	if e.approval(id).State != workitems.ApprovalPending || len(e.dispatch.calls) != 0 {
		t.Fatal("a refused sign-in decided or dispatched")
	}
}

func TestCloudflareApplyPageConfirmRefusesABadBrowser(t *testing.T) {
	e := newCloudflareApplyPageEnv(t)
	id := e.pendingApply(t, "csrf")
	_, ck, form := e.signIn(id, deciderClaims())
	if got := e.confirm(nil, form, "approve"); got.Code != http.StatusBadRequest {
		t.Fatalf("no cookie: %d %s", got.Code, got.Body)
	}
	bad := url.Values{"challenge": {form.Get("challenge")}, "csrf": {"not-the-token"}, "decision": {"approve"}}
	if got := e.send(http.MethodPost, cloudflareApplyConfirmPath, ck, bad); got.Code != http.StatusBadRequest {
		t.Fatalf("wrong csrf: %d %s", got.Code, got.Body)
	}
	if e.approval(id).State != workitems.ApprovalPending || len(e.dispatch.calls) != 0 {
		t.Fatal("a bad confirm decided or dispatched")
	}
	ok := e.confirm(ck, form, "approve")
	if ok.Code != http.StatusOK {
		t.Fatalf("real confirm: %d %s", ok.Code, ok.Body)
	}
	if again := e.confirm(ck, form, "approve"); again.Code != http.StatusBadRequest {
		t.Fatalf("replayed confirm: %d %s", again.Code, again.Body)
	}
	if len(e.dispatch.calls) != 0 {
		t.Fatal("unvendored confirm dispatched")
	}
}

func TestCloudflareApplyPageIgnoresAReleaseGrant(t *testing.T) {
	e := newCloudflareApplyPageEnv(t)
	id, _ := e.pendingRelease()
	rec, _, _ := e.signIn(id, deciderClaims())
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "no cloudflare-apply grant") {
		t.Fatalf("release grant on this page: %d %s", rec.Code, rec.Body)
	}
}

type cloudflareApplyPageEnv struct {
	*releasePageEnv
	git      *pageApplyGit
	dispatch *pageApplyDispatch
}

func newCloudflareApplyPageEnv(t *testing.T) *cloudflareApplyPageEnv {
	t.Helper()
	r := newReleasePageEnv(t)
	e := &cloudflareApplyPageEnv{releasePageEnv: r, git: &pageApplyGit{}, dispatch: &pageApplyDispatch{}}
	r.h.opts.CloudflareApply = &CloudflareApplyOptions{
		Git: e.git, ReadOnly: map[string]struct{}{}, VouchedMutating: map[string]struct{}{},
	}
	r.h.opts.WorkflowDispatcher = e.dispatch
	r.h.cloudflareApplyApproval = newCloudflareApplyDecider(r.ropts)
	r.page = cloudflareApplyRouter(r.h)
	ctx := context.Background()
	if pool, err := pgxpool.New(ctx, r.connStr); err == nil {
		_, _ = pool.Exec(ctx, `DELETE FROM action_approval_requests WHERE action_kind=$1 AND requested_by=$2`,
			workitems.ActionKindCloudflareApply, "oidc:cf-proposer")
		pool.Close()
	}
	t.Cleanup(func() {
		ctx := context.Background()
		if pool, err := pgxpool.New(ctx, r.connStr); err == nil {
			_, _ = pool.Exec(ctx, `DELETE FROM action_approval_requests WHERE action_kind=$1 AND requested_by=$2`,
				workitems.ActionKindCloudflareApply, "oidc:cf-proposer")
			pool.Close()
		}
	})
	return e
}

func cloudflareApplyRouter(h *Handlers) http.Handler {
	r := chi.NewRouter()
	r.Post(cloudflareApplyStartPath, h.handleCloudflareApplyApprovalStart)
	r.Get(cloudflareApplyCallbackPath, h.handleCloudflareApplyApprovalCallback)
	r.Post(cloudflareApplyConfirmPath, h.handleCloudflareApplyApprovalConfirm)
	r.Get(cloudflareApplyPagePrefix+"{approval_ref}", h.handleCloudflareApplyApprovalPage)
	return r
}

func (e *cloudflareApplyPageEnv) pendingApply(t *testing.T, vendored string) string {
	t.Helper()
	hash := portalallowlist.ContentSHA256([]byte(vendored))
	g := workitems.CloudflareApply{
		Root: workitems.CloudflareApplyRoot, ContentSHA256: hash, BaseSHA: strings.Repeat("b", 40),
		Enable: []string{"mctl_list_tenants"}, Disable: []string{"mctl_whoami"},
		Reason:      "Lists the caller's own tenants and hides the identity probe on the shared portal.",
		PullRequest: "https://github.com/mctlhq/mctl-api/pull/7",
	}
	in, err := workitems.CloudflareApplyIntent(g)
	if err != nil {
		t.Fatal(err)
	}
	key, err := workitems.CloudflareApplyIdempotencyKey(g)
	if err != nil {
		t.Fatal(err)
	}
	pol := e.h.approvalPolicies()[workitems.CloudflareApplyPolicyRuleID]
	a, _, err := e.h.opts.WorkItems.CreateCloudflareApplyApproval(context.Background(), g, workitems.ActionApprovalInput{
		ActionIntent: in, RequestedBy: "oidc:cf-proposer", RequestedByPrincipalID: "prn_cf",
		IdempotencyKey: key, ExpiresAt: time.Now().Add(time.Hour), RiskLevel: "high",
		IntentSource: "cloudflare-apply:" + hash,
		SideEffect:   pol.SideEffect, PolicyDecision: pol.Decision, PolicyReasons: append([]string(nil), pol.Reasons...),
	})
	if err != nil {
		t.Fatal(err)
	}
	return a.ID
}

func (e *cloudflareApplyPageEnv) signIn(ref string, claims map[string]any) (*httptest.ResponseRecorder, *http.Cookie, url.Values) {
	e.t.Helper()
	page := e.send(http.MethodGet, cloudflareApplyPagePrefix+ref, nil, nil)
	if page.Code != http.StatusOK {
		e.t.Fatalf("link page = %d %s", page.Code, page.Body.String())
	}
	start := e.send(http.MethodPost, cloudflareApplyStartPath, nil, url.Values{"approval_ref": {ref}})
	if start.Code != http.StatusSeeOther {
		e.t.Fatalf("start = %d %s", start.Code, start.Body.String())
	}
	var ck *http.Cookie
	for _, c := range start.Result().Cookies() {
		if c.Name == cloudflareApplyPageCookie {
			ck = c
		}
	}
	if ck == nil || !ck.HttpOnly || !ck.Secure {
		e.t.Fatalf("cookie = %+v", ck)
	}
	u, _ := url.Parse(start.Header().Get("Location"))
	q := u.Query()
	if q.Get("redirect_uri") != "https://api.example"+cloudflareApplyCallbackPath || q.Get("prompt") != "login" || q.Get("max_age") != "0" {
		e.t.Fatalf("authorize URL %s", u)
	}
	e.idp.mu.Lock()
	e.idp.challenge, e.idp.nonce = q.Get("code_challenge"), q.Get("nonce")
	e.idp.extra = claims
	e.idp.mu.Unlock()
	rec := e.send(http.MethodGet, cloudflareApplyCallbackPath+"?code=z-code&state="+url.QueryEscape(q.Get("state")), ck, nil)
	form := url.Values{}
	for _, m := range basketField.FindAllStringSubmatch(rec.Body.String(), -1) {
		form.Set(m[1], html.UnescapeString(m[2]))
	}
	return rec, ck, form
}

func (e *cloudflareApplyPageEnv) confirm(ck *http.Cookie, form url.Values, decision string) *httptest.ResponseRecorder {
	return e.send(http.MethodPost, cloudflareApplyConfirmPath, ck, url.Values{
		"challenge": {form.Get("challenge")}, "csrf": {form.Get("csrf")}, "decision": {decision},
	})
}
