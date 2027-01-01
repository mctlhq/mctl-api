package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/ghtoken"
	"github.com/mctlhq/mctl-api/internal/proposalcontent"
	"github.com/mctlhq/mctl-api/internal/workitems"
	"go.yaml.in/yaml/v3"
)

const fixtureReviewer = "prn_00000000000000000000000001"

func fixtureSource() workitems.SourceSpec {
	return workitems.SourceSpec{IssueURL: "https://github.com/mctlhq/example/issues/7", IssueRepoID: 1, Item: "wi_test", Tenant: "one", Provider: "forgejo", Host: "git.mctl.ai", Owner: "fixture", Repo: "sample", RepoID: 2, Branch: "main", Reviewer: fixtureReviewer}
}

type sourceTransport func(*http.Request) (*http.Response, error)

func (f sourceTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSourceResolver(t *testing.T) {
	for _, tc := range []string{"ok", "issues repo", "repo drift", "redirect", "unknown host", "unavailable", "pull request"} {
		t.Run(tc, func(t *testing.T) {
			calls := 0
			resolver := sourceResolver{github: ghtoken.Static("fixture-a"), forgejo: ghtoken.Static("fixture-b"), transport: sourceTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				status := 200
				hdr := http.Header{}
				var body string
				switch r.URL.Host {
				case "api.github.com":
					if r.Header.Get("Authorization") != "Bearer fixture-a" {
						t.Fatal("unexpected credential")
					}
					body = `{"id":1,"full_name":"mctlhq/example"}`
					if tc == "issues repo" {
						if r.URL.Path != "/repos/mctlhq/issues" && r.URL.Path != "/repos/mctlhq/issues/issues/7" {
							t.Fatal("incorrect issue repository path")
						}
						body = `{"id":1,"full_name":"mctlhq/issues"}`
					}
					if strings.HasSuffix(r.URL.Path, "/issues/7") {
						body = `{"number":7}`
						if tc == "pull request" {
							body = `{"number":7,"pull_request":{}}`
						}
					}
				case "git.mctl.ai":
					if r.Header.Get("Authorization") != "Bearer fixture-b" {
						t.Fatal("unexpected credential")
					}
					body = `{"id":2,"full_name":"fixture/sample"}`
					if strings.HasSuffix(r.URL.Path, "/branches/main") {
						body = `{"name":"main","commit":{"id":"` + strings.Repeat("a", 40) + `"}}`
					}
					if tc == "redirect" {
						status = 302
						hdr.Set("Location", "https://outside.invalid/")
					}
					if tc == "unavailable" {
						status = 500
						body = "private-canary"
					}
					if tc == "repo drift" && calls == 5 {
						body = `{"id":3,"full_name":"fixture/sample"}`
					}
				default:
					t.Fatal("unexpected host")
				}
				return &http.Response{StatusCode: status, Header: hdr, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			spec := fixtureSource()
			if tc == "issues repo" {
				spec.IssueURL = "https://github.com/mctlhq/issues/issues/7"
			}
			if tc == "unknown host" {
				spec.Host = "other.invalid"
			}
			sha, err := resolver.resolve(t.Context(), spec)
			if tc == "ok" || tc == "issues repo" {
				if err != nil || sha != strings.Repeat("a", 40) {
					t.Fatal("resolve")
				}
			} else if err == nil || strings.Contains(err.Error(), "private-canary") || (tc == "unknown host" && calls != 0) {
				t.Fatalf("bad refusal: %v", err)
			}
		})
	}
}

func TestSourceBody(t *testing.T) {
	for _, in := range []string{`{}`, `{"base_version":0,"files":{"x":"","x":""},"content_digest":"x"}`, `{"base_version":null,"files":{},"content_digest":"x"}`, `{"base_version":0,"base_version":1,"files":{},"content_digest":"x"}`, strings.Repeat("a", 361<<10)} {
		if _, _, _, err := decodeProposal(httptest.NewRecorder(), httptest.NewRequest("POST", "/", strings.NewReader(in))); err == nil {
			t.Fatal("accepted malformed proposal")
		}
	}
}

type policyUpload struct {
	io.Reader
	beforeRead func()
}

func (u *policyUpload) Read(p []byte) (int, error) {
	if u.beforeRead != nil {
		u.beforeRead()
		u.beforeRead = nil
	}
	return u.Reader.Read(p)
}

func TestSourceDecisionPage(t *testing.T) {
	for _, tc := range []string{"approve", "deny", "stale", "policy removed", "no mfa"} {
		t.Run(tc, func(t *testing.T) {
			d := newDecideEnv(t)
			ctx := t.Context()
			pool, err := pgxpool.New(ctx, d.connStr)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			ddl, err := os.ReadFile("../workitems/source_bindings.sql")
			if err != nil {
				t.Fatal(err)
			}
			if _, err = pool.Exec(ctx, string(ddl)); err != nil {
				t.Fatal(err)
			}
			d.prins.ids["z-sub"] = fixtureReviewer
			d.authz.Admins[fixtureReviewer] = true
			if tc == "no mfa" {
				d.idp.extra = map[string]any{"amr": []string{"pwd"}}
			}
			svc := auth.NewServiceUser()
			item := d.open(svc, nil)["id"].(string)
			n := time.Now().UnixNano()
			wf := fmt.Sprintf("dev-loop-mctlhq-example-%d", n)
			execution := d.attachExecution(svc, item, wf, "Running")
			d.forgetApprovalsOf(execution)
			spec := fixtureSource()
			spec.Item = item
			spec.Tenant = d.tenant
			spec.IssueURL = fmt.Sprintf("https://github.com/mctlhq/example/issues/%d", n)
			store := d.h.opts.WorkItems
			id, err := store.BindSource(ctx, spec, "operator", strings.Repeat("a", 40), 1, 2)
			if err != nil {
				t.Fatal(err)
			}
			job := workitems.SourceJob{Workflow: reservePrivateWorkflow(t, store, spec, id, execution), Execution: execution, Scope: "investigate", WorkflowUID: uuid.NewString(), PodUID: uuid.NewString()}
			token, _, err := store.MintSourceRunToken(ctx, workitems.MintAgentRunTokenInput{Agent: "issue-investigator", Scope: "investigate", ExecutionID: execution}, spec, job)
			if err != nil {
				t.Fatal(err)
			}
			policy := SourcePolicy{Operator: fixtureReviewer, Entries: []SourceEntry{{Spec: spec, Runs: []string{token.ID}, Jobs: []workitems.SourceJob{job}}}}
			path := filepath.Join(t.TempDir(), "allow.yaml")
			b, err := yaml.Marshal(policy)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(path, b, 0600); err != nil {
				t.Fatal(err)
			}
			d.h.opts.SourcePolicyFile = path
			user := auth.NewAgentUser("issue-investigator", auth.AgentRun{RunID: token.ID, Scope: "investigate", ExecutionID: execution, WorkItemID: item})
			r := NewRouter(Options{SourcePolicyFile: path, WorkItems: store, AuthMiddleware: func(next http.Handler) http.Handler { return next }})
			request := func(user *auth.User, method, suffix string, data any) *httptest.ResponseRecorder {
				b, _ := json.Marshal(data)
				req := httptest.NewRequest(method, "/api/v1/work-items/"+item+"/executions/"+execution+suffix, bytes.NewReader(b))
				rec := httptest.NewRecorder()
				r.ServeHTTP(rec, req.WithContext(auth.WithUser(ctx, user)))
				return rec
			}
			proposal := "/proposals/" + id
			denied := auth.NewAgentUser("issue-investigator", auth.AgentRun{RunID: "art_other", Scope: "investigate", ExecutionID: execution, WorkItemID: item})
			if rec := request(denied, "GET", "/source-binding", nil); rec.Code != 403 {
				t.Fatalf("non-allowlisted read %d", rec.Code)
			}

			if rec := request(svc, "GET", "/source-binding", nil); rec.Code != 403 || strings.Contains(rec.Body.String(), spec.Repo) {
				t.Fatalf("service read %d", rec.Code)
			}
			if rec := request(user, "GET", "/source-binding", nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), id) {
				t.Fatalf("binding read %d %s", rec.Code, rec.Body)
			}
			files := map[string][]byte{"requirements.md": []byte("\n---\r\n<script>canary</script>file.\u202etxt.exe\u202c"), "design.md": {}, "tasks.md": []byte("do\x00work")}
			digest := proposalcontent.Digest(files)
			payload := map[string]any{"files": files, "base_version": 0, "content_digest": digest}
			if tc == "approve" {
				withoutJob, marshalErr := yaml.Marshal(SourcePolicy{Operator: fixtureReviewer, Entries: []SourceEntry{{Spec: spec, Runs: []string{token.ID}}}})
				if marshalErr != nil {
					t.Fatal(marshalErr)
				}
				if err := os.WriteFile(path, withoutJob, 0600); err != nil {
					t.Fatal(err)
				}
				if rec := request(user, "GET", "/source-binding", nil); rec.Code != 403 {
					t.Fatalf("removed job still admitted %d", rec.Code)
				}
				if err := os.WriteFile(path, b, 0600); err != nil {
					t.Fatal(err)
				}
				body, _ := json.Marshal(payload)
				req := httptest.NewRequest("POST", "/api/v1/work-items/"+item+"/executions/"+execution+proposal, &policyUpload{Reader: bytes.NewReader(body), beforeRead: func() {
					removed, _ := yaml.Marshal(SourcePolicy{Operator: fixtureReviewer, Entries: []SourceEntry{{Spec: spec}}})
					if err := os.WriteFile(path, removed, 0600); err != nil {
						t.Fatal(err)
					}
				}})
				rec := httptest.NewRecorder()
				r.ServeHTTP(rec, req.WithContext(auth.WithUser(ctx, user)))
				if rec.Code != 403 {
					t.Errorf("removed during upload: %d", rec.Code)
				}
				if err := os.WriteFile(path, b, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if rec := request(user, "POST", proposal, payload); rec.Code != 201 {
				t.Fatalf("write %d %s", rec.Code, rec.Body)
			}
			if rec := request(user, "GET", proposal+"/1", nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), digest) || rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("proposal read")
			}
			var roundTrip workitems.ProposalVersion
			if err := json.Unmarshal(request(user, "GET", proposal+"/1", nil).Body.Bytes(), &roundTrip); err != nil || !bytes.Equal(roundTrip.Files["tasks.md"], files["tasks.md"]) {
				t.Fatal("NUL round trip")
			}
			if rec := request(user, "GET", proposal+"/2", nil); rec.Code != 404 || !strings.Contains(rec.Body.String(), "access_confirmed") {
				t.Fatal("typed absence")
			}
			grant := d.devLoopGrantBody(execution, id)
			grant["target"] = workitems.SourceTarget(id, 1)
			grant["artifact_hash"] = digest
			grant["work_item_id"] = item
			if tc == "approve" {
				d.h.opts.SourcePolicyFile = path + ".missing"
				if got := d.workItemsEnv.do(svc, "POST", "/api/v1/action-approvals", grant); got.code != 403 {
					t.Errorf("missing policy: %d", got.code)
				}
				d.h.opts.SourcePolicyFile = path
			}
			res := d.workItemsEnv.do(svc, "POST", "/api/v1/action-approvals", grant)
			if res.code != 201 {
				t.Fatalf("grant: %d %s", res.code, res.raw)
			}
			if tc == "approve" {
				public := d.devLoopGrantBody(execution, id+"-public")
				if got := d.workItemsEnv.do(svc, "POST", "/api/v1/action-approvals", public); got.code != 403 {
					t.Errorf("public grant on private execution: %d", got.code)
				}
			}
			ref := res.body["approval"].(map[string]any)["id"].(string)
			read := d.readDevLoopApproval(rootAdmin, wf)
			link, _ := read.body["decide_url"].(string)
			parsed, err := url.Parse(link)
			if err != nil || parsed.Query().Get("private_grant") != ref || strings.Contains(link, "sha256") {
				t.Fatalf("private link %d %q", read.code, link)
			}
			run := decideRun{devLoopRun: devLoopRun{workflowID: wf, itemID: item, execID: execution}, grant: ref, link: parsed.Query()}
			cookie, state := d.signIn(run)
			page, form := d.callback(cookie, state)
			if tc == "no mfa" {
				if page.Code == 200 || strings.Contains(page.Body.String(), "canary") {
					t.Fatal("MFA bypass")
				}
				return
			}
			if page.Code != 200 || !strings.Contains(page.Body.String(), "&lt;script&gt;canary") || strings.Contains(page.Body.String(), "<script>canary") {
				t.Fatalf("private page %d %s", page.Code, page.Body)
			}
			if strings.Contains(page.Body.String(), "\x00") || !strings.Contains(page.Body.String(), `do\x00work`) {
				t.Fatal("NUL preview")
			}
			if strings.ContainsAny(page.Body.String(), "\u202e\u202c") || !strings.Contains(page.Body.String(), `file.\u202etxt.exe\u202c`) {
				t.Fatal("unsafe direction controls in preview")
			}
			if !strings.Contains(page.Body.String(), "<pre><code>\n---") || !strings.Contains(page.Body.String(), `\n---\r\n`) {
				t.Fatal("file boundaries or CRLF hidden")
			}
			decision := "approve"
			want := 200
			status := "accepted"
			switch tc {
			case "stale":
				payload["base_version"] = 1
				if rec := request(user, "POST", proposal, payload); rec.Code != 201 {
					t.Fatalf("supersession %d", rec.Code)
				}
				want = 409
				status = "proposed"
			case "policy removed":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if got := d.workItemsEnv.do(svc, "POST", "/api/v1/action-approvals", grant); got.code != 403 {
					t.Errorf("replay after removal: %d", got.code)
				}
				want = 409
				status = "proposed"
			case "deny":
				decision = "reject"
				status = "rejected"
			}
			rec := d.confirm(cookie, form, decision)
			if rec.Code != want || d.fake.lastApprovedWorkflow != "" {
				t.Fatalf("private confirmation %d %s", rec.Code, rec.Body)
			}
			p, err := store.ReadProposal(ctx, workitems.ProposalRun{Token: token.ID, Execution: execution, Item: item, Scope: "investigate", Spec: spec}, id, 1)
			if err != nil || p.Status != status {
				t.Fatalf("decision %s %v", p.Status, err)
			}
			if err := store.RevokeAgentRunToken(ctx, token.ID); err != nil {
				t.Fatal(err)
			}
			if rec := request(user, "GET", proposal+"/1", nil); rec.Code == 200 || strings.Contains(rec.Body.String(), digest) {
				t.Fatal("revoked token read")
			}
		})
	}
}

func TestSourceDisabled(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/work-items/wi_fixture/executions/we_fixture/source-binding", nil)
	rec := httptest.NewRecorder()
	NewRouter(Options{AuthMiddleware: injectUser(auth.NewServiceUser())}).ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("route mounted by default: %d", rec.Code)
	}
}

func TestSourceBase64Only(t *testing.T) {
	for _, value := range []string{`[65]`, `null`, `"QR=="`, `"Q\nQ=="`} {
		body := `{"base_version":0,"content_digest":"test","files":{"requirements.md":` + value + `}}`
		if _, _, _, err := decodeProposal(httptest.NewRecorder(), httptest.NewRequest("POST", "/", strings.NewReader(body))); err == nil {
			t.Errorf("accepted %s", value)
		}
	}
}

func TestSourcePolicyMount(t *testing.T) {
	root := t.TempDir()
	mount := filepath.Join(root, "mount")
	if err := os.Mkdir(mount, 0700); err != nil {
		t.Fatal(err)
	}
	policy := []byte("operator: " + fixtureReviewer + "\nentries: []\n")
	for _, file := range []string{filepath.Join(root, "outside"), filepath.Join(mount, "generation")} {
		if err := os.WriteFile(file, policy, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, target := range []string{"generation", "../outside"} {
		link := filepath.Join(mount, filepath.Base(target)+".yaml")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		_, err := loadSourcePolicy(link)
		if (err == nil) != (target == "generation") {
			t.Fatalf("mount boundary %s: %v", target, err)
		}
	}
}
