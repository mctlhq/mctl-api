package api

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.yaml.in/yaml/v3"

	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/k8s"
	"github.com/mctlhq/mctl-api/internal/workitems"
)

func privateSourceFixture(t *testing.T, suffix string) (*workItemsEnv, *pgxpool.Pool, workitems.SourceSpec, string, string) {
	t.Helper()
	e := newWorkItemsEnv(t)
	ctx := t.Context()
	pool, err := pgxpool.New(ctx, e.connStr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	ddl, err := os.ReadFile("../workitems/source_bindings.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, string(ddl)); err != nil {
		t.Fatal(err)
	}
	svc := auth.NewServiceUser()
	spec := fixtureSource()
	spec.Item = e.open(svc, nil)["id"].(string)
	spec.Tenant = e.tenant
	n := time.Now().UnixNano()
	spec.IssueURL = fmt.Sprintf("https://github.com/mctlhq/example/issues/%d", n)
	execution := e.attachExecution(svc, spec.Item, fmt.Sprintf("dev-loop-mctlhq-example-%d", n)+suffix, "Running")
	id, err := e.h.opts.WorkItems.BindSource(ctx, spec, "operator", strings.Repeat("a", 40), 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	return e, pool, spec, id, execution
}

func TestSourcePrivateExchange(t *testing.T) {
	e, pool, spec, id, execution := privateSourceFixture(t, "")
	ctx := t.Context()
	workflow := reservePrivateWorkflow(t, e.h.opts.WorkItems, spec, id, execution)
	b := &k8s.AgentRunBinding{Workflow: workflow, Agent: "issue-investigator", Scope: "investigate", ExecutionID: execution, ServiceAccount: PrivateRunAccount, Namespace: "argo-workflows", Template: PrivateInvestigateTemplate, PodUID: uuid.NewString(), WorkflowUID: uuid.NewString()}
	e.h.opts.AgentRunBinder = &fakeBinder{binding: b}
	e.router.Post("/api/v1/agent-run-tokens/exchange", e.h.ExchangeAgentRunToken)
	check := func(want int) string {
		t.Helper()
		res := e.exchange("sa-token", map[string]string{"pod_uid": uuid.NewString(), "execution_id": "we_other"})
		if res.code != want {
			t.Fatalf("exchange %d want %d", res.code, want)
		}
		if want != http.StatusCreated {
			if res.body["token"] != nil {
				t.Fatal("refusal issued token")
			}
			return ""
		}
		id, _ := res.body["token_id"].(string)
		got, err := e.h.opts.WorkItems.SourceJobForToken(ctx, id)
		if err != nil || got.PodUID != b.PodUID || got.WorkflowUID != b.WorkflowUID || got.Execution != execution {
			t.Fatalf("wrong provenance: %v", err)
		}
		return id
	}
	check(http.StatusForbidden)
	path := filepath.Join(t.TempDir(), "policy.yaml")
	e.h.opts.SourcePolicyFile = path
	write := func() {
		t.Helper()
		job, ok := privateExchangeJob(b)
		if !ok {
			t.Fatal("bad fixture")
		}
		data, err := yaml.Marshal(SourcePolicy{Operator: fixtureReviewer, Entries: []SourceEntry{{Spec: spec, Jobs: []workitems.SourceJob{job}}}})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	check(http.StatusForbidden)
	e.h.opts.SourceSchemaRequired = true
	b.ServiceAccount = "mctl-agents-runner"
	check(http.StatusForbidden)
	b.ServiceAccount = PrivateRunAccount
	b.Namespace = "other"
	check(http.StatusForbidden)
	b.Namespace = PrivateRunNamespace
	b.Template = "mctl-agents-investigate"
	check(http.StatusForbidden)
	b.Template = PrivateInvestigateTemplate
	b.Workflow = "mctl-agents-private-investigate-00000000"
	if b.Workflow == workflow {
		b.Workflow = "mctl-agents-private-investigate-11111111"
	}
	write()
	check(http.StatusForbidden)
	b.Workflow = workflow
	write()
	first := check(http.StatusCreated)
	if first == check(http.StatusCreated) {
		t.Fatal("rotation reused row")
	}
	var run string
	if err := pool.QueryRow(ctx, "SELECT first_run::text FROM source_submissions WHERE execution_id=$1 AND scope='investigate'", execution).Scan(&run); err != nil {
		t.Fatal(err)
	}
	job, ok := privateExchangeJob(b)
	if !ok {
		t.Fatal("invalid job")
	}
	t.Run("authority", func(t *testing.T) { checkSourceAuthority(t, e.h, job, uuid.MustParse(run)) })
	b.PodUID = uuid.NewString()
	check(http.StatusForbidden)
	write()
	check(http.StatusForbidden)
}

func reservePrivateWorkflow(t *testing.T, s *workitems.Store, spec workitems.SourceSpec, id, execution string) string {
	t.Helper()
	first := uuid.NewString()
	sub, err := s.ReserveSourceSubmission(workitems.WithSourceRecheck(t.Context(), func() bool { return true }), workitems.SourceLaunch{
		Spec: spec, Binding: id, Execution: execution, Scope: "investigate", Namespace: "default", WorkflowType: "PrivateWorkflow", TaskQueue: "private-queue", CurrentRun: first, FirstRun: first})
	if err != nil || !sub.Create {
		t.Fatalf("reserve: %v", err)
	}
	return sub.Workflow
}
