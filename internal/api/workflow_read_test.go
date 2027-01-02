package api_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"go.temporal.io/api/serviceerror"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"

	mctlapi "github.com/mctlhq/mctl-api/internal/api"
	"github.com/mctlhq/mctl-api/internal/argocd"
	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/operations"
	"github.com/mctlhq/mctl-api/internal/temporalclient"
)

// fakeTemporalDevLoopClient is a minimal api.DevLoopClient fake: only
// DescribeDevLoop is exercised by GetWorkflow's dev-loop routing
// (mctl-api#275), so every other method panics if a test reaches it.
type fakeTemporalDevLoopClient struct {
	describeStatus        string
	describeErr           error
	lastDescribedWorkflow string
}

func (f *fakeTemporalDevLoopClient) DescribeDevLoop(_ context.Context, workflowID string) (string, error) {
	f.lastDescribedWorkflow = workflowID
	if f.describeErr != nil {
		return "", f.describeErr
	}
	return f.describeStatus, nil
}

func (f *fakeTemporalDevLoopClient) StartDevLoopWorkflow(context.Context, string) (string, string, error) {
	panic("fakeTemporalDevLoopClient: StartDevLoopWorkflow not used by this test")
}

func (f *fakeTemporalDevLoopClient) RestartAbandonedDevLoopWorkflow(context.Context, string) (string, string, error) {
	panic("fakeTemporalDevLoopClient: RestartAbandonedDevLoopWorkflow not used by this test")
}

func (f *fakeTemporalDevLoopClient) DevLoopEnded(context.Context, string, string) (temporalclient.DevLoopRunEnd, error) {
	panic("fakeTemporalDevLoopClient: DevLoopEnded not used by this test")
}

func (f *fakeTemporalDevLoopClient) SignalApprove(context.Context, string, map[string]string) error {
	panic("fakeTemporalDevLoopClient: SignalApprove not used by this test")
}

func (f *fakeTemporalDevLoopClient) SignalAbandon(context.Context, string, string, map[string]string) error {
	panic("fakeTemporalDevLoopClient: SignalAbandon not used by this test")
}

func (f *fakeTemporalDevLoopClient) DescribeDevLoopExecution(context.Context, string) (*temporalclient.DevLoopExecution, error) {
	panic("fakeTemporalDevLoopClient: DescribeDevLoopExecution not used by this test")
}

func (f *fakeTemporalDevLoopClient) DescribeDevLoopRun(context.Context, string, string) (*temporalclient.DevLoopExecution, error) {
	panic("fakeTemporalDevLoopClient: DescribeDevLoopRun not used by this test")
}

func (f *fakeTemporalDevLoopClient) QueryShepherdInLoop(context.Context, string) (bool, error) {
	panic("fakeTemporalDevLoopClient: QueryShepherdInLoop not used by this test")
}

func (f *fakeTemporalDevLoopClient) QueryHumanInputState(context.Context, string, string) (*temporalclient.HumanInputState, error) {
	panic("fakeTemporalDevLoopClient: QueryHumanInputState not used by this test")
}

func (f *fakeTemporalDevLoopClient) SignalHumanInputResponse(context.Context, string, string, map[string]any) error {
	panic("fakeTemporalDevLoopClient: SignalHumanInputResponse not used by this test")
}

func TestGetWorkflowDeleteTenantSafeUsesArgoWorkflowsNamespace(t *testing.T) {
	logger := audit.NewLogger()
	logger.Log(audit.Entry{
		UserID:       "test-admin",
		Operation:    "delete-tenant-safe",
		Parameters:   map[string]string{"tenant_name": "tests"},
		WorkflowName: "delete-tenant-safe-abc123",
		Status:       "submitted",
	})

	router := mctlapi.NewRouter(mctlapi.Options{
		Registry:  operations.NewRegistry(),
		GitReader: &fakeGitReader{},
		ArgoCD:    &fakeArgoCD{apps: map[string]*argocd.AppStatus{}},
		AuditLog:  logger,
		Executor:  &fakeExecutor{},
	})

	w := getAs(t, router, "/api/v1/workflows/delete-tenant-safe-abc123", adminUser)
	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d: %s", w.Code, w.Body.String())
	}

	body := decodeJSON(t, w)
	if body["namespace"] != "argo-workflows" {
		t.Fatalf("expected namespace argo-workflows, got %v", body["namespace"])
	}
}

// Regression: cron-driven runs (mctl-agents-issue-poll, -implement, -run,
// -shepherd, ...) are spawned directly by Argo's CronWorkflow controller and
// never enter the audit log, since only operator-initiated REST submissions
// do. GetWorkflow used to 404 all of these outright; it must now fall back
// to a live k8s lookup in the argo-workflows namespace for admins.
func TestGetWorkflowFallsBackToLiveLookupForCronRuns(t *testing.T) {
	router := mctlapi.NewRouter(mctlapi.Options{
		Registry:  operations.NewRegistry(),
		GitReader: &fakeGitReader{},
		ArgoCD:    &fakeArgoCD{apps: map[string]*argocd.AppStatus{}},
		AuditLog:  audit.NewLogger(),
		Executor:  &fakeExecutor{},
	})

	w := getAs(t, router, "/api/v1/workflows/mctl-agents-issue-poll-1785399300", adminUser)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	body := decodeJSON(t, w)
	if body["namespace"] != "argo-workflows" {
		t.Errorf("namespace = %v, want argo-workflows", body["namespace"])
	}
	if _, ok := body["live"]; !ok {
		t.Errorf("expected a live status block, got %v", body)
	}
	if _, ok := body["audit"]; ok {
		t.Errorf("should not fabricate an audit entry, got %v", body["audit"])
	}
}

// A non-admin must not get the fallback: without an audit entry there is no
// team to check access against, so absence must still 404 for anyone who
// isn't an admin (mirrors GetWorkflowLogs's team-less gate).
func TestGetWorkflowFallbackIsAdminOnly(t *testing.T) {
	router := mctlapi.NewRouter(mctlapi.Options{
		Registry:  operations.NewRegistry(),
		GitReader: &fakeGitReader{},
		ArgoCD:    &fakeArgoCD{apps: map[string]*argocd.AppStatus{}},
		AuditLog:  audit.NewLogger(),
		Executor:  &fakeExecutor{},
	})

	tenantUser := &auth.User{ID: "dev", Groups: []string{"labs"}}
	w := getAs(t, router, "/api/v1/workflows/mctl-agents-issue-poll-1785399300", tenantUser)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for non-admin with no audit entry, got %d: %s", w.Code, w.Body.String())
	}
}

// When the fallback k8s lookup also fails (the workflow has aged out, or the
// name is simply wrong), the response must still be a 404 rather than a
// live-status response with a nil body.
func TestGetWorkflowFallbackSurfaces404WhenLiveLookupFails(t *testing.T) {
	group := schema.GroupResource{Group: "argoproj.io", Resource: "workflows"}
	router := mctlapi.NewRouter(mctlapi.Options{
		Registry:  operations.NewRegistry(),
		GitReader: &fakeGitReader{},
		ArgoCD:    &fakeArgoCD{apps: map[string]*argocd.AppStatus{}},
		AuditLog:  audit.NewLogger(),
		Executor:  &fakeExecutor{getWorkflowStatusErr: apierrors.NewNotFound(group, "nope")},
	})

	w := getAs(t, router, "/api/v1/workflows/totally-unknown-workflow", adminUser)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
	}
}

// Regression for review P3 on #121: a cluster-side failure (RBAC denied, API
// server unreachable, timeout) must not read as "no such workflow" — that
// misleads an admin triaging a live incident into thinking a workflow never
// ran when the real story is "couldn't ask the cluster."
func TestGetWorkflowFallbackSurfaces502OnClusterError(t *testing.T) {
	router := mctlapi.NewRouter(mctlapi.Options{
		Registry:  operations.NewRegistry(),
		GitReader: &fakeGitReader{},
		ArgoCD:    &fakeArgoCD{apps: map[string]*argocd.AppStatus{}},
		AuditLog:  audit.NewLogger(),
		Executor:  &fakeExecutor{getWorkflowStatusErr: errors.New("Get \"https://k8s/apis/argoproj.io/v1alpha1/namespaces/argo-workflows/workflows/x\": context deadline exceeded")},
	})

	w := getAs(t, router, "/api/v1/workflows/some-cron-run", adminUser)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 for a non-NotFound cluster error, got %d: %s", w.Code, w.Body.String())
	}
}

// Regression for the same P3, on the audit-fallback path: when a workflow
// has an audit entry but the live lookup fails with something other than
// NotFound, the degraded 200 response's note must say so rather than
// implying the workflow is simply gone.
func TestGetWorkflowAuditFallbackNoteDistinguishesClusterError(t *testing.T) {
	logger := audit.NewLogger()
	logger.Log(audit.Entry{
		UserID:       "test-admin",
		Operation:    "delete-tenant-safe",
		Parameters:   map[string]string{"tenant_name": "tests"},
		WorkflowName: "delete-tenant-safe-abc123",
		Status:       "submitted",
	})

	router := mctlapi.NewRouter(mctlapi.Options{
		Registry:  operations.NewRegistry(),
		GitReader: &fakeGitReader{},
		ArgoCD:    &fakeArgoCD{apps: map[string]*argocd.AppStatus{}},
		AuditLog:  logger,
		Executor:  &fakeExecutor{getWorkflowStatusErr: errors.New("connection refused")},
	})

	w := getAs(t, router, "/api/v1/workflows/delete-tenant-safe-abc123", adminUser)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 (audit fallback), got %d: %s", w.Code, w.Body.String())
	}
	body := decodeJSON(t, w)
	note, _ := body["note"].(string)
	if !strings.Contains(note, "not confirmed missing") {
		t.Errorf("expected note to distinguish a cluster-side error from absence, got: %q", note)
	}
}

// TestGetWorkflowRoutesDevLoopIDToTemporal is mctl-api#275: a dev-loop-*
// id is a Temporal execution, not an Argo one, so GetWorkflow's live
// status read for it must ask Temporal's describe route and never the
// Executor (Argo). The Executor fake is configured to error loudly if it
// is ever called, so this test goes red if the routing is reverted.
func TestGetWorkflowRoutesDevLoopIDToTemporal(t *testing.T) {
	logger := audit.NewLogger()
	logger.Log(audit.Entry{
		UserID:       "test-admin",
		Operation:    "dev-loop-approve",
		WorkflowName: "dev-loop-mctlhq-seerrsense-49",
		Status:       "succeeded",
	})

	temporal := &fakeTemporalDevLoopClient{describeStatus: "Failed"}
	router := mctlapi.NewRouter(mctlapi.Options{
		Registry:  operations.NewRegistry(),
		GitReader: &fakeGitReader{},
		ArgoCD:    &fakeArgoCD{apps: map[string]*argocd.AppStatus{}},
		AuditLog:  logger,
		Executor: &fakeExecutor{
			getWorkflowStatusErr: errors.New("argo must not be asked about a dev-loop-* workflow"),
		},
		TemporalClient: temporal,
	})

	w := getAs(t, router, "/api/v1/workflows/dev-loop-mctlhq-seerrsense-49", adminUser)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if temporal.lastDescribedWorkflow != "dev-loop-mctlhq-seerrsense-49" {
		t.Fatalf("Temporal describe not called with the workflow id, got %q", temporal.lastDescribedWorkflow)
	}
	body := decodeJSON(t, w)
	live, _ := body["live"].(map[string]interface{})
	if live["status"] != "Failed" {
		t.Fatalf("live status = %v, want the Temporal execution status Failed (not folded into a bare success)", body)
	}
	if note, _ := body["note"].(string); strings.Contains(note, "argoproj.io") || strings.Contains(note, "must not be asked") {
		t.Fatalf("note mentions Argo for a dev-loop id: %q", note)
	}
}

// TestGetWorkflowDevLoopDescribeFailureNeverReadsAsNotFound: a failed
// Temporal describe (RPC error, client unreachable) must degrade the same
// way a failed Argo lookup does — a note that does not claim the workflow
// is gone — never a 404, and never a silent success (mctl-api#275).
func TestGetWorkflowDevLoopDescribeFailureNeverReadsAsNotFound(t *testing.T) {
	logger := audit.NewLogger()
	logger.Log(audit.Entry{
		UserID:       "test-admin",
		Operation:    "dev-loop-approve",
		WorkflowName: "dev-loop-mctlhq-seerrsense-49",
		Status:       "succeeded",
	})

	temporal := &fakeTemporalDevLoopClient{describeErr: errors.New("temporal: context deadline exceeded")}
	router := mctlapi.NewRouter(mctlapi.Options{
		Registry:       operations.NewRegistry(),
		GitReader:      &fakeGitReader{},
		ArgoCD:         &fakeArgoCD{apps: map[string]*argocd.AppStatus{}},
		AuditLog:       logger,
		Executor:       &fakeExecutor{},
		TemporalClient: temporal,
	})

	w := getAs(t, router, "/api/v1/workflows/dev-loop-mctlhq-seerrsense-49", adminUser)
	if w.Code != http.StatusOK {
		t.Fatalf("a failed describe must degrade to the audit-fallback 200, got %d: %s", w.Code, w.Body.String())
	}
	body := decodeJSON(t, w)
	note, _ := body["note"].(string)
	if strings.Contains(note, "argoproj.io") {
		t.Fatalf("note mentions Argo for a dev-loop id: %q", note)
	}
	if !strings.Contains(note, "not confirmed missing") {
		t.Fatalf("note = %q, want it to distinguish a failed read from absence, same as the Argo path", note)
	}
	if _, ok := body["live"]; ok {
		t.Fatalf("a failed describe must not report success: %v", body)
	}
}

// statusReadExecutor remembers which workflow Argo was asked about, and where.
type statusReadExecutor struct {
	fakeExecutor
	asked []string
}

func (e *statusReadExecutor) GetWorkflowStatus(ctx context.Context, namespace, name string) (map[string]interface{}, error) {
	e.asked = append(e.asked, namespace+"/"+name)
	return e.fakeExecutor.GetWorkflowStatus(ctx, namespace, name)
}

func devLoopRouter(logger *audit.Logger, exec *statusReadExecutor, temporal *fakeTemporalDevLoopClient) http.Handler {
	opts := mctlapi.Options{
		Registry:  operations.NewRegistry(),
		GitReader: &fakeGitReader{},
		ArgoCD:    &fakeArgoCD{apps: map[string]*argocd.AppStatus{}},
		AuditLog:  logger,
		Executor:  exec,
	}
	if temporal != nil {
		opts.TemporalClient = temporal
	}
	return mctlapi.NewRouter(opts)
}

var argoNotFound = apierrors.NewNotFound(schema.GroupResource{Group: "argoproj.io", Resource: "workflows"}, "x")

// A dev-loop-* name is not proof of a DevLoopWorkflow: a CronWorkflow may
// carry the prefix, and its children reach the audit-miss fallback. They are
// Argo workflows and must never be looked up in Temporal (review P2 on #1360).
func TestGetWorkflowDevLoopPrefixedCronRunIsReadFromArgo(t *testing.T) {
	for _, name := range []string{
		"dev-loop-cleanup-1785399300",
		"dev-loop-mctlhq-cleanup-1785399300", // the id shape, but for the timestamp
		"dev-loop-mctlhq-49",
		"dev-loop-xr_abc",
	} {
		t.Run(name, func(t *testing.T) {
			exec := &statusReadExecutor{}
			temporal := &fakeTemporalDevLoopClient{describeErr: errors.New("temporal must not be asked")}
			w := getAs(t, devLoopRouter(audit.NewLogger(), exec, temporal), "/api/v1/workflows/"+name, adminUser)
			assertStatus(t, w, http.StatusOK)
			if temporal.lastDescribedWorkflow != "" {
				t.Fatalf("Temporal was asked about %q", temporal.lastDescribedWorkflow)
			}
			if len(exec.asked) != 1 || exec.asked[0] != "argo-workflows/"+name {
				t.Fatalf("Argo asked about %v, want argo-workflows/%s", exec.asked, name)
			}
		})
	}
}

// The audit-miss fallback for a real DevLoop id: the answer comes from
// Temporal and says so, and absence is reported only when both systems say
// so. A failed read of either one is 502, never 404.
func TestGetWorkflowDevLoopFallbackWithoutAuditEntry(t *testing.T) {
	const id = "dev-loop-mctlhq-mctl-api-275"
	temporalNotFound := serviceerror.NewNotFound("workflow not found")
	tests := []struct {
		name      string
		temporal  *fakeTemporalDevLoopClient
		argoErr   error
		status    int
		askedArgo bool
		want      string
	}{
		{"temporal answers", &fakeTemporalDevLoopClient{describeStatus: "Running"}, nil, http.StatusOK, false, "live from Temporal"},
		{"temporal fails", &fakeTemporalDevLoopClient{describeErr: errors.New("deadline exceeded")}, argoNotFound, http.StatusBadGateway, false, "Temporal could not be asked"},
		{"temporal not configured", nil, argoNotFound, http.StatusBadGateway, false, "Temporal could not be asked"},
		{"only argo has it", &fakeTemporalDevLoopClient{describeErr: temporalNotFound}, nil, http.StatusOK, true, "Kubernetes"},
		{"neither has it", &fakeTemporalDevLoopClient{describeErr: temporalNotFound}, argoNotFound, http.StatusNotFound, true, "not found"},
		{"argo fails after temporal not found", &fakeTemporalDevLoopClient{describeErr: temporalNotFound}, errors.New("connection refused"), http.StatusBadGateway, true, "may still exist"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exec := &statusReadExecutor{fakeExecutor: fakeExecutor{getWorkflowStatusErr: tt.argoErr}}
			w := getAs(t, devLoopRouter(audit.NewLogger(), exec, tt.temporal), "/api/v1/workflows/"+id, adminUser)
			assertStatus(t, w, tt.status)
			if !strings.Contains(w.Body.String(), tt.want) {
				t.Errorf("body = %s, want it to contain %q", w.Body.String(), tt.want)
			}
			if (len(exec.asked) > 0) != tt.askedArgo {
				t.Errorf("Argo asked about %v, want asked = %v", exec.asked, tt.askedArgo)
			}
		})
	}
}

func devLoopAuditLog() *audit.Logger {
	logger := audit.NewLogger()
	logger.Log(audit.Entry{
		UserID:       "test-admin",
		Operation:    "dev-loop-start",
		Parameters:   map[string]string{"issue_url": "https://github.com/mctlhq/mctl-api/issues/275"},
		WorkflowName: "dev-loop-mctlhq-mctl-api-275",
		Status:       "succeeded",
	})
	return logger
}

// An execution Temporal positively does not have is an observed absence, so
// the note uses the "not found" form, not the "could not ask" one.
func TestGetWorkflowDevLoopAuditedButGoneReadsAsNotFound(t *testing.T) {
	exec := &statusReadExecutor{fakeExecutor: fakeExecutor{getWorkflowStatusErr: argoNotFound}}
	temporal := &fakeTemporalDevLoopClient{describeErr: serviceerror.NewNotFound("workflow not found")}
	w := getAs(t, devLoopRouter(devLoopAuditLog(), exec, temporal), "/api/v1/workflows/dev-loop-mctlhq-mctl-api-275", adminUser)
	assertStatus(t, w, http.StatusOK)
	note, _ := decodeJSON(t, w)["note"].(string)
	if !strings.HasPrefix(note, "Live status unavailable: ") {
		t.Fatalf("note = %q, want the observed-absent form", note)
	}
}

// GET /agents/dev-loop/{id} is admin-only, but a DevLoop audit record names
// no tenant, so this route lets any authenticated caller reach it. The live
// Temporal status must stay out of that answer.
func TestGetWorkflowDevLoopLiveStatusIsAdminOnly(t *testing.T) {
	exec := &statusReadExecutor{}
	temporal := &fakeTemporalDevLoopClient{describeStatus: "Running"}
	tenantUser := &auth.User{ID: "dev", Groups: []string{"labs"}}
	w := getAs(t, devLoopRouter(devLoopAuditLog(), exec, temporal), "/api/v1/workflows/dev-loop-mctlhq-mctl-api-275", tenantUser)
	assertStatus(t, w, http.StatusOK)
	body := decodeJSON(t, w)
	if _, ok := body["live"]; ok || temporal.lastDescribedWorkflow != "" || len(exec.asked) != 0 {
		t.Fatalf("a non-admin got a live read: body=%v temporal=%q argo=%v", body, temporal.lastDescribedWorkflow, exec.asked)
	}
	if note, _ := body["note"].(string); !strings.Contains(note, "not read") {
		t.Fatalf("note = %q, want it to say the status was not read", note)
	}
}

// TestListAgentRunsMergesOperatorAndCron pins the cron-visibility fix
// from B6 G1 (~/.claude/plans/mctl-agents-daily-cron-visibility.md):
// the audit log used to be the only source, hiding scheduled cron-
// driven runs and producing a false "agent system idle" reading
// during the 2026-05-07 incident triage.
func TestListAgentRunsMergesOperatorAndCron(t *testing.T) {
	logger := audit.NewLogger()
	// One operator-initiated run, deliberately the OLDER timestamp.
	logger.Log(audit.Entry{
		UserID:       "test-admin",
		Operation:    "mctl-agents-implement",
		WorkflowName: "mctl-agents-implement-old",
		Status:       "submitted",
	})

	exec := &fakeExecutor{
		// Two cron-driven runs, both NEWER than the operator entry.
		// Sorted output should put cron-newest first.
		cronAgentRuns: []map[string]interface{}{
			{
				"workflowName": "mctl-agents-daily-1778047200",
				"operation":    "mctl-agents-daily",
				"status":       "succeeded",
				"user":         "cron",
				"timestamp":    "2099-01-01T06:00:00Z",
				"riskLevel":    "low",
				"source":       "cron",
			},
			{
				"workflowName": "mctl-agents-shepherd-1777999999",
				"operation":    "mctl-agents-shepherd",
				"status":       "succeeded",
				"user":         "cron",
				"timestamp":    "2098-12-31T23:30:00Z",
				"riskLevel":    "low",
				"source":       "cron",
			},
		},
	}

	router := mctlapi.NewRouter(mctlapi.Options{
		Registry:  operations.NewRegistry(),
		GitReader: &fakeGitReader{},
		ArgoCD:    &fakeArgoCD{apps: map[string]*argocd.AppStatus{}},
		AuditLog:  logger,
		Executor:  exec,
	})

	w := getAs(t, router, "/api/v1/agent-runs", adminUser)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	body := decodeJSON(t, w)
	items, ok := body["items"].([]interface{})
	if !ok {
		t.Fatalf("items not an array: %v", body["items"])
	}
	if len(items) != 3 {
		t.Fatalf("expected 3 items (1 operator + 2 cron), got %d", len(items))
	}
	first := items[0].(map[string]interface{})
	if first["source"] != "cron" || first["workflowName"] != "mctl-agents-daily-1778047200" {
		t.Errorf("expected newest cron run first, got source=%v name=%v",
			first["source"], first["workflowName"])
	}
	last := items[2].(map[string]interface{})
	if last["source"] != "operator" || last["workflowName"] != "mctl-agents-implement-old" {
		t.Errorf("expected oldest operator run last, got source=%v name=%v",
			last["source"], last["workflowName"])
	}
}
