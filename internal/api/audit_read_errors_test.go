// Copyright 2025 MCTL Authors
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

package api_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	mctlapi "github.com/mctlhq/mctl-api/internal/api"
	"github.com/mctlhq/mctl-api/internal/argocd"
	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/operations"
)

// mctl-api#586: a failed or unreadable audit read must never be answered as
// "no record" (a 404, the cron fallback, or the ownerless 403).

// failingAuditLog reports every workflow lookup as a failed read.
type failingAuditLog struct{ *audit.Logger }

func (failingAuditLog) LookupByWorkflow(context.Context, string) (*audit.Entry, error) {
	return nil, errors.New("pool closed")
}

// unreadableAuditLog serves one row whose params could not be decoded, from
// both the lookup and the listing.
type unreadableAuditLog struct{ *audit.Logger }

func unreadableEntry() audit.Entry {
	return audit.Entry{ID: "a-1", WorkflowName: "wf-x", Operation: "deploy-service",
		UserID: "someone", Status: "submitted", ParametersUnreadable: true}
}

func (unreadableAuditLog) LookupByWorkflow(context.Context, string) (*audit.Entry, error) {
	e := unreadableEntry()
	return &e, nil
}

func (unreadableAuditLog) ListFeed(context.Context, int, audit.CollabReader) ([]audit.Entry, error) {
	return []audit.Entry{unreadableEntry()}, nil
}

// countingExecutor records every live status lookup, so a test can prove the
// cron fallback was not taken.
type countingExecutor struct {
	*fakeExecutor
	namespaces []string
}

func (c *countingExecutor) GetWorkflowStatus(ctx context.Context, namespace, name string) (map[string]interface{}, error) {
	c.namespaces = append(c.namespaces, namespace)
	return c.fakeExecutor.GetWorkflowStatus(ctx, namespace, name)
}

func auditRouter(log audit.Log) (http.Handler, *countingExecutor) {
	exec := &countingExecutor{fakeExecutor: &fakeExecutor{}}
	return mctlapi.NewRouter(mctlapi.Options{
		Registry:           operations.NewRegistry(),
		GitReader:          &fakeGitReader{},
		ArgoCD:             &fakeArgoCD{apps: map[string]*argocd.AppStatus{}},
		AuditLog:           log,
		Executor:           exec,
		WorkflowLogArchive: archiveOfFailedPoll(),
	}), exec
}

var acmeMember = &auth.User{ID: "dev", Groups: []string{"acme"}}

func wantStatus(t *testing.T, label string, got, want int, body string) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: status %d, want %d (body %s)", label, got, want, body)
	}
}

// T1: an audit outage is a 503 for everyone, and the cron fallback is not
// consulted.
func TestGetWorkflow_AuditReadFailureIs503(t *testing.T) {
	for _, u := range []*auth.User{adminUser, acmeMember} {
		router, exec := auditRouter(failingAuditLog{audit.NewLogger()})
		w := getAs(t, router, "/api/v1/workflows/wf-x", u)
		wantStatus(t, "GetWorkflow as "+u.ID, w.Code, http.StatusServiceUnavailable, w.Body.String())
		if !strings.Contains(w.Body.String(), "audit log unavailable, workflow may exist") {
			t.Errorf("%s: body %s", u.ID, w.Body.String())
		}
		if len(exec.namespaces) != 0 {
			t.Errorf("%s: live lookup ran in %v; a failed audit read must not take the cron fallback", u.ID, exec.namespaces)
		}
	}
}

// T2: the logs gate answers an audit outage with 503, not the ownerless 403.
func TestGetWorkflowLogs_AuditReadFailureIs503(t *testing.T) {
	router, _ := auditRouter(failingAuditLog{audit.NewLogger()})
	w := getAs(t, router, "/api/v1/workflows/wf-x/logs", acmeMember)
	wantStatus(t, "GetWorkflowLogs", w.Code, http.StatusServiceUnavailable, w.Body.String())
}

// T3: a genuine miss keeps today's behaviour: 404 for a non-admin, the cron
// fallback in argo-workflows for an admin.
func TestGetWorkflow_NoAuditRecordKeepsFallback(t *testing.T) {
	router, exec := auditRouter(audit.NewLogger())
	w := getAs(t, router, "/api/v1/workflows/wf-cron", acmeMember)
	wantStatus(t, "non-admin", w.Code, http.StatusNotFound, w.Body.String())
	if !strings.Contains(w.Body.String(), "workflow record not found in audit log") || len(exec.namespaces) != 0 {
		t.Errorf("non-admin: body %s, live lookups %v", w.Body.String(), exec.namespaces)
	}

	w = getAs(t, router, "/api/v1/workflows/wf-cron", adminUser)
	wantStatus(t, "admin", w.Code, http.StatusOK, w.Body.String())
	body := decodeJSON(t, w)
	if body["namespace"] != "argo-workflows" || body["note"] == nil {
		t.Errorf("admin: body %v, want the cron fallback", body)
	}
	if len(exec.namespaces) != 1 || exec.namespaces[0] != "argo-workflows" {
		t.Errorf("admin: live lookups %v, want one in argo-workflows", exec.namespaces)
	}
}

// T4: a genuine miss on the logs gate is still the ownerless 403.
func TestGetWorkflowLogs_NoAuditRecordIsOwnerless403(t *testing.T) {
	router, _ := auditRouter(audit.NewLogger())
	w := getAs(t, router, "/api/v1/workflows/wf-cron/logs", acmeMember)
	wantStatus(t, "GetWorkflowLogs", w.Code, http.StatusForbidden, w.Body.String())
	if !strings.Contains(w.Body.String(), "no owning team") {
		t.Errorf("body %s", w.Body.String())
	}
}

// T5: a row whose owning team cannot be read is refused on both endpoints,
// for an admin too (no namespace can be derived), and is never routed.
func TestAuditUnreadableParameters_Refused(t *testing.T) {
	for _, u := range []*auth.User{adminUser, acmeMember} {
		router, exec := auditRouter(unreadableAuditLog{audit.NewLogger()})
		w := getAs(t, router, "/api/v1/workflows/wf-x", u)
		wantStatus(t, "GetWorkflow as "+u.ID, w.Code, http.StatusServiceUnavailable, w.Body.String())
		if len(exec.namespaces) != 0 {
			t.Errorf("%s: live lookup ran in %v for an unreadable row", u.ID, exec.namespaces)
		}
		wantUnreadableBody(t, "GetWorkflow as "+u.ID, w.Body.String())
	}
	router, _ := auditRouter(unreadableAuditLog{audit.NewLogger()})
	w := getAs(t, router, "/api/v1/workflows/wf-x/logs", acmeMember)
	wantStatus(t, "GetWorkflowLogs", w.Code, http.StatusServiceUnavailable, w.Body.String())
	wantUnreadableBody(t, "GetWorkflowLogs", w.Body.String())
}

// Both handlers tell an unreadable record from an outage, and keep the cause
// (the decode failure) off the wire.
func wantUnreadableBody(t *testing.T, label, body string) {
	t.Helper()
	if !strings.Contains(body, "audit record for workflow is unreadable, workflow may exist") {
		t.Errorf("%s: body %s, want the unreadable-record message", label, body)
	}
	if strings.Contains(body, "decode") {
		t.Errorf("%s: body leaks the cause: %s", label, body)
	}
}

// An admin can find an unreadable row from GET /audit; a readable row carries
// no flag at all.
func TestListAudit_FlagsUnreadableRowForAdmin(t *testing.T) {
	router, _ := auditRouter(unreadableAuditLog{audit.NewLogger()})
	w := getAs(t, router, "/api/v1/audit", adminUser)
	wantStatus(t, "ListAudit", w.Code, http.StatusOK, w.Body.String())
	items, _ := decodeJSON(t, w)["items"].([]interface{})
	if len(items) != 1 {
		t.Fatalf("items %v, want the one unreadable row", items)
	}
	if item, _ := items[0].(map[string]interface{}); item["parametersUnreadable"] != true || item["workflowName"] != "wf-x" {
		t.Errorf("item %v, want parametersUnreadable=true on wf-x", item)
	}

	log := audit.NewLogger()
	log.Log(audit.Entry{WorkflowName: "wf-ok", Operation: "deploy-service", Status: "submitted",
		Parameters: map[string]string{"tenant_name": "acme"}})
	router, _ = auditRouter(log)
	w = getAs(t, router, "/api/v1/audit", adminUser)
	if strings.Contains(w.Body.String(), "parametersUnreadable") {
		t.Errorf("a readable row carries the flag: %s", w.Body.String())
	}
}

// Sweep: the list endpoints treat an empty team as "platform" and show it to
// everyone. An unreadable row's empty team means "unknown", so a non-admin
// must not see it; an admin still does.
func TestAuditUnreadableParameters_HiddenFromNonAdminLists(t *testing.T) {
	router, _ := auditRouter(unreadableAuditLog{audit.NewLogger()})
	for _, path := range []string{"/api/v1/workflows", "/api/v1/audit"} {
		w := getAs(t, router, path, acmeMember)
		wantStatus(t, path+" as member", w.Code, http.StatusOK, w.Body.String())
		if strings.Contains(w.Body.String(), "wf-x") {
			t.Errorf("%s: a non-admin sees the unreadable row: %s", path, w.Body.String())
		}
		w = getAs(t, router, path, adminUser)
		wantStatus(t, path+" as admin", w.Code, http.StatusOK, w.Body.String())
		if !strings.Contains(w.Body.String(), "wf-x") {
			t.Errorf("%s: an admin lost the unreadable row: %s", path, w.Body.String())
		}
	}
}

// T6: a readable row answers as before.
func TestGetWorkflow_ReadableRowUnchanged(t *testing.T) {
	log := audit.NewLogger()
	log.Log(audit.Entry{WorkflowName: "wf-ok", Operation: "deploy-service", Status: "submitted",
		Parameters: map[string]string{"tenant_name": "acme"}})
	router, _ := auditRouter(log)
	w := getAs(t, router, "/api/v1/workflows/wf-ok", acmeMember)
	wantStatus(t, "GetWorkflow", w.Code, http.StatusOK, w.Body.String())
	body := decodeJSON(t, w)
	for _, k := range []string{"workflow", "audit", "namespace", "live"} {
		if _, ok := body[k]; !ok {
			t.Errorf("response lost key %q: %v", k, body)
		}
	}
}

// failingFeedLog fails every read of the audit feed.
type failingFeedLog struct{ *audit.Logger }

func (failingFeedLog) ListFeed(context.Context, int, audit.CollabReader) ([]audit.Entry, error) {
	return nil, errors.New("pool closed")
}

// A feed that could not be read is not an empty feed.
func TestCollabAuditFeedReadFailureIsNotAnEmptyFeed(t *testing.T) {
	router, _ := auditRouter(failingFeedLog{audit.NewLogger()})
	for _, path := range []string{"/api/v1/audit", "/api/v1/workflows"} {
		w := getAs(t, router, path, adminUser)
		wantStatus(t, path, w.Code, http.StatusServiceUnavailable, w.Body.String())
		if strings.Contains(w.Body.String(), "pool closed") {
			t.Errorf("%s leaks the cause: %s", path, w.Body.String())
		}
	}
}

// cronHistory answers the scheduled runs of the agent-run list.
type cronHistory struct {
	*fakeExecutor
	err error
}

func (c cronHistory) ListCronAgentRuns(context.Context, string, string, time.Time) ([]map[string]interface{}, error) {
	if c.err != nil {
		return nil, c.err
	}
	return []map[string]interface{}{{"workflowName": "wf-cron", "source": "cron", "timestamp": "2026-12-01T00:00:00Z"}}, nil
}

// The agent-run list has two histories. One that cannot be read is named and
// does not hide the other; with neither there is no list.
func TestCollabAgentRunsNameTheHistoryThatCouldNotBeRead(t *testing.T) {
	ok := audit.NewLogger()
	ok.Log(audit.Entry{Operation: "mctl-agents-daily", WorkflowName: "wf-operator"})
	broken := errors.New("pool closed")
	for name, c := range map[string]struct {
		log     audit.Log
		cronErr error
		status  int
		run     string
		errors  []string
	}{
		"both read":       {ok, nil, http.StatusOK, "", nil},
		"no audit":        {failingFeedLog{audit.NewLogger()}, nil, http.StatusOK, "wf-cron", []string{"operatorHistoryError"}},
		"no cluster":      {ok, broken, http.StatusOK, "wf-operator", []string{"cronHistoryError"}},
		"neither history": {failingFeedLog{audit.NewLogger()}, broken, http.StatusServiceUnavailable, "", nil},
	} {
		router := mctlapi.NewRouter(mctlapi.Options{Registry: operations.NewRegistry(), GitReader: &fakeGitReader{},
			ArgoCD: &fakeArgoCD{apps: map[string]*argocd.AppStatus{}}, AuditLog: c.log,
			Executor: cronHistory{&fakeExecutor{}, c.cronErr}})
		w := getAs(t, router, "/api/v1/agent-runs", adminUser)
		wantStatus(t, name, w.Code, c.status, w.Body.String())
		if strings.Contains(w.Body.String(), "pool closed") {
			t.Errorf("%s leaks the cause: %s", name, w.Body.String())
		}
		if c.status != http.StatusOK {
			continue
		}
		body := decodeJSON(t, w)
		for _, key := range []string{"operatorHistoryError", "cronHistoryError"} {
			if _, has := body[key]; has != slices.Contains(c.errors, key) {
				t.Errorf("%s: %s present = %v: %v", name, key, has, body)
			}
		}
		if c.run != "" {
			items, _ := body["items"].([]interface{})
			if len(items) != 1 || items[0].(map[string]interface{})["workflowName"] != c.run {
				t.Errorf("%s: items %v, want %s", name, items, c.run)
			}
		}
	}
}

// historyRead is one read of a history of the agent-run list.
type historyRead func(ctx context.Context) error

type hookedFeed struct {
	*audit.Logger
	read historyRead
}

func (h hookedFeed) ListFeed(ctx context.Context, limit int, c audit.CollabReader) ([]audit.Entry, error) {
	if err := h.read(ctx); err != nil {
		return nil, err
	}
	return h.Logger.ListFeed(ctx, limit, c)
}

type hookedCron struct {
	*fakeExecutor
	read historyRead
}

func (h hookedCron) ListCronAgentRuns(ctx context.Context, _, _ string, _ time.Time) ([]map[string]interface{}, error) {
	if err := h.read(ctx); err != nil {
		return nil, err
	}
	return []map[string]interface{}{{"workflowName": "wf-cron", "source": "cron", "timestamp": "2026-12-01T00:00:00Z"}}, nil
}

// agentRuns asks for the agent-run list over the two hooked histories.
func agentRuns(t *testing.T, audited, cron historyRead) map[string]any {
	t.Helper()
	log := audit.NewLogger()
	log.Log(audit.Entry{Operation: "mctl-agents-daily", WorkflowName: "wf-operator"})
	router := mctlapi.NewRouter(mctlapi.Options{Registry: operations.NewRegistry(), GitReader: &fakeGitReader{},
		ArgoCD: &fakeArgoCD{apps: map[string]*argocd.AppStatus{}}, AuditLog: hookedFeed{log, audited},
		Executor: hookedCron{&fakeExecutor{}, cron}})
	w := getAs(t, router, "/api/v1/agent-runs", adminUser)
	wantStatus(t, "agent runs", w.Code, http.StatusOK, w.Body.String())
	return decodeJSON(t, w)
}

// Neither history of the agent-run list waits for the other to be over.
func TestCollabAgentRunsReadBothHistoriesAtOnce(t *testing.T) {
	// meet returns once the other read has begun as well.
	meet := func(mine, other chan struct{}) historyRead {
		return func(context.Context) error {
			close(mine)
			select {
			case <-other:
				return nil
			case <-time.After(2 * time.Second):
				return errors.New("the other history was not being read")
			}
		}
	}
	audited, cron := make(chan struct{}), make(chan struct{})
	body := agentRuns(t, meet(audited, cron), meet(cron, audited))
	if body["count"] != float64(2) || body["operatorHistoryError"] != nil || body["cronHistoryError"] != nil {
		t.Errorf("body = %v", body)
	}
}

// The cluster history is read on its own goroutine, out of reach of the
// recovering middleware: a panic there is a history that was not read, not the
// end of the process.
func TestCollabAgentRunsSurviveAPanicOfTheClusterRead(t *testing.T) {
	body := agentRuns(t,
		func(context.Context) error { return nil },
		func(context.Context) error { panic("cluster read") })
	items, _ := body["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["workflowName"] != "wf-operator" ||
		body["cronHistoryError"] == nil || body["operatorHistoryError"] != nil {
		t.Errorf("body = %v", body)
	}
}

// A history that stalls is cut off in time to answer with the other one.
func TestCollabAgentRunsAnswerPartiallyWhenOneHistoryStalls(t *testing.T) {
	if got := mctlapi.AgentRunsReadBudget(); got <= 0 || got > mctlapi.ServerWriteTimeout-5*time.Second {
		t.Errorf("read budget %s leaves no time to answer within %s", got, mctlapi.ServerWriteTimeout)
	}
	t.Cleanup(mctlapi.SetAgentRunsReadBudget(100 * time.Millisecond))
	answers := func(context.Context) error { return nil }
	stalls := func(ctx context.Context) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
			return errors.New("the read had no bound")
		}
	}
	for name, c := range map[string]struct {
		audited, cron      historyRead
		run, missing, read string
	}{
		"cluster stalls": {answers, stalls, "wf-operator", "cronHistoryError", "operatorHistoryError"},
		"audit stalls":   {stalls, answers, "wf-cron", "operatorHistoryError", "cronHistoryError"},
	} {
		start := time.Now()
		body := agentRuns(t, c.audited, c.cron)
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("%s: the answer took %s", name, took)
		}
		items, _ := body["items"].([]any)
		if len(items) != 1 || items[0].(map[string]any)["workflowName"] != c.run || body[c.missing] == nil || body[c.read] != nil {
			t.Errorf("%s: body = %v", name, body)
		}
	}
}
