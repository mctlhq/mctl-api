package proposalreview

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mctlhq/mctl-api/internal/temporalclient"
	"github.com/mctlhq/mctl-api/internal/workitems"
)

const testWorkflow = "dev-loop-mctlhq-example-42"

type fakePlanning struct {
	reviewStore
	grant                                                                       workitems.ActionApprovalRequest
	execution                                                                   workitems.Execution
	run                                                                         temporalclient.DevLoopExecution
	files                                                                       map[string][]byte
	issue                                                                       Issue
	actor                                                                       int64
	starter                                                                     string
	label, mark                                                                 bool
	issueErr, labelsErr, eventsErr, filesErr, executionErr, listingErr, headErr error
	latest                                                                      []workitems.ActionApprovalRequest
	open                                                                        []workitems.Execution
	queued                                                                      []candidate
	checks                                                                      []Check
	calls                                                                       int
	temporalCalls                                                               int
	budgetExhausted                                                             bool
}

func newPlanningFixture() (*Service, *fakePlanning) {
	files := map[string][]byte{
		statusFile:        []byte("source:\n  type: github_issue\n  repo: mctlhq/example\n  issue: 42\n"),
		"requirements.md": []byte("Review evidence"),
	}
	f := &fakePlanning{
		grant: workitems.ActionApprovalRequest{ID: "aar_fixture", ExecutionID: "we_fixture", ActionKind: actionKind,
			Target: "example/proposal", ArtifactHash: contentDigest(files), State: workitems.ApprovalPending, CreatedAt: time.Now()},
		execution: workitems.Execution{ID: "we_fixture", Engine: "temporal", EngineRef: testWorkflow + "#run_fixture"},
		run:       temporalclient.DevLoopExecution{RunID: "fixture", Status: "Running"},
		files:     files, issue: Issue{Evidence: issueEvidence{Title: "Issue", Body: "Evidence"}, Author: 7}, actor: 7, starter: "owner",
	}
	config := Config{Observe: true, Repos: map[string]bool{"mctlhq/example": true}, Label: "review",
		Principals: map[string]bool{"owner": true}, GitHubIDs: map[int64]bool{7: true}}
	return &Service{config: config, store: f, items: f, temporal: f, head: f, github: f}, f
}
func (f *fakePlanning) ActionApprovals(_ context.Context, filter workitems.ActionApprovalFilter) ([]workitems.ActionApprovalRequest, error) {
	f.calls++
	if filter.ExecutionID != "" && f.latest != nil {
		return f.latest, f.listingErr
	}
	return []workitems.ActionApprovalRequest{f.grant}, f.listingErr
}
func (f *fakePlanning) ExecutionByID(context.Context, string) (*workitems.Execution, error) {
	return &f.execution, f.executionErr
}
func (f *fakePlanning) OpenExecutionsOfEngineRun(context.Context, string, string) ([]workitems.Execution, error) {
	if f.open != nil {
		return f.open, f.executionErr
	}
	return []workitems.Execution{f.execution}, f.executionErr
}
func (f *fakePlanning) DescribeDevLoopExecution(context.Context, string) (*temporalclient.DevLoopExecution, error) {
	f.temporalCalls++
	return &f.run, nil
}
func (f *fakePlanning) Head(context.Context) (string, error) {
	return strings.Repeat("a", 40), f.headErr
}
func (f *fakePlanning) Issue(context.Context, string) (Issue, error) { return f.issue, f.issueErr }
func (f *fakePlanning) HasLabel(context.Context, string, string) (bool, error) {
	return f.label, f.labelsErr
}
func (f *fakePlanning) LabelActor(context.Context, string, string) (int64, error) {
	return f.actor, f.eventsErr
}
func (f *fakePlanning) proposal(context.Context, string, string) (map[string][]byte, error) {
	return f.files, f.filesErr
}
func (f *fakePlanning) initiator(context.Context, string, string) (string, error) {
	return f.starter, nil
}
func (f *fakePlanning) matched(context.Context, string) error        { f.mark = true; return nil }
func (f *fakePlanning) marked(context.Context, string) (bool, error) { return f.mark, nil }
func (f *fakePlanning) needsCheck(context.Context, string) (bool, error) {
	return len(f.queued) == 0, nil
}
func (f *fakePlanning) anonymousBudgetAvailable(context.Context) (bool, error) {
	return !f.budgetExhausted, nil
}
func (f *fakePlanning) enqueue(_ context.Context, c candidate) error {
	f.queued = append(f.queued, c)
	return nil
}
func (f *fakePlanning) saveCheck(_ context.Context, _ string, c Check) error {
	f.checks = append(f.checks, c)
	return nil
}

func TestProposalReviewEligibility(t *testing.T) {
	broken := errors.New("partial read")
	for _, tc := range []struct {
		name, reason string
		mutate       func(*Service, *fakePlanning)
	}{
		{"listed", "", func(*Service, *fakePlanning) {}},
		{"owner label", "", func(s *Service, f *fakePlanning) { s.config.Repos = nil; f.label = true }},
		{"non-owner label", "label_actor_not_owner", func(s *Service, f *fakePlanning) { s.config.Repos = nil; f.label = true; f.actor = 8 }},
		{"removed label", "mark_without_match", func(s *Service, f *fakePlanning) { s.config.Repos = nil; f.mark = true }},
		{"no match", "not_required", func(s *Service, _ *fakePlanning) { s.config.Repos = nil }},
		{"unknown starter", "initiator_unknown", func(_ *Service, f *fakePlanning) { f.starter = "" }},
		{"other starter", "initiator_not_owner", func(_ *Service, f *fakePlanning) { f.starter = "other" }},
		{"other author", "initiator_not_owner", func(_ *Service, f *fakePlanning) { f.issue.Author = 9 }},
		{"empty owner ids", "initiator_not_owner", func(s *Service, _ *fakePlanning) { s.config.GitHubIDs = nil }},
		{"empty principal list", "initiator_not_owner", func(s *Service, _ *fakePlanning) { s.config.Principals = nil }},
		{"unpinned", "initiator_unknown", func(_ *Service, f *fakePlanning) { f.execution.EngineRef = testWorkflow }},
		{"earlier run", "execution_not_open", func(_ *Service, f *fakePlanning) { f.run.RunID = "new" }},
		{"finished execution", "execution_not_open", func(_ *Service, f *fakePlanning) { end := time.Now(); f.execution.EndedAt = &end }},
		{"ambiguous execution", "execution_ambiguous", func(_ *Service, f *fakePlanning) { f.open = []workitems.Execution{f.execution, f.execution} }},
		{"older grant", "grant_not_current", func(_ *Service, f *fakePlanning) {
			newer := f.grant
			newer.ID = "new"
			f.latest = []workitems.ActionApprovalRequest{newer}
		}},
		{"private even when listed", "issue_not_publicly_readable", func(_ *Service, f *fakePlanning) { f.issueErr = errIssueUnavailable }},
		{"unreadable issue", "read_failed:issue", func(_ *Service, f *fakePlanning) { f.issueErr = broken }},
		{"unreadable labels", "read_failed:labels", func(s *Service, f *fakePlanning) { s.config.Repos = nil; f.labelsErr = broken }},
		{"unreadable label history", "read_failed:label_events", func(s *Service, f *fakePlanning) { s.config.Repos = nil; f.label = true; f.eventsErr = broken }},
		{"unreadable proposal", "read_failed:proposal", func(_ *Service, f *fakePlanning) { f.filesErr = broken }},
		{"unreadable head", "read_failed:gitops_head", func(_ *Service, f *fakePlanning) { f.headErr = broken }},
		{"unreadable execution", "read_failed:execution", func(_ *Service, f *fakePlanning) { f.executionErr = broken }},
		{"unreadable grant listing", "read_failed:grants", func(_ *Service, f *fakePlanning) { f.listingErr = broken }},
		{"different source", "source_mismatch", func(_ *Service, f *fakePlanning) {
			f.files[statusFile] = []byte(strings.Replace(string(f.files[statusFile]), "42", "43", 1))
		}},
		{"different digest", "proposal_digest_mismatch", func(_ *Service, f *fakePlanning) { f.files["tasks.md"] = []byte("amended") }},
		{"oversized", "evidence_too_large", func(_ *Service, f *fakePlanning) {
			f.files["tasks.md"] = []byte(strings.Repeat("x", maxEvidenceBytes))
			f.grant.ArtifactHash = contentDigest(f.files)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := newPlanningFixture()
			tc.mutate(s, f)
			c, reason := s.evaluate(t.Context(), f.grant)
			if reason != tc.reason {
				t.Fatalf("reason=%q want %q", reason, tc.reason)
			}
			if reason != "" && c != (candidate{}) {
				t.Fatal("refusal returned dispatchable evidence")
			}
			if reason == "" && (c.Approval != f.grant.ID || c.Digest != f.grant.ArtifactHash || c.IssueHash == "" || c.Evidence == "") {
				t.Fatal("eligible evidence not bound to the grant")
			}
		})
	}
}

func TestProposalReviewOffAndObserveSweep(t *testing.T) {
	s, f := newPlanningFixture()
	s.config.Observe = false
	if err := s.sweep(t.Context()); err != nil || s.Panel(t.Context(), "", "", "", "") != nil || f.calls != 0 {
		t.Fatal("off mode accessed the planner or panel")
	}
	s.config.Observe = true
	for range 2 {
		if err := s.sweep(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.queued) != 1 {
		t.Fatal("expected one job after repeated sweeps")
	}
	s.config.Observe = false
	f.listingErr = errors.New("unreadable")
	if err := s.sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestProposalReviewPanelPrecedence(t *testing.T) {
	old := &Job{State: "completed", Digest: "previous", IssueHash: "old", Outcome: "PASS"}
	job := &Job{State: "completed", Digest: "digest", IssueHash: "hash", Outcome: "PASS"}
	for _, tc := range []struct {
		name          string
		data          PanelData
		hash          string
		fail          bool
		state, reason string
	}{
		{"read failure over stale", PanelData{Current: job}, "other", true, "unavailable", "review_read_failed"},
		{"issue edit", PanelData{Current: job}, "other", false, "stale", "issue_changed"},
		{"not observed", PanelData{Current: job}, "", false, "unavailable", "review_read_failed"},
		{"ready", PanelData{Current: job}, "hash", false, "ready", "PASS"},
		{"notes", PanelData{Current: &Job{State: "completed", Outcome: "PASS", IssueHash: "hash", Findings: []Finding{{Severity: "P3"}}}}, "hash", false, "ready_with_notes", "PASS"},
		{"not ready", PanelData{Current: &Job{State: "completed", Outcome: "CHANGES_REQUESTED", IssueHash: "hash"}}, "hash", false, "not_ready", "CHANGES_REQUESTED"},
		{"no verdict", PanelData{Current: &Job{State: "completed", Outcome: "UNOBSERVABLE", IssueHash: "hash"}}, "hash", false, "unavailable", "UNOBSERVABLE"},
		{"refusal before older result", PanelData{Check: Check{Reason: "initiator_unknown"}, Previous: old}, "hash", false, "unavailable", "initiator_unknown"},
		{"queued before older digest", PanelData{Current: &Job{State: "queued"}, Previous: old}, "hash", false, "pending", "queued"},
		{"old only", PanelData{Previous: old}, "hash", false, "stale", "digest_changed"},
		{"not required", PanelData{Check: Check{Reason: "not_required"}}, "", false, "pending", "not_required"},
		{"nothing", PanelData{}, "", false, "pending", "no_job"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := projectPanel(tc.data, "digest", tc.hash, tc.fail)
			if got.State != tc.state || got.Reason != tc.reason {
				t.Fatalf("got %+v", got)
			}
			if tc.data.Previous != nil && got.Previous != tc.data.Previous {
				t.Fatal("older findings lost")
			}
		})
	}
}

type panicPanelStore struct{ reviewStore }

func (panicPanelStore) panel(context.Context, string, string, string) (PanelData, error) {
	panic("read failed")
}
func TestProposalReviewPanelRecoversFromPanic(t *testing.T) {
	s := &Service{config: Config{Observe: true}, store: panicPanelStore{}}
	p := s.Panel(t.Context(), "grant", "repo/slug", "digest", testWorkflow)
	if p == nil || p.State != "unavailable" || p.Reason != "review_read_failed" {
		t.Fatalf("panel panic should have produced an advisory error: %+v", p)
	}
}

func TestPlannerLeavesGrantEligibleWhenAnonymousBudgetRunsOut(t *testing.T) {
	s, f := newPlanningFixture()
	f.issueErr = errAnonymousBudget
	if err := s.sweep(t.Context()); err != nil || len(f.checks) != 0 || len(f.queued) != 0 {
		t.Fatalf("budget exhaustion must not adjudicate the grant: checks=%v jobs=%d err=%v", f.checks, len(f.queued), err)
	}
	f.issueErr = nil
	if err := s.sweep(t.Context()); err != nil || len(f.queued) != 1 {
		t.Fatalf("grant should be checked after budget recovery: jobs=%d err=%v", len(f.queued), err)
	}
}

func TestPlannerSkipsTemporalWhileAnonymousBudgetIsExhausted(t *testing.T) {
	s, f := newPlanningFixture()
	f.budgetExhausted = true
	for range 3 {
		if err := s.sweep(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if f.temporalCalls != 0 || len(f.checks) != 0 || len(f.queued) != 0 {
		t.Fatalf("spent budget: Temporal calls=%d checks=%v jobs=%d", f.temporalCalls, f.checks, len(f.queued))
	}

	f.budgetExhausted = false
	if err := s.sweep(t.Context()); err != nil || f.temporalCalls == 0 || len(f.queued) != 1 {
		t.Fatalf("renewed budget: Temporal calls=%d jobs=%d err=%v", f.temporalCalls, len(f.queued), err)
	}
}
