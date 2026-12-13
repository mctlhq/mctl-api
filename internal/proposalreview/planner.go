// Package proposalreview stages advisory proposal checks. It has no claim,
// provider, or approval authority.
package proposalreview

import (
	"context"
	"errors"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mctlhq/mctl-api/internal/temporalclient"
	"github.com/mctlhq/mctl-api/internal/workitems"
)

const actionKind = "mctl-agents-approve"
const anonymousBudgetReason = "github_budget_exhausted"

var workflowPattern = regexp.MustCompile(`^dev-loop-mctlhq-([a-z0-9_.-]+)-([1-9][0-9]*)$`)
var digestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

type Config struct {
	Observe    bool
	Repos      map[string]bool
	Label      string
	Principals map[string]bool
	GitHubIDs  map[int64]bool
}

func ParseConfig(mode, repos, label, principals, ids string) (Config, error) {
	if mode == "" || mode == "off" {
		return Config{}, nil
	}
	if mode != "observe" {
		return Config{}, errors.New("unsupported proposal review mode")
	}
	c := Config{Observe: true, Repos: map[string]bool{}, Label: strings.TrimSpace(label), Principals: map[string]bool{}, GitHubIDs: map[int64]bool{}}
	for _, repo := range commaList(repos) {
		org, name, ok := strings.Cut(repo, "/")
		if !ok || org != "mctlhq" || !validService(name) || strings.ToLower(name) != name {
			return Config{}, errors.New("invalid proposal review repository allowlist")
		}
		c.Repos[repo] = true
	}
	for _, p := range commaList(principals) {
		c.Principals[p] = true
	}
	for _, value := range commaList(ids) {
		id, err := strconv.ParseInt(value, 10, 64)
		if err != nil || id <= 0 {
			return Config{}, errors.New("invalid proposal review initiator id")
		}
		c.GitHubIDs[id] = true
	}
	return c, nil
}

func commaList(raw string) []string {
	items := strings.Split(raw, ",")
	for i := range items {
		items[i] = strings.TrimSpace(items[i])
	}
	return slices.DeleteFunc(items, func(s string) bool { return s == "" })
}

type WorkItems interface {
	ActionApprovals(context.Context, workitems.ActionApprovalFilter) ([]workitems.ActionApprovalRequest, error)
	ExecutionByID(context.Context, string) (*workitems.Execution, error)
	OpenExecutionsOfEngineRun(context.Context, string, string) ([]workitems.Execution, error)
}
type Temporal interface {
	DescribeDevLoopExecution(context.Context, string) (*temporalclient.DevLoopExecution, error)
}
type Head interface {
	Head(context.Context) (string, error)
}

type reviewStore interface {
	RecordStart(context.Context, string, string, string, time.Time) error
	initiator(context.Context, string, string) (string, error)
	matched(context.Context, string) error
	marked(context.Context, string) (bool, error)
	needsCheck(context.Context, string) (bool, error)
	anonymousBudgetAvailable(context.Context) (bool, error)
	saveCheck(context.Context, string, Check) error
	enqueue(context.Context, candidate) error
	panel(context.Context, string, string, string) (PanelData, error)
}
type githubSource interface {
	Issue(context.Context, string) (Issue, error)
	HasLabel(context.Context, string, string) (bool, error)
	LabelActor(context.Context, string, string) (int64, error)
	proposal(context.Context, string, string) (map[string][]byte, error)
}

type Service struct {
	config        Config
	store         reviewStore
	items         WorkItems
	temporal      Temporal
	head          Head
	github        githubSource
	panelGitHub   githubSource
	plannerFailed atomic.Bool
}

func NewService(config Config, store *Store, items WorkItems, temporal Temporal, head Head, github GitHub) *Service {
	s := &Service{config: config, items: items, temporal: temporal, head: head, panelGitHub: github}
	if store != nil {
		s.store = store
		github.reserveAnonymous = store.reserveAnonymousRequest
	}
	s.github = github
	return s
}
func (s *Service) Observing() bool     { return s != nil && s.config.Observe }
func (s *Service) RecordsStarts() bool { return s != nil && s.store != nil }
func (s *Service) RecordStart(ctx context.Context, workflow, run, principal string, at time.Time) error {
	return s.store.RecordStart(ctx, workflow, run, principal, at)
}

func (s *Service) Run(ctx context.Context) {
	if !s.Observing() {
		return
	}
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		sweep, cancel := context.WithTimeout(ctx, 50*time.Second)
		err := s.sweep(sweep)
		cancel()
		s.plannerFailed.Store(err != nil)
		if err != nil && ctx.Err() == nil {
			slog.Warn("proposal review planner could not complete a sweep", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Service) sweep(ctx context.Context) error {
	if !s.Observing() {
		return nil
	}
	if s.items == nil || s.store == nil || s.temporal == nil || s.head == nil {
		return errors.New("proposal review dependencies unavailable")
	}
	grants, err := s.items.ActionApprovals(ctx, workitems.ActionApprovalFilter{State: workitems.ApprovalPending, ActionKind: actionKind, Limit: workitems.MaxApprovalList})
	if err != nil || len(grants) >= workitems.MaxApprovalList {
		return errors.New("incomplete proposal approval listing")
	}
	// The work-items store lists newest first, so a newer grant wins before
	// an older grant for the same execution can be staged.
	var result error
	for i := range grants {
		grant := &grants[i]
		if ctx.Err() != nil {
			return ctx.Err()
		}
		needed, err := s.store.needsCheck(ctx, grant.ID)
		if err != nil {
			result = err
			continue
		}
		if !needed {
			continue
		}
		// This preflight avoids Temporal work when no GitHub read can proceed.
		// Each anonymous request still reserves capacity atomically.
		available, err := s.store.anonymousBudgetAvailable(ctx)
		if err != nil {
			return err
		}
		if !available {
			return result
		}
		checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		c, reason := s.evaluate(checkCtx, *grant)
		cancel()
		if reason == anonymousBudgetReason {
			// No grant was adjudicated. Leave it eligible for the next budget window.
			return result
		}
		if reason != "" {
			err = s.store.saveCheck(ctx, grant.ID, Check{Reason: reason})
		} else {
			err = s.store.enqueue(ctx, c)
		}
		if err != nil {
			result = err
		}
	}
	return result
}

func (s *Service) currentRun(ctx context.Context, grant workitems.ActionApprovalRequest) (workflow, run, reason string) {
	if grant.ActionKind != actionKind || grant.State != workitems.ApprovalPending || !digestPattern.MatchString(grant.ArtifactHash) {
		return "", "", "not_required"
	}
	execution, err := s.items.ExecutionByID(ctx, grant.ExecutionID)
	if err != nil || execution == nil {
		return "", "", "read_failed:execution"
	}
	if execution.Engine != "temporal" || execution.EndedAt != nil {
		return "", "", "execution_not_open"
	}
	workflow, run, pinned := strings.Cut(execution.EngineRef, "#run_")
	if !pinned || run == "" || strings.Contains(run, "#") || issuePath(workflow) == "" {
		return "", "", "initiator_unknown"
	}
	latest, err := s.temporal.DescribeDevLoopExecution(ctx, workflow)
	if err != nil || latest == nil || latest.RunID == "" || latest.Status == "" {
		return "", "", "read_failed:temporal"
	}
	if latest.RunID != run || latest.Status != "Running" {
		return "", "", "execution_not_open"
	}
	open, err := s.items.OpenExecutionsOfEngineRun(ctx, "temporal", workflow)
	if err != nil {
		return "", "", "read_failed:execution"
	}
	if len(open) > 1 {
		return "", "", "execution_ambiguous"
	}
	if len(open) != 1 || open[0].ID != grant.ExecutionID {
		return "", "", "execution_not_open"
	}
	newest, err := s.items.ActionApprovals(ctx, workitems.ActionApprovalFilter{ExecutionID: grant.ExecutionID, ActionKind: actionKind, Limit: 1})
	if err != nil || len(newest) != 1 {
		return "", "", "read_failed:grants"
	}
	if newest[0].ID != grant.ID || newest[0].State != workitems.ApprovalPending {
		return "", "", "grant_not_current"
	}
	return workflow, run, ""
}

func issuePath(workflow string) string {
	match := workflowPattern.FindStringSubmatch(workflow)
	if len(match) != 3 || !validService(match[1]) {
		return ""
	}
	return "/repos/mctlhq/" + match[1] + "/issues/" + match[2]
}

func (s *Service) evaluate(ctx context.Context, grant workitems.ActionApprovalRequest) (candidate, string) {
	var c candidate
	if workitems.IsSourceTarget(grant.Target) {
		return c, "private_source"
	}
	workflow, run, reason := s.currentRun(ctx, grant)
	if reason != "" {
		return c, reason
	}
	path := issuePath(workflow)
	issue, err := s.github.Issue(ctx, path)
	switch {
	case errors.Is(err, errAnonymousBudget):
		return c, anonymousBudgetReason
	case errors.Is(err, errIssueUnavailable):
		return c, "issue_not_publicly_readable"
	case errors.Is(err, errEvidenceTooLarge):
		return c, "evidence_too_large"
	case err != nil:
		return c, "read_failed:issue"
	}
	repo, _, _ := strings.Cut(strings.TrimPrefix(path, "/repos/"), "/issues/")
	listed := s.config.Repos[repo]
	var hasLabel bool
	if !listed && s.config.Label != "" {
		hasLabel, err = s.github.HasLabel(ctx, path, s.config.Label)
		if errors.Is(err, errAnonymousBudget) {
			return c, anonymousBudgetReason
		}
		if err != nil {
			return c, "read_failed:labels"
		}
	}
	if !listed && !hasLabel {
		marked, err := s.store.marked(ctx, path)
		if err != nil {
			return c, "read_failed:mark"
		}
		if marked {
			return c, "mark_without_match"
		}
		return c, "not_required"
	}
	if err := s.store.matched(ctx, path); err != nil {
		return c, "read_failed:mark"
	}
	if !listed {
		actor, err := s.github.LabelActor(ctx, path, s.config.Label)
		if errors.Is(err, errAnonymousBudget) {
			return c, anonymousBudgetReason
		}
		if err != nil || actor == 0 {
			return c, "read_failed:label_events"
		}
		if !s.config.GitHubIDs[actor] {
			return c, "label_actor_not_owner"
		}
	}
	if !s.config.GitHubIDs[issue.Author] {
		return c, "initiator_not_owner"
	}
	starter, err := s.store.initiator(ctx, workflow, run)
	if err != nil {
		return c, "read_failed:initiator"
	}
	if starter == "" {
		return c, "initiator_unknown"
	}
	if !s.config.Principals[starter] {
		return c, "initiator_not_owner"
	}
	commit, err := s.head.Head(ctx)
	if err != nil || !fullSHA.MatchString(commit) {
		return c, "read_failed:gitops_head"
	}
	files, err := s.github.proposal(ctx, grant.Target, commit)
	if errors.Is(err, errAnonymousBudget) {
		return c, anonymousBudgetReason
	}
	if errors.Is(err, errEvidenceTooLarge) {
		return c, "evidence_too_large"
	}
	if err != nil {
		return c, "read_failed:proposal"
	}
	source, err := sourceIssue(files[statusFile])
	if err != nil {
		return c, "read_failed:proposal_source"
	}
	if source != path {
		return c, "source_mismatch"
	}
	digest := contentDigest(files)
	if digest != grant.ArtifactHash {
		return c, "proposal_digest_mismatch"
	}
	evidence, hash, err := encodeEvidence(files, &issue.Evidence)
	if errors.Is(err, errEvidenceTooLarge) {
		return c, "evidence_too_large"
	}
	if err != nil {
		return c, "read_failed:evidence"
	}
	checkedWorkflow, checkedRun, reason := s.currentRun(ctx, grant)
	if reason != "" {
		return c, reason
	}
	if checkedWorkflow != workflow || checkedRun != run {
		return c, "execution_not_open"
	}
	return candidate{Approval: grant.ID, Execution: grant.ExecutionID, Workflow: workflow, Target: grant.Target,
		Commit: commit, Digest: digest, IssueHash: hash, Evidence: evidence, GrantAt: grant.CreatedAt}, ""
}
