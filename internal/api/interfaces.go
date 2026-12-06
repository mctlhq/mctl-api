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

package api

import (
	"context"
	"time"

	"github.com/mctlhq/mctl-api/internal/argoarchive"
	"github.com/mctlhq/mctl-api/internal/argocd"
	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/collab"
	"github.com/mctlhq/mctl-api/internal/deployplan"
	"github.com/mctlhq/mctl-api/internal/erpactsites"
	"github.com/mctlhq/mctl-api/internal/gitops"
	"github.com/mctlhq/mctl-api/internal/k8s"
	"github.com/mctlhq/mctl-api/internal/loki"
	"github.com/mctlhq/mctl-api/internal/operations"
	"github.com/mctlhq/mctl-api/internal/temporalclient"
)

// QuotaReader fetches live Kubernetes ResourceQuota usage for a namespace.
type QuotaReader interface {
	GetNamespaceUsage(ctx context.Context, namespace string) (used, hard map[string]string, err error)
}

// PreviewLister lists preview Helm releases in a team's preview namespace.
type PreviewLister interface {
	ListPreviewReleases(ctx context.Context, team, service string) ([]k8s.PreviewRelease, error)
}

// WorkloadReader reads pod state and events from a tenant namespace.
type WorkloadReader interface {
	ListServicePods(ctx context.Context, namespace, workload string) ([]k8s.PodState, error)
	ListEvents(ctx context.Context, namespace string, q k8s.EventQuery) ([]k8s.Event, bool, error)
}

// GitReader is the subset of gitops.Reader used by API handlers.
type GitReader interface {
	ListTenants() ([]gitops.Tenant, error)
	GetTenant(name string) (*gitops.Tenant, error)
	TenantExists(name string) (bool, error)
	// TenantNames lists every tenant name in the checkout; any read failure
	// is an error, never a shorter list.
	TenantNames() ([]string, error)
	// ServiceExists reports whether services/<team>/<component> is a
	// service in the checkout. Only a missing path is (false, nil); a read
	// that failed is an error.
	ServiceExists(team, component string) (bool, error)
	// MemberRoles returns the members[].role values under which login is a
	// member of namespace, as written, one list per members list naming the
	// login. Empty with a nil error is "read, and not a member"; anything it
	// could not read is an error (mctl-api#478).
	MemberRoles(namespace, login string) ([][]string, error)
	// NamespaceProfile returns tenant.profile of the tenant covering
	// namespace: its own name or one of its {tenant}-{team} namespaces. owned=false with a nil
	// error is "read, and no tenant owns it"; anything it could not read,
	// or a profile it does not know, is an error (mctl-api#1031).
	NamespaceProfile(namespace string) (profile string, owned bool, err error)
	ListServices(teamFilter string) ([]gitops.Service, error)
	GetService(team, app string) (*gitops.Service, error)
	ListPlatformSkills() ([]gitops.PlatformSkill, error)
	GetPlatformSkill(name string) (*gitops.PlatformSkill, string, error)
	ListPlatformTenantBindings() ([]gitops.PlatformSkillBinding, error)
	ListPlatformRoleBindings() ([]gitops.PlatformSkillBinding, error)
	GetPlatformPolicy() (*gitops.PlatformSkillPolicy, error)
	ListHumanInputRequests() ([]gitops.HumanInputRequestFile, error)
	ImageNamePolicy() (*gitops.ImageNamePolicy, error)
	// ReadAgentPlatformSnapshot reads the agent-platform profiles, policy,
	// release intents and platform skills as one checkout. The error is the
	// checkout being unavailable; per-source failures are in the snapshot.
	ReadAgentPlatformSnapshot() (*gitops.AgentPlatformSnapshot, error)
}

// ArgoStatusClient is the subset of argocd.Client used by API handlers.
type ArgoStatusClient interface {
	GetAppStatus(name string) (*argocd.AppStatus, error)
	GetProjectAppStatus(project, name string) (*argocd.AppStatus, error)
	ListApps(project string) ([]argocd.AppStatus, error)
	ListWorkloads() ([]argocd.Workload, error)
}

// ArgoSyncWindowsReader reads Argo CD sync windows. It is asserted on
// Options.ArgoCD rather than added to ArgoStatusClient, so the many test
// doubles of that interface keep compiling and a client without it answers
// 503 instead of a silent empty list.
type ArgoSyncWindowsReader interface {
	GetProjectSyncWindows(project string) (*argocd.ProjectSyncWindows, error)
	GetAppSyncWindows(project, app string) (*argocd.AppSyncWindows, error)
}

// ErpactDeployer is the subset of erpactsites.Client the erpact site
// handlers use (mctl-api#486). A stopgap for tenant `erpact` only — see
// internal/erpactsites's package comment.
type ErpactDeployer interface {
	ListSites(ctx context.Context) ([]erpactsites.Site, error)
	CreateSite(ctx context.Context, name string) (host string, err error)
}

// WorkflowExecutor is the subset of operations.Executor used by API handlers.
type WorkflowExecutor interface {
	Submit(ctx context.Context, op operations.Operation, params map[string]string, userID string, namespace string) (*operations.SubmitResult, error)
	GetWorkflowStatus(ctx context.Context, namespace, name string) (map[string]interface{}, error)
	// ListCronAgentRuns returns Workflow objects spawned by a
	// CronWorkflow (label workflows.argoproj.io/cron-workflow=...).
	// Used by ListAgentRuns to surface cron-driven runs alongside
	// operator-initiated audit-log entries — without this the MCP
	// tool mctl_list_recent_agent_runs is blind to scheduled cron
	// firings (see ~/.claude/plans/mctl-agents-daily-cron-visibility.md).
	ListCronAgentRuns(ctx context.Context, namespace, cronNamePrefix string, since time.Time) ([]map[string]interface{}, error)
}

// DevLoopClient is the subset of temporalclient.Client used by the dev-loop
// handlers. An interface rather than the concrete type so tests can inject a
// fake and exercise the auth branch in requireTemporalAdmin — with the
// concrete *temporalclient.Client, a real Temporal frontend (or a heavier
// SDK mock) would otherwise be needed just to get past the nil-client check.
type DevLoopClient interface {
	StartDevLoopWorkflow(ctx context.Context, issueURL string) (workflowID, runID string, err error)
	// RestartAbandonedDevLoopWorkflow and DevLoopEnded let startDevLoop give
	// an abandoned DevLoop a new run on the same workflow id, and nothing
	// else that closed (mctl-api#640).
	RestartAbandonedDevLoopWorkflow(ctx context.Context, issueURL string) (workflowID, runID string, err error)
	DevLoopEnded(ctx context.Context, workflowID, runID string) (temporalclient.DevLoopRunEnd, error)
	SignalApprove(ctx context.Context, workflowID string, payload map[string]string) error
	SignalAbandon(ctx context.Context, workflowID, runID string, payload map[string]string) error
	DescribeDevLoop(ctx context.Context, workflowID string) (status string, err error)
	// DescribeDevLoopExecution is DescribeDevLoop's richer sibling: it also
	// returns the existing execution's run id, which startDevLoop
	// (handlers_dev_loop.go) uses to report an already-running or
	// already-closed DevLoop instead of stamping a fresh "started" message
	// on it (issue #287).
	DescribeDevLoopExecution(ctx context.Context, workflowID string) (*temporalclient.DevLoopExecution, error)
	// DescribeDevLoopRun describes one run (runID "" = latest); a missing run
	// is temporalclient.ErrRunNotFound.
	DescribeDevLoopRun(ctx context.Context, workflowID, runID string) (*temporalclient.DevLoopExecution, error)
	QueryShepherdInLoop(ctx context.Context, workflowID string) (bool, error)
	QueryHumanInputState(ctx context.Context, workflowID, runID string) (*temporalclient.HumanInputState, error)
	SignalHumanInputResponse(ctx context.Context, workflowID, runID string, response map[string]any) error
}

// WorkflowDispatcher starts a GitHub Actions workflow_dispatch run. An
// interface rather than the concrete *ghactions.Dispatcher for the same
// reason DevLoopClient is one: the handler's auth and not-configured branches
// have to be testable without a network, and a fake is the only way to assert
// what would have been dispatched.
type WorkflowDispatcher interface {
	Dispatch(ctx context.Context, owner, repo, workflowFile, ref string, inputs map[string]string) error
}

// AuditLog is the interface for recording and querying audit events.
// Implemented by audit.Logger (in-memory) and audit.PostgresLogger (persistent).
type AuditLog = audit.Log

// LogQuerier fetches log lines from Loki for a given namespace/app.
type LogQuerier interface {
	QueryRange(ctx context.Context, namespace, app string, lines int, since time.Duration) ([]loki.LogLine, error)
}

// WorkflowLogArchive reads Argo Workflow step logs from the object store
// Argo archives them to. This is a separate source from LogQuerier on
// purpose: Loki only ingests long-lived service pods matching the tenant
// naming convention, so it structurally cannot serve an Argo step pod.
type WorkflowLogArchive interface {
	ListSteps(ctx context.Context, workflow string) ([]argoarchive.StepLog, error)
	GetStep(ctx context.Context, key string, tailLines int) (string, error)
}

// VaultReader exposes the subset of Vault reads mctl-api needs (the ERPact
// deployer token; see cmd/api/main.go).
type VaultReader interface {
	ReadKV(ctx context.Context, path string) (map[string]string, error)
}

// DeployPlanStore stores immutable deploy plans (internal/deployplan). There
// is no update method on purpose.
type DeployPlanStore interface {
	Insert(ctx context.Context, p *deployplan.Plan) (stored *deployplan.Plan, replayed bool, err error)
	Get(ctx context.Context, id string) (*deployplan.Plan, error)
}

// DeployRecordStore keeps deployment records (internal/deployplan). Only
// the server writes them: the planned and granted fields never change, the
// status moves once out of submitting, and observed fields are written once.
type DeployRecordStore interface {
	InsertRecord(ctx context.Context, r *deployplan.Record) (*deployplan.Record, error)
	SetRecordSubmission(ctx context.Context, id, status, workflow string) (*deployplan.Record, error)
	GetRecord(ctx context.Context, id string) (*deployplan.Record, error)
	RecordForPlan(ctx context.Context, planID string) (*deployplan.Record, error)
}

// DeployPlanGitops reads a service's values, source-repo annotation and the
// checkout revision as one consistent read (gitops.Reader.ServiceValuesAt).
// It fails closed: only a documented absence is exists=false.
type DeployPlanGitops interface {
	ServiceValuesAt(team, component string) (data []byte, sourceRepo string, exists bool, rev string, err error)
	// BaseServiceChartValuesAt reads the chart defaults at rev, the
	// revision ServiceValuesAt reported; any other revision is an error.
	BaseServiceChartValuesAt(rev string) ([]byte, error)
}

// CollabStore is the part of the M1a collaboration store the REST handlers
// call (mctl-api#1237). ConfirmInvitation, AcceptInvitation and ConfirmGrant
// belong to the decide pages and are deliberately absent: no REST route can
// confirm or accept.
type CollabStore interface {
	CreateProject(ctx context.Context, owner, tenant, title string) (collab.Project, error)
	RenameProject(ctx context.Context, id, actor, title string) (collab.Project, error)
	ArchiveProject(ctx context.Context, id, actor string) (collab.Project, error)
	ListProjectsFor(ctx context.Context, principal string) ([]collab.Project, error)
	GetProjectFor(ctx context.Context, id, principal string) (collab.Project, error)
	RequestInvitation(ctx context.Context, projectID, inviter, recipient string, expiresAt time.Time, key string) (collab.Invitation, error)
	DeclineInvitation(ctx context.Context, id, signer string) (collab.Invitation, error)
	RevokeInvitation(ctx context.Context, id, actor string) (collab.Invitation, int64, error)
	ListInvitationsFor(ctx context.Context, principal string) ([]collab.Invitation, error)
	RemoveMember(ctx context.Context, projectID, member, actor string) (int64, error)
	RequestGrant(ctx context.Context, projectID, actor, grantee, operation string, expiresAt time.Time, key string) (collab.Grant, error)
	RevokeGrant(ctx context.Context, id, actor string, adminBreakGlass bool) (collab.Grant, int64, error)
	ListGrantsFor(ctx context.Context, principal string) ([]collab.Grant, error)
	Access(ctx context.Context, projectID, callerPrincipal, operation string, now time.Time) (collab.Decision, error)
}

var _ CollabStore = (*collab.Store)(nil)
