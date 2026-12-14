package api

import (
	"context"
	"regexp"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/mctlhq/mctl-api/internal/operations"
	"github.com/mctlhq/mctl-api/internal/temporalclient"
	"github.com/mctlhq/mctl-api/internal/workitems"
)

// SourceLaunchPermit authorizes one operation on an operator-mounted entry.
// The source itself is inherited from that same entry.
type SourceLaunchPermit struct {
	Action       string `yaml:"action"`
	Binding      string `yaml:"binding_id"`
	Execution    string `yaml:"execution_id"`
	Scope        string `yaml:"scope"`
	Namespace    string `yaml:"namespace"`
	First        string `yaml:"first_run"`
	Current      string `yaml:"current_run"`
	WorkflowType string `yaml:"workflow_type"`
	Queue        string `yaml:"task_queue"`
	Next         string `yaml:"next_run,omitempty"`
}

// SourceCreate must issue exactly one create with transport retries disabled.
type SourceCreate func(context.Context, *unstructured.Unstructured) error

var privateRequestID = regexp.MustCompile(`^[a-f0-9]{8}$`)

func sourceWorkflow(name, template, execution string) (*unstructured.Unstructured, error) {
	id := strings.TrimPrefix(name, template+"-")
	if (template != PrivateInvestigateTemplate && template != PrivateImplementTemplate) ||
		!privateRequestID.MatchString(id) || operations.WorkflowNameFor(operations.Operation{WorkflowTemplate: template}, id) != name ||
		!strings.HasPrefix(execution, workitems.ExecutionIDPrefix) {
		return nil, workitems.ErrSourceForbidden
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "argoproj.io/v1alpha1", "kind": "Workflow",
		"metadata": map[string]any{"name": name, "namespace": "argo-workflows"},
		"spec": map[string]any{
			"workflowTemplateRef": map[string]any{"name": template, "clusterScope": true},
			"arguments":           map[string]any{"parameters": []any{map[string]any{"name": "execution_id", "value": execution}}},
		},
	}}, nil
}

type sourceRunVerifier interface {
	ConfirmSourceRun(context.Context, temporalclient.SourceRun) bool
}

// LaunchSource is an internal launcher entry point, never an HTTP handler.
// Only dispatch accepts a create callback. An advance cannot create a job.
func (h *Handlers) LaunchSource(ctx context.Context, client *temporalclient.Reconnecting, item string, expected SourceLaunchPermit, create SourceCreate) (string, error) {
	return h.launchSource(ctx, client, item, expected, create)
}

func (h *Handlers) launchSource(ctx context.Context, client sourceRunVerifier, item string, p SourceLaunchPermit, create SourceCreate) (string, error) {
	deny := workitems.ErrSourceForbidden
	if !h.opts.SourceSchemaRequired || h.opts.WorkItems == nil || client == nil || ctx.Err() != nil {
		return "", deny
	}
	policy, err := loadSourcePolicy(h.opts.SourcePolicyFile)
	entry, ok := policy.entry(item)
	if err != nil || !ok || entry.Permit == nil || *entry.Permit != p {
		return "", deny
	}
	launch := workitems.SourceLaunch{Spec: entry.Spec, Binding: p.Binding, Execution: p.Execution, Scope: p.Scope, Namespace: p.Namespace,
		FirstRun: p.First, CurrentRun: p.Current, WorkflowType: p.WorkflowType, TaskQueue: p.Queue}
	workflow, err := temporalclient.WorkflowIDForIssueURL(entry.Spec.IssueURL)
	if err != nil {
		return "", deny
	}
	run := temporalclient.SourceRun{Namespace: p.Namespace, Workflow: workflow, First: p.First, Current: p.Current, WorkflowType: p.WorkflowType, TaskQueue: p.Queue}
	template := PrivateInvestigateTemplate
	switch p.Action {
	case "dispatch":
		if create == nil || p.Next != "" || (p.Scope != "investigate" && p.Scope != "implement") {
			return "", deny
		}
		if p.Scope == "implement" {
			template = PrivateImplementTemplate
		} else if p.First != p.Current {
			return "", deny
		}
	case "advance":
		if create != nil || p.Scope != "investigate" || p.Next == "" || p.Current == "" {
			return "", deny
		}
		run.Previous, run.Current = p.Current, p.Next
	default:
		return "", deny
	}
	// A bare workflow or request ref cannot prove which run attached this
	// execution. Continue-As-New retains the original canonical execution.
	e, err := h.opts.WorkItems.ExecutionByID(ctx, p.Execution)
	if err != nil || e.WorkItemID != item || e.Engine != workitems.EngineTemporal || e.EngineRef != workflow+"#run_"+p.First {
		return "", deny
	}
	allowed := func() bool {
		current, err := loadSourcePolicy(h.opts.SourcePolicyFile)
		fresh, ok := current.entry(item)
		return err == nil && current.Operator == policy.Operator && ok && fresh.Spec == entry.Spec && fresh.Permit != nil && *fresh.Permit == p
	}
	// No Temporal network I/O while holding the execution lock.
	if !client.ConfirmSourceRun(ctx, run) || !allowed() {
		return "", deny
	}
	ctx = workitems.WithSourceRecheck(ctx, allowed)
	if p.Action == "advance" {
		return "", h.opts.WorkItems.AdvanceSourceRun(ctx, launch, p.Next)
	}
	return h.opts.WorkItems.DispatchSourceSubmission(ctx, launch, func(name string) error {
		// An uncertain result consumes the claim. Never send a second create.
		if !client.ConfirmSourceRun(ctx, run) || !allowed() || ctx.Err() != nil {
			return deny
		}
		wf, err := sourceWorkflow(name, template, p.Execution)
		if err != nil {
			return err
		}
		return create(ctx, wf)
	})
}
