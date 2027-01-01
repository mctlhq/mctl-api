package api

import (
	"net/http"
	"slices"

	"github.com/mctlhq/mctl-api/internal/k8s"
	"github.com/mctlhq/mctl-api/internal/workitems"
)

const (
	PrivateRunNamespace        = "argo-workflows"
	PrivateRunAccount          = "mctl-agents-private-runner"
	PrivateInvestigateTemplate = "mctl-agents-private-investigate"
	PrivateImplementTemplate   = "mctl-agents-private-implement"
)

func privateExchangeJob(b *k8s.AgentRunBinding) (workitems.SourceJob, bool) {
	job := workitems.SourceJob{Execution: b.ExecutionID, Scope: b.Scope, Workflow: b.Workflow, WorkflowUID: b.WorkflowUID, PodUID: b.PodUID}
	allowed := b.Template == PrivateInvestigateTemplate && b.Agent == "issue-investigator" && b.Scope == "investigate" ||
		b.Template == PrivateImplementTemplate && b.Agent == "implementer" && b.Scope == "implement"
	return job, allowed && job.Valid() && b.Namespace == PrivateRunNamespace && b.ServiceAccount == PrivateRunAccount && b.GrantTarget == ""
}

func (h *Handlers) mintPrivateJob(r *http.Request, in workitems.MintAgentRunTokenInput, job workitems.SourceJob) (*workitems.AgentRunToken, string, error) {
	spec, ok := h.sourceJobSpec(job)
	if !ok {
		return nil, "", workitems.ErrSourceForbidden
	}
	ctx := workitems.WithSourceRecheck(r.Context(), func() bool {
		current, exists := h.sourceJobSpec(job)
		return exists && current == spec
	})
	return h.opts.WorkItems.MintSourceRunToken(ctx, in, spec, job)
}

func (h *Handlers) sourceJobSpec(job workitems.SourceJob) (workitems.SourceSpec, bool) {
	p, err := loadSourcePolicy(h.opts.SourcePolicyFile)
	if err == nil {
		for i := range p.Entries {
			e := &p.Entries[i]
			if slices.Contains(e.Jobs, job) {
				return e.Spec, true
			}
		}
	}
	return workitems.SourceSpec{}, false
}
