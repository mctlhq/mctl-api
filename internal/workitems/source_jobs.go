package workitems

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SourceJob identifies the verified Argo Workflow and its one authorized pod.
// These UIDs come from the cluster binder, never from the exchange body.
type SourceJob struct {
	Execution   string `yaml:"execution_id"`
	Scope       string `yaml:"scope"`
	Workflow    string `yaml:"workflow_name"`
	WorkflowUID string `yaml:"workflow_uid"`
	PodUID      string `yaml:"pod_uid"`
}

func (j SourceJob) Valid() bool {
	for _, value := range []string{j.WorkflowUID, j.PodUID} {
		id, err := uuid.Parse(value)
		if err != nil || id == uuid.Nil || id.String() != value {
			return false
		}
	}
	match := privateWorkflowName.FindStringSubmatch(j.Workflow)
	return len(match) == 2 && match[1] == j.Scope && j.WorkflowUID != j.PodUID && j.Execution != "" && (j.Scope == "investigate" || j.Scope == "implement")
}

// MintSourceRunToken reserves a private execution role and issues its token
// in one transaction. A replacement pod may not inherit the reservation.
// Access still requires a separate operator allowlist of the issued row ID.
func (s *Store) MintSourceRunToken(ctx context.Context, in MintAgentRunTokenInput, spec SourceSpec, job SourceJob) (*AgentRunToken, string, error) {
	if !job.Valid() || job.Execution != in.ExecutionID || job.Scope != in.Scope || in.WithoutExecution || in.GrantID != "" || !spec.Valid() || checkSourcePolicy(ctx) != nil {
		return nil, "", ErrSourceForbidden
	}
	var row *AgentRunToken
	var secret string
	run := ProposalRun{Execution: job.Execution, Item: spec.Item, Scope: job.Scope, Spec: spec}
	err := s.withFinalCheck(ctx, "source-job:"+job.Execution, func(tx pgx.Tx) error {
		return s.checkSourceDeadline(ctx, tx, run.Token)
	}, func(tx pgx.Tx) error {
		grant, err := currentSourceGrant(ctx, tx, job.Execution)
		if err != nil {
			return err
		}
		var reserved bool
		err = tx.QueryRow(ctx, `SELECT true FROM source_submissions r JOIN source_bindings b ON b.id=r.binding_id
 WHERE r.execution_id=$1 AND r.scope=$2 AND r.workflow=$3 AND b.item_id=$4
 AND r.binding_id=$5 AND r.temporal_namespace=$6 AND r.first_run=$7 AND (r.scope='investigate' OR r.reserved_run=$8)`,
			job.Execution, job.Scope, job.Workflow, spec.Item, grant.binding, grant.Route.Namespace, grant.FirstRun, grant.Run).Scan(&reserved)
		if err != nil {
			return sourceAccessError(err)
		}
		row, secret, err = s.mintAgentRunToken(ctx, tx, in)
		if err != nil || row.WorkItemID != spec.Item {
			return ErrSourceForbidden
		}
		run.Token = row.ID
		admission, err := tx.Exec(ctx, `INSERT INTO source_jobs(execution_id,scope,item_id,workflow_uid,pod_uid) SELECT $1,$2,$3,$4,$5
 WHERE NOT EXISTS (SELECT 1 FROM source_job_tokens WHERE execution_id=$1 AND scope=$2)
 AND ($2 <> 'investigate' OR NOT EXISTS (SELECT 1 FROM source_proposals WHERE execution_id=$1))
 ON CONFLICT DO NOTHING`, job.Execution, job.Scope, spec.Item, job.WorkflowUID, job.PodUID)
		if err != nil {
			return ErrSourceUnknown
		}
		if admission.RowsAffected() == 1 && job.Scope == "investigate" && grant.Run != grant.FirstRun {
			// Only an already admitted pod can rotate across a continuation.
			return ErrSourceForbidden
		}
		if admission.RowsAffected() == 0 {
			// Rotation cannot repair a partially restored admission.
			if err := checkSourceJobHistory(ctx, tx, spec, job); err != nil {
				return err
			}
		}
		tag, err := tx.Exec(ctx, `INSERT INTO source_job_tokens(token_id,execution_id,scope,item_id,workflow_uid,pod_uid)
 SELECT $1,execution_id,scope,item_id,workflow_uid,pod_uid FROM source_jobs
 WHERE execution_id=$2 AND scope=$3 AND item_id=$4 AND workflow_uid=$5 AND pod_uid=$6`, row.ID, job.Execution, job.Scope, spec.Item, job.WorkflowUID, job.PodUID)
		if err != nil {
			return ErrSourceUnknown
		}
		if tag.RowsAffected() != 1 {
			return ErrSourceForbidden
		}
		if _, err = tx.Exec(ctx, `INSERT INTO source_token_grants(token_id,execution_id,run_id) VALUES($1,$2,$3)`, row.ID, job.Execution, grant.Run); err != nil {
			return ErrSourceUnknown
		}
		binding, err := s.runSource(ctx, tx, run, "", false, true)
		if err != nil {
			return err
		}
		if job.Scope == "implement" {
			head, readErr := readVersion(ctx, tx, binding.ID, 0)
			if readErr != nil || head.Status != "accepted" || head.Execution != job.Execution {
				return ErrSourceForbidden
			}
		}
		return nil
	})
	if err != nil {
		return nil, "", sourceError(err)
	}
	return row, secret, nil
}

// Each admission includes at least one durable token link. Check every
// rotation against its original run. Bearer rows may already be purged and
// a valid successor may still be waiting for its first token.
func checkSourceJobHistory(ctx context.Context, tx pgx.Tx, spec SourceSpec, job SourceJob) error {
	var ok bool
	err := tx.QueryRow(ctx, `SELECT coalesce(bool_and(r.run_id IS NOT NULL AND (j.scope='investigate' OR r.run_id=sub.reserved_run)),false)
 FROM source_jobs j JOIN source_submissions sub USING(execution_id,scope)
 JOIN source_job_tokens t USING(execution_id,scope,item_id,workflow_uid,pod_uid)
 LEFT JOIN source_token_grants g ON g.token_id=t.token_id AND g.execution_id=t.execution_id
 LEFT JOIN source_run_grants r ON r.execution_id=g.execution_id AND r.run_id=g.run_id
 WHERE j.execution_id=$1 AND j.scope=$2 AND j.item_id=$3 AND sub.workflow=$4 AND j.workflow_uid=$5 AND j.pod_uid=$6`,
		job.Execution, job.Scope, spec.Item, job.Workflow, job.WorkflowUID, job.PodUID).Scan(&ok)
	if err != nil {
		return sourceAccessError(err)
	}
	if !ok {
		return ErrSourceForbidden
	}
	return nil
}

// SourceJobForToken is only used for operator policy matching. It grants
// nothing. The source transaction separately locks and checks the live token.
func (s *Store) SourceJobForToken(ctx context.Context, token string) (SourceJob, error) {
	var job SourceJob
	err := s.pool.QueryRow(ctx, `SELECT execution_id, scope, workflow_uid::text, pod_uid::text, workflow FROM source_job_tokens JOIN source_submissions USING(execution_id,scope) WHERE token_id=$1`, token).Scan(&job.Execution, &job.Scope, &job.WorkflowUID, &job.PodUID, &job.Workflow)
	if err != nil {
		return SourceJob{}, sourceAccessError(err)
	}
	return job, nil
}
