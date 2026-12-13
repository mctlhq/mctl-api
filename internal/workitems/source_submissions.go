package workitems

import (
	"context"
	"regexp"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SourceLaunch comes from the trusted launcher before it calls Argo.
// FirstRun pins Temporal's chain across investigation and implementation.
type SourceLaunch struct {
	Spec                                           SourceSpec
	Binding, Execution, Scope, Namespace, FirstRun string
	WorkflowType, TaskQueue, CurrentRun            string
}

type SourceSubmission struct {
	Workflow string
	Create   bool
}

// DispatchSourceSubmission runs create at most once. Callers must disable
// automatic retries and use the exact reserved name. Only a read-only lookup
// of that name is safe after a failure or a previous attempt.
func (s *Store) DispatchSourceSubmission(ctx context.Context, launch SourceLaunch, create func(string) error) (string, error) {
	if create == nil {
		return "", ErrSourceForbidden
	}
	claim, err := s.ReserveSourceSubmission(ctx, launch)
	if err != nil {
		return "", err
	}
	if !claim.Create {
		return claim.Workflow, ErrSourceExists
	}
	if ctx.Err() != nil || checkSourcePolicy(ctx) != nil {
		return "", ErrSourceForbidden
	}
	if create(claim.Workflow) != nil {
		return claim.Workflow, ErrSourceUnknown
	}
	return claim.Workflow, nil
}

var privateWorkflowName = regexp.MustCompile(`^mctl-agents-private-(investigate|implement)-[a-f0-9]{8}$`)

// ReserveSourceSubmission consumes permission to submit before any network
// call. Only the transaction that inserted the row may create a Workflow.
// On an uncertain commit or lost response, repeat the lookup and reconcile
// by name. An absent Argo object never permits another create.
func (s *Store) ReserveSourceSubmission(ctx context.Context, launch SourceLaunch) (SourceSubmission, error) {
	var out SourceSubmission
	first := launch.FirstRun
	if !validRun(launch.CurrentRun) || !validRunLabel(launch.WorkflowType) || !validRunLabel(launch.TaskQueue) ||
		!validRun(first) || !grantPolicy(ctx) ||
		!launch.Spec.Valid() || !bindingKey.MatchString(launch.Binding) || launch.Execution == "" || !validRunLabel(launch.Namespace) ||
		(launch.Scope != "investigate" && launch.Scope != "implement") {
		return out, ErrSourceForbidden
	}
	err := s.withTx(ctx, "source-job:"+launch.Execution, func(tx pgx.Tx) error {
		var live bool
		err := tx.QueryRow(ctx, `SELECT true FROM work_item_executions e JOIN work_items w ON e.work_item_id=w.id
 WHERE e.id=$1 AND e.work_item_id=$2 `+sourceLiveExecutionSQL+` FOR SHARE OF e,w`, launch.Execution, launch.Spec.Item, launch.Spec.Tenant, launch.Spec.workflow()).Scan(&live)
		if err != nil {
			return sourceAccessError(err)
		}
		b, err := lockedSource(ctx, tx, launch.Binding)
		if err != nil {
			return err
		}
		if b.SourceSpec != launch.Spec {
			return ErrSourceForbidden
		}
		if err := checkSourceHistory(ctx, tx, b); err != nil {
			return err
		}
		if launch.Scope == "implement" {
			head, readErr := readVersion(ctx, tx, b.ID, 0)
			if readErr != nil || head.Status != "accepted" || head.Execution != launch.Execution {
				return ErrSourceForbidden
			}
		}
		// Never bootstrap a second attempt from an orphaned job or a previous proposal.
		name := "mctl-agents-private-" + launch.Scope + "-" + uuid.NewString()[:8]
		tag, err := tx.Exec(ctx, `INSERT INTO source_submissions(execution_id,scope,binding_id,temporal_namespace,first_run,workflow)
 SELECT $1,$2,$3,$4,$5,$6
 WHERE NOT EXISTS (SELECT 1 FROM source_jobs WHERE execution_id=$1 AND scope=$2)
 AND NOT EXISTS (SELECT 1 FROM source_job_tokens WHERE execution_id=$1 AND scope=$2)
 AND (($2='investigate' AND NOT EXISTS (SELECT 1 FROM source_proposals WHERE execution_id=$1))
 OR ($2='implement' AND EXISTS (SELECT 1 FROM source_submissions WHERE execution_id=$1 AND scope='investigate'
 AND binding_id=$3 AND temporal_namespace=$4 AND first_run=$5)))
 ON CONFLICT (execution_id,scope) DO NOTHING`, launch.Execution, launch.Scope, b.ID, launch.Namespace, first, name)
		if err != nil {
			return ErrSourceUnknown
		}
		out.Create = tag.RowsAffected() == 1
		err = tx.QueryRow(ctx, `SELECT workflow FROM source_submissions WHERE execution_id=$1 AND scope=$2
 AND binding_id=$3 AND temporal_namespace=$4 AND first_run=$5`, launch.Execution, launch.Scope, b.ID, launch.Namespace, first).Scan(&out.Workflow)
		if err != nil {
			return sourceAccessError(err)
		}
		if out.Create && launch.Scope == "investigate" {
			if launch.CurrentRun != launch.FirstRun {
				return ErrSourceForbidden
			}
			if _, err := tx.Exec(ctx, `INSERT INTO source_run_grants(execution_id,revision,run_id,workflow_type,task_queue)
         VALUES ($1,1,$2,$3,$4)`, launch.Execution, first, launch.WorkflowType, launch.TaskQueue); err != nil {
				return ErrSourceUnknown
			}
		}
		active, err := currentSourceGrant(ctx, tx, launch.Execution)
		if err != nil {
			return err
		}
		if !active.matches(launch) {
			return ErrSourceForbidden
		}
		return nil
	})
	if err != nil {
		return SourceSubmission{}, sourceError(err)
	}
	return out, nil
}

const sourceLiveExecutionSQL = ` AND w.tenant=$3 AND w.state IN ('active','waiting') AND e.engine='temporal'
 AND (e.engine_ref=$4 OR left(e.engine_ref,length($4)+1)=$4||'#')
 AND e.attempt=(SELECT count(*) FROM work_item_executions prior WHERE prior.work_item_id=e.work_item_id AND prior.attempt<=e.attempt)
 AND NOT EXISTS (SELECT 1 FROM work_item_executions earlier
   WHERE earlier.work_item_id=e.work_item_id AND earlier.engine=e.engine AND earlier.attempt<e.attempt
   AND (earlier.engine_ref=$4 OR left(earlier.engine_ref,length($4)+1)=$4||'#'))
 AND e.phase IN ` + openPhasesSQL
