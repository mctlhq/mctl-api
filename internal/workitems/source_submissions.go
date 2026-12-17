package workitems

import (
	"context"
	"errors"
	"regexp"
	"time"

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

func (l SourceLaunch) valid() bool {
	return validRun(l.CurrentRun) && validRunLabel(l.WorkflowType) && validRunLabel(l.TaskQueue) &&
		validRun(l.FirstRun) && l.Spec.Valid() && bindingKey.MatchString(l.Binding) &&
		l.Execution != "" && validRunLabel(l.Namespace) && (l.Scope == "investigate" || l.Scope == "implement")
}

// DispatchSourceSubmission calls confirm outside all locks. A previous
// reservation can be reconciled even after Temporal has closed the run.
// The adapter must honor the supplied deadline and disable all retries.
func (s *Store) DispatchSourceSubmission(ctx context.Context, launch SourceLaunch, confirm func() bool, create func(context.Context, string) error) (string, error) {
	if !launch.valid() || confirm == nil || create == nil || !grantPolicy(ctx) || ctx.Err() != nil {
		return "", ErrSourceForbidden
	}
	var prior string
	key := "source-job:" + launch.Execution
	err := s.withTx(ctx, key, func(tx pgx.Tx) error {
		var err error
		prior, err = sourceSubmissionName(ctx, tx, launch, true)
		return err
	})
	if err != nil {
		return "", sourceError(err)
	}
	if prior != "" {
		return prior, ErrSourceExists
	}
	if !confirm() {
		return "", ErrSourceForbidden
	}
	claim, err := s.ReserveSourceSubmission(ctx, launch)
	if err != nil {
		return "", err
	}
	if !claim.Create {
		return claim.Workflow, ErrSourceExists
	}
	if ctx.Err() != nil || !confirm() {
		return claim.Workflow, ErrSourceUnknown
	}
	// The reservation was committed separately. Serialize the bounded
	// create with both grant and binding revocation, even on lost replies.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err = s.withTx(ctx, key, func(tx pgx.Tx) error {
		name, err := sourceSubmissionName(ctx, tx, launch, false)
		if err != nil || name != claim.Workflow {
			return ErrSourceForbidden
		}
		if err := checkLaunchExecution(ctx, tx, launch); err != nil {
			return err
		}
		if !grantPolicy(ctx) || ctx.Err() != nil || create(ctx, name) != nil {
			return ErrSourceUnknown
		}
		return nil
	})
	if err != nil {
		return claim.Workflow, ErrSourceUnknown
	}
	return claim.Workflow, nil
}

// Return an empty name only for an absent claim. A wrong binding, grant,
// namespace or run must never authorize a second dispatch.
func sourceSubmissionName(ctx context.Context, tx pgx.Tx, l SourceLaunch, replay bool) (string, error) {
	var name, binding, namespace, first, reserved string
	err := tx.QueryRow(ctx, `SELECT workflow,binding_id,temporal_namespace,first_run::text,reserved_run::text
 FROM source_submissions WHERE execution_id=$1 AND scope=$2`, l.Execution, l.Scope).Scan(&name, &binding, &namespace, &first, &reserved)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", ErrSourceUnknown
	}
	match := privateWorkflowName.FindStringSubmatch(name)
	if len(match) != 2 || match[1] != l.Scope || binding != l.Binding || namespace != l.Namespace || first != l.FirstRun {
		return "", ErrSourceForbidden
	}
	if l.Scope == "implement" && reserved != l.CurrentRun {
		return "", ErrSourceForbidden
	}
	b, err := lockedSource(ctx, tx, binding)
	if err != nil || b.SourceSpec != l.Spec {
		return "", ErrSourceForbidden
	}
	g, err := currentSourceGrant(ctx, tx, l.Execution)
	// Investigation is always reserved on the first run. Its original
	// permit can recover only the name after a verified Continue-As-New.
	if replay && l.Scope == "investigate" && l.CurrentRun == l.FirstRun {
		l.CurrentRun = g.Run
	}
	if err != nil || !g.matches(l) {
		return "", ErrSourceForbidden
	}
	return name, nil
}

func checkLaunchExecution(ctx context.Context, tx pgx.Tx, l SourceLaunch) error {
	b, err := lockedSource(ctx, tx, l.Binding)
	if err != nil {
		return err
	}
	if b.SourceSpec != l.Spec {
		return ErrSourceForbidden
	}
	if err := checkGrantExecution(ctx, tx, b, l.Execution); err != nil {
		return err
	}
	if l.Scope == "implement" {
		head, readErr := readVersion(ctx, tx, b.ID, 0)
		if readErr != nil || head.Status != "accepted" || head.Execution != l.Execution {
			return ErrSourceForbidden
		}
	}
	return nil
}

var privateWorkflowName = regexp.MustCompile(`^mctl-agents-private-(investigate|implement)-[a-f0-9]{8}$`)

// ReserveSourceSubmission consumes permission to submit before any network
// call. Only the transaction that inserted the row may create a Workflow.
// On an uncertain commit or lost response, repeat the lookup and reconcile
// by name. An absent Argo object never permits another create.
func (s *Store) ReserveSourceSubmission(ctx context.Context, launch SourceLaunch) (SourceSubmission, error) {
	var out SourceSubmission
	first := launch.FirstRun
	if !launch.valid() || !grantPolicy(ctx) {
		return out, ErrSourceForbidden
	}
	err := s.withTx(ctx, "source-job:"+launch.Execution, func(tx pgx.Tx) error {
		if err := checkLaunchExecution(ctx, tx, launch); err != nil {
			return err
		}
		// Never bootstrap a second attempt from an orphaned job or a previous proposal.
		name := "mctl-agents-private-" + launch.Scope + "-" + uuid.NewString()[:8]
		tag, err := tx.Exec(ctx, `INSERT INTO source_submissions(execution_id,scope,binding_id,temporal_namespace,first_run,workflow,reserved_run)
 SELECT $1,$2,$3,$4,$5,$6,$7
 WHERE NOT EXISTS (SELECT 1 FROM source_jobs WHERE execution_id=$1 AND scope=$2)
 AND NOT EXISTS (SELECT 1 FROM source_job_tokens WHERE execution_id=$1 AND scope=$2)
 AND (($2='investigate' AND $5::uuid=$7::uuid AND NOT EXISTS (SELECT 1 FROM source_proposals WHERE execution_id=$1))
 OR ($2='implement' AND EXISTS (SELECT 1 FROM source_submissions WHERE execution_id=$1 AND scope='investigate'
 AND binding_id=$3 AND temporal_namespace=$4 AND first_run=$5)))
 ON CONFLICT (execution_id,scope) DO NOTHING`, launch.Execution, launch.Scope, launch.Binding, launch.Namespace, first, name, launch.CurrentRun)
		if err != nil {
			return ErrSourceUnknown
		}
		out.Create = tag.RowsAffected() == 1
		err = tx.QueryRow(ctx, `SELECT workflow FROM source_submissions WHERE execution_id=$1 AND scope=$2
 AND binding_id=$3 AND temporal_namespace=$4 AND first_run=$5 AND (scope='investigate' OR reserved_run=$6)`,
			launch.Execution, launch.Scope, launch.Binding, launch.Namespace, first, launch.CurrentRun).Scan(&out.Workflow)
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
