package workitems

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// SourceRunGrant is the metadata read by the trusted Temporal authority.
// No source locator, execution credential or proposal is returned.
type SourceRunGrant struct {
	Route        SourceRunRoute `json:"route"`
	FirstRun     string         `json:"first_run"`
	Run          string         `json:"run"`
	WorkflowType string         `json:"workflow_type"`
	TaskQueue    string         `json:"task_queue"`
	SourceDigest string         `json:"source_digest"`
}

type SourceRunRoute struct {
	Namespace string `json:"namespace"`
	Workflow  string `json:"workflow"`
	JobUID    string `json:"job_uid"`
}

type sourceGrantHead struct {
	SourceRunGrant
	revision int
	binding  string
}

func validRun(v string) bool {
	id, err := uuid.Parse(v)
	return err == nil && id != uuid.Nil && id.String() == v
}

func validRunLabel(v string) bool {
	return len(v) > 0 && len(v) <= 255 && strings.TrimSpace(v) == v && strings.IndexFunc(v, unicode.IsControl) < 0
}

func (g sourceGrantHead) matches(l SourceLaunch) bool {
	return g.binding == l.Binding && g.Route.Namespace == l.Namespace && g.FirstRun == l.FirstRun &&
		g.Run == l.CurrentRun && g.WorkflowType == l.WorkflowType && g.TaskQueue == l.TaskQueue
}

// The caller holds the execution lock. Validate the entire bounded history
// so gaps, forks, a tombstone or a mismatched original claim park the job.
func currentSourceGrant(ctx context.Context, tx pgx.Tx, execution string) (sourceGrantHead, error) {
	head, err := sourceGrantChain(ctx, tx, execution)
	if err != nil {
		return sourceGrantHead{}, err
	}
	if err := checkSourceAdmissions(ctx, tx, execution); err != nil {
		return sourceGrantHead{}, err
	}
	return head, nil
}

// An execution may have no admitted pods yet. Once a job exists, every
// rotation in either role must still have its original run link. A reserved
// successor must survive even before its pod is admitted. An ordinary
// bearer cannot replace a missing job or invalidate an intact one.
//
// Surviving records also prove that others once existed, and their loss
// parks the execution: a proposal or an implementation reservation requires
// the investigation job, and that job requires its first-run exchange.
// Token, job and submission links must resolve in both directions.
func checkSourceAdmissions(ctx context.Context, tx pgx.Tx, execution string) error {
	var incomplete bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
 SELECT 1 FROM source_jobs j
 LEFT JOIN source_submissions s USING(execution_id,scope)
 LEFT JOIN source_job_tokens t USING(execution_id,scope,item_id,workflow_uid,pod_uid)
 LEFT JOIN source_token_grants g ON g.token_id=t.token_id AND g.execution_id=t.execution_id
 WHERE j.execution_id=$1 AND (s.execution_id IS NULL OR g.run_id IS NULL OR
 (j.scope='implement' AND g.run_id IS DISTINCT FROM s.reserved_run)))
 OR EXISTS (
 SELECT 1 FROM source_jobs j
 JOIN source_submissions s USING(execution_id,scope)
 WHERE j.execution_id=$1 AND j.scope='investigate'
 AND NOT EXISTS (SELECT 1 FROM source_job_tokens t
 JOIN source_token_grants g ON g.token_id=t.token_id AND g.execution_id=t.execution_id
 WHERE t.execution_id=j.execution_id AND t.scope=j.scope AND g.run_id=s.first_run))
 OR EXISTS (
 SELECT 1 FROM source_job_tokens t WHERE t.execution_id=$1
 AND NOT EXISTS (SELECT 1 FROM source_jobs j WHERE j.execution_id=t.execution_id AND j.scope=t.scope
 AND j.item_id=t.item_id AND j.workflow_uid=t.workflow_uid AND j.pod_uid=t.pod_uid))
 OR EXISTS (
 SELECT 1 FROM source_token_grants g WHERE g.execution_id=$1
 AND (NOT EXISTS (SELECT 1 FROM source_job_tokens t
 WHERE t.token_id=g.token_id AND t.execution_id=g.execution_id)
 OR NOT EXISTS (SELECT 1 FROM source_run_grants r
 WHERE r.execution_id=g.execution_id AND r.run_id=g.run_id)))
 OR (NOT EXISTS (SELECT 1 FROM source_jobs WHERE execution_id=$1 AND scope='investigate')
 AND (EXISTS (SELECT 1 FROM source_submissions WHERE execution_id=$1 AND scope='implement')
 OR EXISTS (SELECT 1 FROM source_proposals WHERE execution_id=$1)))
 OR EXISTS (
 SELECT 1 FROM source_submissions s
 JOIN source_submissions root ON root.execution_id=s.execution_id AND root.scope='investigate'
 LEFT JOIN source_run_grants r ON r.execution_id=s.execution_id AND r.run_id=s.reserved_run
 WHERE s.execution_id=$1 AND s.scope='implement'
 AND (r.run_id IS NULL OR s.binding_id<>root.binding_id OR s.first_run<>root.first_run
 OR s.temporal_namespace<>root.temporal_namespace))
 OR EXISTS (
 SELECT 1 FROM agent_run_tokens a
 WHERE a.execution_id=$1 AND a.scope IN ('investigate','implement')
 AND NOT EXISTS (SELECT 1 FROM source_job_tokens t
 WHERE t.token_id=a.id AND t.execution_id=a.execution_id AND t.scope=a.scope AND t.item_id=a.work_item_id))`, execution).Scan(&incomplete)
	if err != nil {
		return sourceAccessError(err)
	}
	if incomplete {
		return ErrSourceForbidden
	}
	return nil
}

// Revocation must remain possible even when admission history is incomplete.
func sourceGrantChain(ctx context.Context, tx pgx.Tx, execution string) (sourceGrantHead, error) {
	var head sourceGrantHead
	err := tx.QueryRow(ctx, `SELECT temporal_namespace,first_run::text,binding_id FROM source_submissions
 WHERE execution_id=$1 AND scope='investigate' AND reserved_run=first_run`, execution).Scan(&head.Route.Namespace, &head.FirstRun, &head.binding)
	if err != nil {
		return sourceGrantHead{}, sourceAccessError(err)
	}
	if !validRun(head.FirstRun) || !validRunLabel(head.Route.Namespace) {
		return sourceGrantHead{}, ErrSourceForbidden
	}
	rows, err := tx.Query(ctx, `SELECT revision,coalesce(previous_run::text,''),coalesce(run_id::text,''),workflow_type,task_queue
 FROM source_run_grants WHERE execution_id=$1 ORDER BY revision LIMIT 18`, execution)
	if err != nil {
		return sourceGrantHead{}, ErrSourceUnknown
	}
	defer rows.Close()
	for rows.Next() {
		var n int
		var previous, run, kind, queue string
		if err := rows.Scan(&n, &previous, &run, &kind, &queue); err != nil {
			return sourceGrantHead{}, ErrSourceUnknown
		}
		if n != head.revision+1 || n > 17 || previous != head.Run || !validRun(run) {
			return sourceGrantHead{}, ErrSourceForbidden
		}
		if n == 1 {
			if run != head.FirstRun || !validRunLabel(kind) || !validRunLabel(queue) {
				return sourceGrantHead{}, ErrSourceForbidden
			}
			head.WorkflowType, head.TaskQueue = kind, queue
		} else if head.WorkflowType != kind || head.TaskQueue != queue {
			return sourceGrantHead{}, ErrSourceForbidden
		}
		head.revision, head.Run = n, run
	}
	if rows.Err() != nil {
		return sourceGrantHead{}, ErrSourceUnknown
	}
	if head.revision == 0 {
		return sourceGrantHead{}, ErrSourceForbidden
	}
	return head, nil
}

func grantPolicy(ctx context.Context) bool {
	allowed, ok := ctx.Value(sourcePolicyKey{}).(func() bool)
	return ok && allowed != nil && allowed()
}

// AdvanceSourceRun requires a launcher-side policy callback that independently
// verifies the exact successor. A matching first run alone grants nothing.
func (s *Store) AdvanceSourceRun(ctx context.Context, l SourceLaunch, next string) error {
	if !validRun(next) || next == l.CurrentRun {
		return ErrSourceForbidden
	}
	return s.changeSourceRun(ctx, l, next)
}

// RevokeSourceRun revokes the entire chain identified by its immutable pins.
// A racing successor cannot escape revocation by winning the execution lock.
func (s *Store) RevokeSourceRun(ctx context.Context, l SourceLaunch) error {
	return s.changeSourceRun(ctx, l, "")
}

func (s *Store) changeSourceRun(ctx context.Context, l SourceLaunch, next string) error {
	if !grantPolicy(ctx) || !l.Spec.Valid() || l.Execution == "" || l.Scope != "investigate" {
		return ErrSourceForbidden
	}
	return sourceError(s.withTx(ctx, "source-job:"+l.Execution, func(tx pgx.Tx) error {
		g, err := sourceGrantChain(ctx, tx, l.Execution)
		if err != nil {
			return err
		}
		if next == "" {
			// Authorization is for revoking this whole execution.
			l.CurrentRun = g.Run
		}
		if !g.matches(l) {
			return ErrSourceForbidden
		}
		b, err := lockedSource(ctx, tx, l.Binding)
		if err != nil {
			return err
		}
		if b.SourceSpec != l.Spec {
			return ErrSourceForbidden
		}
		if next != "" {
			if err := checkSourceAdmissions(ctx, tx, l.Execution); err != nil {
				return err
			}
			if g.revision >= 17 {
				return ErrSourceForbidden
			}
			if err := checkGrantExecution(ctx, tx, b, l.Execution); err != nil {
				return err
			}
		}
		tag, err := tx.Exec(ctx, `INSERT INTO source_run_grants(execution_id,revision,previous_run,run_id,workflow_type,task_queue)
 VALUES($1,$2,$3,NULLIF($4::text,'')::uuid,$5,$6) ON CONFLICT DO NOTHING`, l.Execution, g.revision+1, g.Run, next, g.WorkflowType, g.TaskQueue)
		if err != nil {
			return ErrSourceUnknown
		}
		if tag.RowsAffected() != 1 {
			return ErrSourceForbidden
		}
		return nil
	}))
}

func checkGrantExecution(ctx context.Context, tx pgx.Tx, b SourceBinding, execution string) error {
	var live bool
	if err := tx.QueryRow(ctx, `SELECT true FROM work_item_executions e JOIN work_items w ON e.work_item_id=w.id
 WHERE e.id=$1 AND e.work_item_id=$2 `+sourceLiveExecutionSQL+` FOR SHARE OF e,w`, execution, b.Item, b.Tenant, b.workflow()).Scan(&live); err != nil {
		return sourceAccessError(err)
	}
	return checkSourceHistory(ctx, tx, b)
}

// SourceRunForJob is restricted to the authenticated investigation authority.
// Recheck the job's independent policy before and after reading the grant.
func (s *Store) SourceRunForJob(ctx context.Context, spec SourceSpec, job SourceJob, run string) (SourceRunGrant, error) {
	var out SourceRunGrant
	if !grantPolicy(ctx) || !spec.Valid() || !job.Valid() || job.Scope != "investigate" || !validRun(run) {
		return out, ErrSourceForbidden
	}
	err := s.withTx(ctx, "source-job:"+job.Execution, func(tx pgx.Tx) error {
		g, err := currentSourceGrant(ctx, tx, job.Execution)
		if err != nil {
			return err
		}
		if g.Run != run {
			return ErrSourceForbidden
		}
		if err := checkSourceJobHistory(ctx, tx, spec, job); err != nil {
			return err
		}
		b, err := lockedSource(ctx, tx, g.binding)
		if err != nil {
			return err
		}
		if b.SourceSpec != spec {
			return ErrSourceForbidden
		}
		if err := checkGrantExecution(ctx, tx, b, job.Execution); err != nil {
			return err
		}
		out = g.SourceRunGrant
		out.Route.Workflow = spec.workflow()
		out.Route.JobUID = job.PodUID
		out.SourceDigest = sourceRunFingerprint(b, job.Execution)
		return nil
	})
	if err != nil {
		return SourceRunGrant{}, sourceError(err)
	}
	if !grantPolicy(ctx) {
		return SourceRunGrant{}, ErrSourceForbidden
	}
	return out, nil
}

// Same ordered, compact JSON string array as private_execution.source_fingerprint.
func sourceRunFingerprint(b SourceBinding, execution string) string {
	data, _ := json.Marshal([]string{b.IssueURL, b.Item, execution, b.ID, b.SHA})
	return fmt.Sprintf("%x", sha256.Sum256(data))
}
