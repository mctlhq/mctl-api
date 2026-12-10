package proposalreview

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const schema = `
CREATE TABLE IF NOT EXISTS devloop_starts (
 workflow_id text NOT NULL, run_id text NOT NULL, principal_id text NOT NULL,
 started_at timestamptz NOT NULL, PRIMARY KEY (workflow_id, run_id)
);
CREATE TABLE IF NOT EXISTS proposal_review_marks (
 issue_path text PRIMARY KEY, first_matched_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS proposal_review_checks (
 approval_ref text PRIMARY KEY, reason text NOT NULL, issue_hash text NOT NULL DEFAULT '',
 updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS proposal_review_anonymous_budget (
 singleton boolean PRIMARY KEY CHECK (singleton),
 window_start timestamptz NOT NULL, requests integer NOT NULL
);
CREATE TABLE IF NOT EXISTS proposal_review_jobs (
 id text PRIMARY KEY, approval_ref text NOT NULL UNIQUE, execution_id text NOT NULL,
 workflow_id text NOT NULL, target text NOT NULL, gitops_commit text NOT NULL,
 content_digest text NOT NULL, issue_hash text NOT NULL, evidence text NOT NULL,
 state text NOT NULL CHECK (state IN ('queued','claimed','completed','failed','expired','closed')),
 created_at timestamptz NOT NULL DEFAULT now(), outcome text NOT NULL DEFAULT '',
 criteria jsonb NOT NULL DEFAULT '[]', findings jsonb NOT NULL DEFAULT '[]',
 model_reported text NOT NULL DEFAULT '', reviewed_at timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS proposal_review_jobs_live_content
 ON proposal_review_jobs (target, content_digest, issue_hash)
 WHERE state IN ('queued','claimed','completed');
CREATE INDEX IF NOT EXISTS proposal_review_jobs_target_completed
 ON proposal_review_jobs (target, reviewed_at DESC NULLS LAST, id) WHERE state='completed';
`

type Store struct{ pool *pgxpool.Pool }

func NewStore(ctx context.Context, dsn string) (*Store, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		// A malformed DSN in a driver error can include credentials.
		return nil, errors.New("invalid proposal review database configuration")
	}
	tx, err := pool.Begin(ctx)
	if err == nil {
		defer func() { _ = tx.Rollback(ctx) }()
		// Replicas may start at the same time.
		_, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(78173012)")
		if err == nil {
			_, err = tx.Exec(ctx, schema)
		}
		if err == nil {
			err = tx.Commit(ctx)
		}
	}
	if err != nil {
		pool.Close()
		return nil, err
	}
	return &Store{pool: pool}, nil
}

func (s *Store) Close() { s.pool.Close() }

func (s *Store) RecordStart(ctx context.Context, workflow, run, principal string, at time.Time) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO devloop_starts VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`, workflow, run, principal, at)
	return err
}
func (s *Store) initiator(ctx context.Context, workflow, run string) (string, error) {
	var principal string
	err := s.pool.QueryRow(ctx, `SELECT principal_id FROM devloop_starts WHERE workflow_id=$1 AND run_id=$2`, workflow, run).Scan(&principal)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return principal, err
}
func (s *Store) matched(ctx context.Context, path string) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO proposal_review_marks(issue_path) VALUES($1) ON CONFLICT DO NOTHING`, path)
	return err
}
func (s *Store) marked(ctx context.Context, path string) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM proposal_review_marks WHERE issue_path=$1)`, path).Scan(&exists)
	return exists, err
}

type Check struct{ Reason, IssueHash string }
type Job struct {
	ID, State, Digest, IssueHash, Outcome, Model string
	ReviewedAt                                   *time.Time
	Findings                                     []Finding
	Criteria                                     []Criterion
}
type Finding struct{ Severity, Message string }
type Criterion struct{ ID, Status, Reason string }
type candidate struct {
	Approval, Execution, Workflow, Target, Commit, Digest, IssueHash, Evidence string
	GrantAt                                                                    time.Time
}

func (s *Store) needsCheck(ctx context.Context, ref string) (bool, error) {
	var needed bool
	err := s.pool.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM proposal_review_jobs WHERE approval_ref=$1)
	 AND NOT EXISTS(SELECT 1 FROM proposal_review_checks WHERE approval_ref=$1 AND
	  (reason NOT LIKE 'read_failed:%' AND reason NOT IN ('proposal_digest_mismatch','execution_ambiguous','duplicate_content')
	   OR updated_at > now()-interval '15 minutes'))`, ref).Scan(&needed)
	return needed, err
}

const (
	anonymousBudgetLimit = 20
	// Production uses the database clock shared by all planner replicas.
	anonymousBudgetWindow = `date_trunc('hour',coalesce($1::timestamptz,now()),'UTC')`
)

func (s *Store) anonymousBudgetAvailable(ctx context.Context) (bool, error) {
	return s.anonymousBudgetAvailableAt(ctx, nil)
}

func (s *Store) anonymousBudgetAvailableAt(ctx context.Context, at *time.Time) (bool, error) {
	var available bool
	err := s.pool.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM proposal_review_anonymous_budget
	 WHERE window_start>`+anonymousBudgetWindow+` OR
	 (window_start=`+anonymousBudgetWindow+` AND requests>=$2))`, at, anonymousBudgetLimit).Scan(&available)
	return available, err
}

// Limit the shared background traffic to 20 requests per UTC hour. Even
// across a window boundary the planner spends at most 40 of GitHub's 60
// anonymous requests in an hour, leaving room for MFA reads.
func (s *Store) reserveAnonymousRequest(ctx context.Context) error {
	return s.reserveAnonymousRequestAt(ctx, nil)
}

func (s *Store) reserveAnonymousRequestAt(ctx context.Context, at *time.Time) error {
	result, err := s.pool.Exec(ctx, `INSERT INTO proposal_review_anonymous_budget VALUES
	 (true,`+anonymousBudgetWindow+`,1)
	 ON CONFLICT(singleton) DO UPDATE SET window_start=excluded.window_start,
	 requests=CASE WHEN proposal_review_anonymous_budget.window_start<excluded.window_start
	 THEN 1 ELSE proposal_review_anonymous_budget.requests+1 END
	 WHERE proposal_review_anonymous_budget.window_start<excluded.window_start
	 OR (proposal_review_anonymous_budget.window_start=excluded.window_start
	     AND proposal_review_anonymous_budget.requests<$2)`, at, anonymousBudgetLimit)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return errAnonymousBudget
	}
	return nil
}

func (s *Store) saveCheck(ctx context.Context, ref string, check Check) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO proposal_review_checks VALUES($1,$2,$3,now())
	 ON CONFLICT(approval_ref) DO UPDATE SET reason=excluded.reason,issue_hash=excluded.issue_hash,updated_at=excluded.updated_at
	 WHERE proposal_review_checks.reason LIKE 'read_failed:%'
	    OR proposal_review_checks.reason IN ('proposal_digest_mismatch','execution_ambiguous','duplicate_content')`, ref, check.Reason, check.IssueHash)
	return err
}

func (s *Store) enqueue(ctx context.Context, c candidate) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(78173013)"); err != nil {
		return err
	}
	var blocked bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM proposal_review_jobs WHERE approval_ref=$1) OR
	  EXISTS(SELECT 1 FROM proposal_review_checks WHERE approval_ref=$1
	    AND reason NOT LIKE 'read_failed:%' AND reason NOT IN ('proposal_digest_mismatch','execution_ambiguous','duplicate_content'))`, c.Approval).Scan(&blocked)
	if err != nil || blocked {
		return err
	}
	// The planner establishes that this is the newest grant before entering
	// the transaction. Verify ordering against the existing job as well so
	// a delayed sweep cannot replace a newer queued job.
	var previousID, state string
	var previousAt time.Time
	err = tx.QueryRow(ctx, `SELECT approval_ref,state,created_at FROM proposal_review_jobs
	 WHERE target=$1 AND content_digest=$2 AND issue_hash=$3 AND state IN ('queued','claimed','completed')`, c.Target, c.Digest, c.IssueHash).Scan(&previousID, &state, &previousAt)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if previousID != "" {
		if state != "queued" || !c.GrantAt.After(previousAt) && (!c.GrantAt.Equal(previousAt) || c.Approval <= previousID) {
			_, err = tx.Exec(ctx, `INSERT INTO proposal_review_checks VALUES($1,'duplicate_content',$2,now())
			 ON CONFLICT(approval_ref) DO UPDATE SET reason='duplicate_content',issue_hash=excluded.issue_hash,updated_at=now()`, c.Approval, c.IssueHash)
			if err != nil {
				return err
			}
			return tx.Commit(ctx)
		}
		if _, err = tx.Exec(ctx, `UPDATE proposal_review_jobs SET state='closed' WHERE approval_ref=$1 AND state='queued'`, previousID); err != nil {
			return err
		}
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO proposal_review_jobs(id,approval_ref,execution_id,workflow_id,target,gitops_commit,content_digest,issue_hash,evidence,state,created_at)
	 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'queued',$10)`, fmt.Sprintf("prj_%x", id), c.Approval, c.Execution, c.Workflow, c.Target, c.Commit, c.Digest, c.IssueHash, c.Evidence, c.GrantAt)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

const jobCols = `id,state,content_digest,issue_hash,outcome,model_reported,reviewed_at,findings,criteria`

func scanJob(row pgx.Row) (*Job, error) {
	var j Job
	err := row.Scan(&j.ID, &j.State, &j.Digest, &j.IssueHash, &j.Outcome, &j.Model, &j.ReviewedAt, &j.Findings, &j.Criteria)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &j, err
}

func (s *Store) panel(ctx context.Context, ref, target, digest string) (PanelData, error) {
	var p PanelData
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return p, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	p.Current, err = scanJob(tx.QueryRow(ctx, `SELECT `+jobCols+` FROM proposal_review_jobs WHERE approval_ref=$1 AND target=$2 AND content_digest=$3`, ref, target, digest))
	if err != nil {
		return p, err
	}
	if p.Current == nil {
		err = tx.QueryRow(ctx, `SELECT reason,issue_hash FROM proposal_review_checks WHERE approval_ref=$1`, ref).Scan(&p.Check.Reason, &p.Check.IssueHash)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return p, err
		}
		if p.Check.Reason == "duplicate_content" {
			p.Current, err = scanJob(tx.QueryRow(ctx, `SELECT `+jobCols+` FROM proposal_review_jobs WHERE target=$1 AND content_digest=$2 AND issue_hash=$3 AND state IN ('claimed','completed')
			 ORDER BY created_at DESC,id DESC LIMIT 1`, target, digest, p.Check.IssueHash))
			if err != nil {
				return p, err
			}
		}
	}
	current := ""
	if p.Current != nil {
		current = p.Current.ID
	}
	p.Previous, err = scanJob(tx.QueryRow(ctx, `SELECT `+jobCols+` FROM proposal_review_jobs WHERE target=$1 AND state='completed' AND id<>$2
	 ORDER BY reviewed_at DESC NULLS LAST,id DESC LIMIT 1`, target, current))
	if err != nil {
		return p, err
	}
	return p, tx.Commit(ctx)
}
