package workitems

import (
	"testing"

	"github.com/google/uuid"
)

// loseRows simulates a partial restore. Append-only and foreign key triggers
// are off only for this one transaction.
func (f sourceFixture) loseRows(t *testing.T, query string, args ...any) {
	t.Helper()
	ctx := t.Context()
	tx, err := f.s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, "SET LOCAL session_replication_role = replica"); err != nil {
		t.Fatal(err)
	}
	tag, err := tx.Exec(ctx, query, args...)
	if err != nil || tag.RowsAffected() == 0 {
		t.Fatalf("lose rows: %d %v", tag.RowsAffected(), err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

// parked asserts that a surviving token, its rotation and a grant transition
// are all refused, and that revocation still works.
func (f sourceFixture) parked(t *testing.T, run ProposalRun, job SourceJob, current string) {
	t.Helper()
	ctx := WithSourceRecheck(t.Context(), func() bool { return true })
	if b, err := f.s.ResolveSource(ctx, run); err != ErrSourceForbidden || b.ID != "" {
		t.Errorf("surviving token admitted: %v", err)
	}
	agent := "issue-investigator"
	if job.Scope == "implement" {
		agent = "implementer"
	}
	in := MintAgentRunTokenInput{Agent: agent, Scope: job.Scope, ExecutionID: job.Execution}
	if row, secret, err := f.s.MintSourceRunToken(ctx, in, f.spec, job); err != ErrSourceForbidden || row != nil || secret != "" {
		t.Errorf("rotation admitted: %v", err)
	}
	launch := f.launch("investigate")
	launch.CurrentRun = current
	if err := f.s.AdvanceSourceRun(ctx, launch, uuid.NewString()); err != ErrSourceForbidden {
		t.Errorf("grant advanced: %v", err)
	}
	if err := f.s.RevokeSourceRun(ctx, launch); err != nil {
		t.Errorf("revocation: %v", err)
	}
}

// admitImplementer accepts a proposal and admits the implementation job.
func (f sourceFixture) admitImplementer(t *testing.T) (ProposalRun, SourceJob) {
	t.Helper()
	ctx := WithSourceRecheck(t.Context(), func() bool { return true })
	p := f.write(t, 0)
	in := approvalInput(f.s, f.id)
	in.ActionKind, in.WorkItemID, in.ExecutionID = "mctl-agents-approve", f.run.Item, f.run.Execution
	in.AllowSource = func(spec SourceSpec) bool { return spec == f.spec }
	in.Target, in.ArtifactHash = SourceTarget(f.id, 1), p.Digest
	a := createApproval(t, f.s, in)
	decision := ActionDecisionInput{ID: a.ID, Decision: DecisionApprove, DecidedBy: "github:alice", DecidedByPrincipalID: "reviewer", ContextDigest: "strong"}
	if _, err := f.s.DecideSourceProposal(ctx, decision, f.wf, a.Target, f.spec); err != nil {
		t.Fatal(err)
	}
	job := fixtureJob(f.run.Execution, "implement", f.reserve(t, "implement"))
	row, _, err := f.s.MintSourceRunToken(ctx, MintAgentRunTokenInput{Agent: "implementer", Scope: job.Scope, ExecutionID: job.Execution}, f.spec, job)
	if err != nil {
		t.Fatal(err)
	}
	run := f.run
	run.Token, run.Scope = row.ID, job.Scope
	if _, err = f.s.ResolveSource(ctx, run); err != nil {
		t.Fatalf("intact implementation: %v", err)
	}
	return run, job
}

func TestSourceLostInvestigationAdmission(t *testing.T) {
	f := newSource(t)
	run, job := f.admitImplementer(t)
	// The bearer is purged, then the restore drops the job and its links.
	f.loseRows(t, "DELETE FROM agent_run_tokens WHERE id=$1", f.run.Token)
	f.loseRows(t, "DELETE FROM source_token_grants WHERE token_id=$1", f.run.Token)
	f.loseRows(t, "DELETE FROM source_job_tokens WHERE token_id=$1", f.run.Token)
	f.loseRows(t, "DELETE FROM source_jobs WHERE execution_id=$1 AND scope='investigate'", f.run.Execution)
	f.parked(t, run, job, f.launch("investigate").FirstRun)
}

func TestSourceLostFirstRunLinks(t *testing.T) {
	for _, lost := range []string{"both-links", "job-link-only"} {
		t.Run(lost, func(t *testing.T) {
			ctx := WithSourceRecheck(t.Context(), func() bool { return true })
			f := newSource(t)
			job, err := f.s.SourceJobForToken(ctx, f.run.Token)
			if err != nil {
				t.Fatal(err)
			}
			first, next := f.run.Token, uuid.NewString()
			if err = f.s.AdvanceSourceRun(ctx, f.launch("investigate"), next); err != nil {
				t.Fatal(err)
			}
			row, _, err := f.s.MintSourceRunToken(ctx, MintAgentRunTokenInput{Agent: "issue-investigator", Scope: job.Scope, ExecutionID: job.Execution}, f.spec, job)
			if err != nil {
				t.Fatal(err)
			}
			f.run.Token = row.ID
			if _, err = f.s.ResolveSource(ctx, f.run); err != nil {
				t.Fatalf("intact successor: %v", err)
			}
			f.loseRows(t, "DELETE FROM agent_run_tokens WHERE id=$1", first)
			f.loseRows(t, "DELETE FROM source_job_tokens WHERE token_id=$1", first)
			if lost == "both-links" {
				f.loseRows(t, "DELETE FROM source_token_grants WHERE token_id=$1", first)
			}
			f.parked(t, f.run, job, next)
		})
	}
}

func TestSourceOrphanedAdmissionRecords(t *testing.T) {
	for _, tc := range []struct{ name, query string }{
		// A rotation on the same run survives, so only the orphan shows the loss.
		{"run-link-without-job-link", "DELETE FROM source_job_tokens WHERE execution_id=$1 AND scope='investigate' AND token_id=$2"},
		{"job-links-without-job", "DELETE FROM source_jobs WHERE execution_id=$1 AND scope='implement' AND $2<>''"},
		{"job-without-submission", "DELETE FROM source_submissions WHERE execution_id=$1 AND scope='implement' AND $2<>''"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := WithSourceRecheck(t.Context(), func() bool { return true })
			f := newSource(t)
			first := f.run.Token
			job, err := f.s.SourceJobForToken(ctx, first)
			if err != nil {
				t.Fatal(err)
			}
			f.admitImplementer(t)
			row, _, err := f.s.MintSourceRunToken(ctx, MintAgentRunTokenInput{Agent: "issue-investigator", Scope: job.Scope, ExecutionID: job.Execution}, f.spec, job)
			if err != nil {
				t.Fatal(err)
			}
			f.run.Token = row.ID
			f.loseRows(t, "DELETE FROM agent_run_tokens WHERE id=$1", first)
			f.loseRows(t, tc.query, f.run.Execution, first)
			f.parked(t, f.run, job, f.launch("investigate").FirstRun)
		})
	}
}

func TestSourceOrdinaryMintOnDamagedSchema(t *testing.T) {
	privateTables := []string{"source_submissions", "source_jobs", "source_job_tokens", "source_run_grants", "source_token_grants"}
	rename := func(t *testing.T, f sourceFixture, tables ...string) {
		t.Helper()
		for _, table := range tables {
			if _, err := f.s.pool.Exec(t.Context(), "ALTER TABLE "+table+" RENAME TO "+table+"_lost"); err != nil {
				t.Fatal(err)
			}
		}
	}
	restore := func(f sourceFixture, tables ...string) {
		for _, table := range tables {
			if _, err := f.s.pool.Exec(t.Context(), "ALTER TABLE "+table+"_lost RENAME TO "+table); err != nil {
				t.Fatalf("restore %s: %v", table, err)
			}
		}
	}
	refused := func(t *testing.T, f sourceFixture, want error) {
		t.Helper()
		for _, scope := range []string{"investigate", "implement"} {
			row, secret, err := f.s.MintAgentRunToken(t.Context(), MintAgentRunTokenInput{Agent: "agent", Scope: scope, ExecutionID: f.run.Execution})
			if err != want || row != nil || secret != "" {
				t.Errorf("%s mint: got %v want %v", scope, err, want)
			}
		}
	}
	for _, table := range privateTables {
		t.Run("missing-"+table, func(t *testing.T) {
			f := newSource(t)
			rename(t, f, table)
			defer restore(f, table)
			refused(t, f, ErrSourceUnknown)
		})
	}
	// Each surviving table is evidence without the reservation row.
	t.Run("lost-reservation-rows", func(t *testing.T) {
		f := newSource(t)
		f.loseRows(t, "DELETE FROM source_submissions WHERE execution_id=$1", f.run.Execution)
		refused(t, f, ErrSourceForbidden)
		for _, table := range []string{"source_token_grants", "source_job_tokens", "source_jobs"} {
			f.loseRows(t, "DELETE FROM "+table+" WHERE execution_id=$1", f.run.Execution)
			refused(t, f, ErrSourceForbidden)
		}
	})
	t.Run("proposal-without-job-tables", func(t *testing.T) {
		f := newSource(t)
		f.write(t, 0)
		rename(t, f, privateTables...)
		defer restore(f, privateTables...)
		refused(t, f, ErrSourceForbidden)
	})
}

// A restore can drop the newest grant yet keep the token links that name it.
func TestSourceDanglingRunLink(t *testing.T) {
	ctx := WithSourceRecheck(t.Context(), func() bool { return true })
	f := newSource(t)
	job, err := f.s.SourceJobForToken(ctx, f.run.Token)
	if err != nil {
		t.Fatal(err)
	}
	next := uuid.NewString()
	if err = f.s.AdvanceSourceRun(ctx, f.launch("investigate"), next); err != nil {
		t.Fatal(err)
	}
	row, _, err := f.s.MintSourceRunToken(ctx, MintAgentRunTokenInput{Agent: "issue-investigator", Scope: job.Scope, ExecutionID: job.Execution}, f.spec, job)
	if err != nil {
		t.Fatal(err)
	}
	f.run.Token = row.ID
	if _, err = f.s.ResolveSource(ctx, f.run); err != nil {
		t.Fatalf("intact successor: %v", err)
	}
	f.loseRows(t, "DELETE FROM source_run_grants WHERE execution_id=$1 AND run_id=$2", job.Execution, next)
	f.parked(t, f.run, job, f.launch("investigate").FirstRun)
}
