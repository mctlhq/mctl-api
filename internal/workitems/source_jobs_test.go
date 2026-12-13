package workitems

import (
	"testing"

	"github.com/google/uuid"
)

func fixtureJob(execution, scope string) SourceJob {
	return SourceJob{Execution: execution, Scope: scope, WorkflowUID: uuid.NewString(), PodUID: uuid.NewString()}
}

func TestSourceJobRotation(t *testing.T) {
	f := newSource(t)
	ctx := t.Context()
	job, err := f.s.SourceJobForToken(ctx, f.run.Token)
	if err != nil {
		t.Fatal(err)
	}
	in := MintAgentRunTokenInput{Agent: "issue-investigator", Scope: job.Scope, ExecutionID: job.Execution}
	for _, field := range []string{"pod", "workflow", "both"} {
		other := job
		if field != "pod" {
			other.WorkflowUID = uuid.NewString()
		}
		if field != "workflow" {
			other.PodUID = uuid.NewString()
		}
		if row, secret, err := f.s.MintSourceRunToken(ctx, in, f.spec, other); err != ErrSourceForbidden || row != nil || secret != "" {
			t.Errorf("replacement %s: %v", field, err)
		}
	}
	var count int
	if err = f.s.pool.QueryRow(ctx, "SELECT count(*) FROM agent_run_tokens WHERE execution_id=$1", job.Execution).Scan(&count); err != nil || count != 1 {
		t.Fatalf("token leak %d %v", count, err)
	}
	if err = f.s.RevokeAgentRunToken(ctx, f.run.Token); err != nil {
		t.Fatal(err)
	}
	rotated, _, err := f.s.MintSourceRunToken(ctx, in, f.spec, job)
	if err != nil {
		t.Fatal(err)
	}
	r := f.run
	r.Token = rotated.ID
	if _, err = f.s.ResolveSource(ctx, r); err != nil {
		t.Fatal(err)
	}
	direct, _, err := f.s.MintAgentRunToken(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	r.Token = direct.ID
	if _, err = f.s.ResolveSource(ctx, r); err != ErrSourceForbidden {
		t.Fatalf("manual token granted access: %v", err)
	}
}

func TestSourceJobRace(t *testing.T) {
	f := unadmittedSource(t)
	ctx := t.Context()
	in := MintAgentRunTokenInput{Agent: "issue-investigator", Scope: "investigate", ExecutionID: f.run.Execution}
	done := make(chan error, 2)
	for range 2 {
		go func() {
			_, _, err := f.s.MintSourceRunToken(ctx, in, f.spec, fixtureJob(in.ExecutionID, in.Scope))
			done <- err
		}()
	}
	a, b := <-done, <-done
	if a != nil {
		a, b = b, a
	}
	if a != nil || b != ErrSourceForbidden {
		t.Fatalf("competing jobs: %v %v", a, b)
	}
}

func TestSourceJobPolicyRemovedAtCommit(t *testing.T) {
	f := unadmittedSource(t)
	ctx := t.Context()
	in := MintAgentRunTokenInput{Agent: "issue-investigator", Scope: "investigate", ExecutionID: f.run.Execution}
	calls := 0
	restricted := WithSourceRecheck(ctx, func() bool { calls++; return calls < 3 })
	row, secret, err := f.s.MintSourceRunToken(restricted, in, f.spec, fixtureJob(in.ExecutionID, in.Scope))
	if err != ErrSourceForbidden || row != nil || secret != "" || calls != 3 {
		t.Fatalf("policy removal: %v checks %d", err, calls)
	}
	var count int
	if err = f.s.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM agent_run_tokens WHERE execution_id=$1)
 +(SELECT count(*) FROM source_jobs WHERE execution_id=$1)
 +(SELECT count(*) FROM source_job_tokens WHERE execution_id=$1)`, in.ExecutionID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("partial reservation %d: %v", count, err)
	}
	if _, _, err = f.s.MintSourceRunToken(ctx, in, f.spec, fixtureJob(in.ExecutionID, in.Scope)); err != nil {
		t.Fatal(err)
	}
}
