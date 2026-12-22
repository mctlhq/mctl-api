package workitems

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

func (f sourceFixture) launch(scope string) SourceLaunch {
	return SourceLaunch{Spec: f.spec, Binding: f.id, Execution: f.run.Execution, Scope: scope, Namespace: "default", WorkflowType: "PrivateWorkflow", TaskQueue: "private-queue", CurrentRun: "11111111-1111-4111-8111-111111111111", FirstRun: "11111111-1111-4111-8111-111111111111"}
}

func (f sourceFixture) reserve(t *testing.T, scope string) string {
	t.Helper()
	sub, err := f.s.ReserveSourceSubmission(WithSourceRecheck(t.Context(), func() bool { return true }), f.launch(scope))
	if err != nil || !sub.Create {
		t.Fatalf("reserve %s: %v", scope, err)
	}
	return sub.Workflow
}

func fixtureJob(execution, scope, workflow string) SourceJob {
	return SourceJob{Execution: execution, Scope: scope, Workflow: workflow, WorkflowUID: uuid.NewString(), PodUID: uuid.NewString()}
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
	// Even a surviving generic row without job provenance must never grant access.
	direct, _, err := f.s.mintAgentRunToken(ctx, f.s.pool, in)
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
	workflow := f.reserve(t, "investigate")
	ctx := t.Context()
	in := MintAgentRunTokenInput{Agent: "issue-investigator", Scope: "investigate", ExecutionID: f.run.Execution}
	done := make(chan error, 2)
	for range 2 {
		go func() {
			_, _, err := f.s.MintSourceRunToken(ctx, in, f.spec, fixtureJob(in.ExecutionID, in.Scope, workflow))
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
	workflow := f.reserve(t, "investigate")
	ctx := t.Context()
	in := MintAgentRunTokenInput{Agent: "issue-investigator", Scope: "investigate", ExecutionID: f.run.Execution}
	calls := 0
	restricted := WithSourceRecheck(ctx, func() bool { calls++; return calls < 3 })
	row, secret, err := f.s.MintSourceRunToken(restricted, in, f.spec, fixtureJob(in.ExecutionID, in.Scope, workflow))
	if err != ErrSourceForbidden || row != nil || secret != "" || calls != 3 {
		t.Fatalf("policy removal: %v checks %d", err, calls)
	}
	var count int
	if err = f.s.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM agent_run_tokens WHERE execution_id=$1)
 +(SELECT count(*) FROM source_jobs WHERE execution_id=$1)
 +(SELECT count(*) FROM source_job_tokens WHERE execution_id=$1)`, in.ExecutionID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("partial reservation %d: %v", count, err)
	}
	if _, _, err = f.s.MintSourceRunToken(ctx, in, f.spec, fixtureJob(in.ExecutionID, in.Scope, workflow)); err != nil {
		t.Fatal(err)
	}
}

func TestSourceSubmissionOneCreate(t *testing.T) {
	f := unadmittedSource(t)
	in := f.launch("investigate")
	ctx := WithSourceRecheck(t.Context(), func() bool { return true })
	type result struct {
		sub SourceSubmission
		err error
	}
	results := make(chan result, 8)
	for range cap(results) {
		go func() {
			sub, err := f.s.ReserveSourceSubmission(ctx, in)
			results <- result{sub, err}
		}()
	}
	expected := ""
	winners := 0
	for range cap(results) {
		got := <-results
		if got.err != nil || got.sub.Workflow == "" {
			t.Fatalf("reserve: %v", got.err)
		}
		if expected == "" {
			expected = got.sub.Workflow
		}
		if got.sub.Workflow != expected {
			t.Fatal("duplicate workflow")
		}
		if got.sub.Create {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("create permits: %d", winners)
	}
	// Simulate a lost create response. A fresh Store has no process state.
	restarted := &Store{pool: f.s.pool}
	replay, err := restarted.ReserveSourceSubmission(ctx, in)
	if err != nil || replay.Create || replay.Workflow != expected {
		t.Fatalf("lost response: %v", err)
	}
	if _, err = f.s.pool.Exec(ctx, "DELETE FROM source_submissions WHERE execution_id=$1", in.Execution); err == nil {
		t.Fatal("submission removed")
	}
	for _, field := range []string{"tenant", "namespace", "run", "execution", "binding", "scope"} {
		bad := in
		switch field {
		case "tenant":
			bad.Spec.Tenant += "x"
		case "namespace":
			bad.Namespace += "x"
		case "run":
			bad.FirstRun = uuid.NewString()
		case "execution":
			bad.Execution += "x"
		case "binding":
			bad.Binding = "sb_0000000000000000"
		case "scope":
			bad.Scope = "implement"
		}
		if decision, err := f.s.ReserveSourceSubmission(ctx, bad); err == nil || decision != (SourceSubmission{}) {
			t.Fatalf("%s changed reservation", field)
		}
	}
}

func TestSourceSubmissionPolicyRollback(t *testing.T) {
	f := unadmittedSource(t)
	launch := f.launch("investigate")
	ctx := t.Context()
	job := fixtureJob(launch.Execution, launch.Scope, "mctl-agents-private-investigate-12345678")
	if _, _, err := f.s.MintSourceRunToken(ctx, MintAgentRunTokenInput{Agent: "issue-investigator", Scope: job.Scope, ExecutionID: job.Execution}, f.spec, job); err != ErrSourceForbidden {
		t.Fatalf("missing submission: %v", err)
	}
	if sub, err := f.s.ReserveSourceSubmission(ctx, launch); err != ErrSourceForbidden || sub.Create {
		t.Fatal("missing policy accepted")
	}
	calls := 0
	restricted := WithSourceRecheck(ctx, func() bool { calls++; return calls == 1 })
	if sub, err := f.s.ReserveSourceSubmission(restricted, launch); err != ErrSourceForbidden || sub != (SourceSubmission{}) {
		t.Fatal("revocation failed")
	}
	f.reserve(t, "investigate")
	if err := f.s.RevokeSource(ctx, f.id, "operator"); err != nil {
		t.Fatal(err)
	}
	if sub, err := f.s.ReserveSourceSubmission(WithSourceRecheck(ctx, func() bool { return true }), launch); err == nil || sub != (SourceSubmission{}) {
		t.Fatal("tombstone ignored")
	}
}

func TestSourceSubmissionLostResponse(t *testing.T) {
	f := unadmittedSource(t)
	launch := f.launch("investigate")
	ctx := WithSourceRecheck(t.Context(), func() bool { return true })
	calls := 0
	confirm := func() bool { return true }
	create := func(ctx context.Context, name string) error {
		calls++
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("unbounded create")
		}
		for _, key := range []string{"source-job:" + launch.Execution, "source:" + launch.Binding} {
			var acquired bool
			if err := f.s.pool.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock(hashtext($1))", key).Scan(&acquired); err != nil || acquired {
				t.Fatalf("revocation not serialized during create: %v", err)
			}
		}
		var saved string
		if err := f.s.pool.QueryRow(ctx, "SELECT workflow FROM source_submissions WHERE execution_id=$1 AND scope=$2", launch.Execution, launch.Scope).Scan(&saved); err != nil || saved != name {
			t.Fatalf("create before commit: %v", err)
		}
		return context.DeadlineExceeded
	}
	name, err := f.s.DispatchSourceSubmission(ctx, launch, confirm, create)
	if err != ErrSourceUnknown || name == "" {
		t.Fatalf("lost create: %v", err)
	}
	again, err := f.s.DispatchSourceSubmission(ctx, launch, confirm, create)
	if err != ErrSourceExists || again != name || calls != 1 {
		t.Fatalf("duplicate create: calls=%d err=%v", calls, err)
	}
	if err := f.s.RevokeSourceRun(ctx, launch); err != nil {
		t.Fatal(err)
	}
	if got, err := f.s.DispatchSourceSubmission(ctx, launch, confirm, create); err == nil || got != "" || calls != 1 {
		t.Fatal("revoked replay returned a name or created a workflow")
	}
}
