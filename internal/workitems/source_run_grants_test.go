package workitems

import (
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/mctlhq/mctl-api/internal/proposalcontent"
)

func TestSourceRunGrantFingerprint(t *testing.T) {
	b := SourceBinding{SourceSpec: SourceSpec{IssueURL: "https://github.com/mctlhq/example/issues/27", Item: "wi_a"}, ID: "sb_" + strings.Repeat("1", 16), SHA: strings.Repeat("2", 40)}
	// Compact string-array SHA-256 from the Python authority fixture.
	if sourceRunFingerprint(b, "we_b") != "02933de1dbb0c4c5d0e3e14a47dd5d22c297a8e4fe589f08ef70ca568f1417c6" {
		t.Fatal("fingerprint drift")
	}
}

func TestSourceRunGrantLifecycle(t *testing.T) {
	f := newSource(t)
	ctx := WithSourceRecheck(t.Context(), func() bool { return true })
	job, err := f.s.SourceJobForToken(ctx, f.run.Token)
	if err != nil {
		t.Fatal(err)
	}
	l := f.launch("investigate")
	grant, err := f.s.SourceRunForJob(ctx, f.spec, job, l.FirstRun)
	if err != nil || grant.Route.JobUID != job.PodUID || grant.Route.Workflow != f.wf || grant.Route.Namespace != l.Namespace || grant.Run != l.FirstRun || grant.FirstRun != l.FirstRun || grant.WorkflowType != l.WorkflowType || grant.TaskQueue != l.TaskQueue || grant.SourceDigest == "" {
		t.Fatalf("initial grant: %v", err)
	}
	wrong := job
	wrong.PodUID = uuid.NewString()
	if got, err := f.s.SourceRunForJob(ctx, f.spec, wrong, l.FirstRun); err == nil || got != (SourceRunGrant{}) {
		t.Fatal("replacement pod admitted")
	}
	if _, err = f.s.SourceRunForJob(t.Context(), f.spec, job, l.FirstRun); err == nil {
		t.Fatal("unverified policy")
	}
	next := uuid.NewString()
	if err = f.s.AdvanceSourceRun(ctx, l, next); err != nil {
		t.Fatal(err)
	}
	if err = f.s.AdvanceSourceRun(ctx, l, uuid.NewString()); err == nil {
		t.Fatal("stale writer advanced chain")
	}
	l.CurrentRun = next
	if err = f.s.AdvanceSourceRun(ctx, l, l.FirstRun); err == nil {
		t.Fatal("resurrected prior grant")
	}
	restarted, err := NewStore(ctx, os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if _, err = restarted.SourceRunForJob(ctx, f.spec, job, l.FirstRun); err == nil {
		t.Fatal("stale lookup")
	}
	got, err := restarted.SourceRunForJob(ctx, f.spec, job, next)
	grant.Run = next
	if err != nil || got != grant {
		t.Fatalf("successor after restart: %v", err)
	}
	if _, err = restarted.ResolveSource(ctx, f.run); err != ErrSourceForbidden {
		t.Fatalf("stale token read: %v", err)
	}
	files := sourceFiles()
	if _, err = restarted.WriteProposal(ctx, f.run, f.id, 0, files, proposalcontent.Digest(files)); err != ErrSourceForbidden {
		t.Fatalf("stale token write: %v", err)
	}
	input := MintAgentRunTokenInput{Agent: "issue-investigator", Scope: job.Scope, ExecutionID: job.Execution}
	rotated, _, err := restarted.MintSourceRunToken(ctx, input, f.spec, job)
	if err != nil {
		t.Fatal(err)
	}
	f.run.Token = rotated.ID
	f.write(t, 0)
	if err = restarted.RevokeSourceRun(ctx, l); err != nil {
		t.Fatal(err)
	}
	if _, err = f.s.SourceRunForJob(ctx, f.spec, job, next); err == nil {
		t.Fatal("grant survived revocation")
	}
	if _, err = f.s.ReadProposal(ctx, f.run, f.id, 1); err != ErrSourceForbidden {
		t.Fatalf("revoked grant read: %v", err)
	}
	if err = f.s.AdvanceSourceRun(ctx, l, uuid.NewString()); err == nil {
		t.Fatal("tombstone bypassed")
	}
	if row, secret, err := f.s.MintSourceRunToken(ctx, input, f.spec, job); err == nil || row != nil || secret != "" {
		t.Fatal("rotation after revocation")
	}
	if sub, err := f.s.ReserveSourceSubmission(ctx, l); err == nil || sub != (SourceSubmission{}) {
		t.Fatal("revoked reservation recovered")
	}
}

func TestSourceRunGrantIncompleteRestore(t *testing.T) {
	for _, state := range []string{"job-only", "missing-grant", "incomplete-rotation"} {
		t.Run(state, func(t *testing.T) {
			ctx := WithSourceRecheck(t.Context(), func() bool { return true })
			var f sourceFixture
			var job SourceJob
			var err error
			if state == "incomplete-rotation" {
				f = newSource(t)
				job, err = f.s.SourceJobForToken(ctx, f.run.Token)
			} else {
				f = unadmittedSource(t)
				job = fixtureJob(f.run.Execution, "investigate", f.reserve(t, "investigate"))
				_, err = f.s.pool.Exec(ctx, `INSERT INTO source_jobs(execution_id,scope,item_id,workflow_uid,pod_uid)
 VALUES ($1,$2,$3,$4,$5)`, job.Execution, job.Scope, f.spec.Item, job.WorkflowUID, job.PodUID)
			}
			if err != nil {
				t.Fatal(err)
			}
			if state != "job-only" {
				_, err = f.s.pool.Exec(ctx, `INSERT INTO source_job_tokens(token_id,execution_id,scope,item_id,workflow_uid,pod_uid)
 VALUES ($1,$2,$3,$4,$5,$6)`, uuid.NewString(), job.Execution, job.Scope, f.spec.Item, job.WorkflowUID, job.PodUID)
				if err != nil {
					t.Fatal(err)
				}
			}
			if state == "incomplete-rotation" {
				if b, err := f.s.ResolveSource(ctx, f.run); err != ErrSourceForbidden || b.ID != "" {
					t.Errorf("surviving token resolved a partial admission: %v", err)
				}
				files := sourceFiles()
				if v, err := f.s.WriteProposal(ctx, f.run, f.id, 0, files, proposalcontent.Digest(files)); err != ErrSourceForbidden || v.Files != nil {
					t.Errorf("surviving token published after incomplete restore: %v", err)
				}
			}
			if got, err := f.s.SourceRunForJob(ctx, f.spec, job, f.launch(job.Scope).FirstRun); err != ErrSourceForbidden || got != (SourceRunGrant{}) {
				t.Fatalf("partial job granted access: %v", err)
			}
			in := MintAgentRunTokenInput{Agent: "issue-investigator", Scope: job.Scope, ExecutionID: job.Execution}
			if row, secret, err := f.s.MintSourceRunToken(ctx, in, f.spec, job); err != ErrSourceForbidden || row != nil || secret != "" {
				t.Fatalf("rotation covered up missing provenance: %v", err)
			}
		})
	}
}

func TestSourceJobImplementationRunPin(t *testing.T) {
	for _, tc := range []string{"late-exchange", "rotation", "reserved-on-successor", "incomplete-investigation", "incomplete-implementation", "orphan-implementation"} {
		t.Run(tc, func(t *testing.T) {
			ctx := WithSourceRecheck(t.Context(), func() bool { return true })
			f := newSource(t)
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
			launch := f.launch("implement")
			next := uuid.NewString()
			advance := func() {
				t.Helper()
				if err := f.s.AdvanceSourceRun(ctx, f.launch("investigate"), next); err != nil {
					t.Fatal(err)
				}
				launch.CurrentRun = next
			}
			if tc == "reserved-on-successor" {
				advance()
			}
			sub, err := f.s.ReserveSourceSubmission(ctx, launch)
			if err != nil || !sub.Create {
				t.Fatalf("reserve implementation: %v", err)
			}
			job := fixtureJob(launch.Execution, launch.Scope, sub.Workflow)
			input := MintAgentRunTokenInput{Agent: "implementer", Scope: job.Scope, ExecutionID: job.Execution}
			if tc == "orphan-implementation" {
				// Simulate a surviving bearer without its job and token links.
				if _, _, err = f.s.mintAgentRunToken(ctx, f.s.pool, input); err != nil {
					t.Fatal(err)
				}
				if row, secret, err := f.s.MintSourceRunToken(ctx, input, f.spec, job); err != ErrSourceForbidden || row != nil || secret != "" {
					t.Errorf("replacement admitted after partial restore: %v", err)
				}
				if err := f.s.RevokeSourceRun(ctx, f.launch("investigate")); err != nil {
					t.Fatal(err)
				}
				return
			}
			if tc != "late-exchange" {
				row, _, err := f.s.MintSourceRunToken(ctx, input, f.spec, job)
				if err != nil {
					t.Fatal(err)
				}
				run := f.run
				run.Token, run.Scope = row.ID, job.Scope
				if got, err := f.s.ReadProposal(ctx, run, f.id, 1); err != nil || got.Digest != p.Digest {
					t.Fatalf("authorized implementation read: %v", err)
				}
				if tc == "reserved-on-successor" {
					return
				}
				if tc == "incomplete-investigation" || tc == "incomplete-implementation" {
					partial := job
					if tc == "incomplete-investigation" {
						partial, err = f.s.SourceJobForToken(ctx, f.run.Token)
						if err != nil {
							t.Fatal(err)
						}
					}
					if _, err = f.s.pool.Exec(ctx, `INSERT INTO source_job_tokens(token_id,execution_id,scope,item_id,workflow_uid,pod_uid)
 VALUES ($1,$2,$3,$4,$5,$6)`, uuid.NewString(), partial.Execution, partial.Scope, f.spec.Item, partial.WorkflowUID, partial.PodUID); err != nil {
						t.Fatal(err)
					}
					for _, role := range []ProposalRun{f.run, run} {
						if got, err := f.s.ReadProposal(ctx, role, f.id, 1); err != ErrSourceForbidden || got.Files != nil {
							t.Errorf("cross-role partial history authorized %s: %v", role.Scope, err)
						}
					}
					if row, secret, err := f.s.MintSourceRunToken(ctx, input, f.spec, job); err != ErrSourceForbidden || row != nil || secret != "" {
						t.Errorf("partial history allowed implementation rotation: %v", err)
					}
					if err := f.s.AdvanceSourceRun(ctx, f.launch("investigate"), next); err != ErrSourceForbidden {
						t.Errorf("partial history advanced grant: %v", err)
					}
					if err := f.s.RevokeSourceRun(ctx, f.launch("investigate")); err != nil {
						t.Fatalf("partial admission prevented revocation: %v", err)
					}
					return
				}
			}
			advance()
			if row, secret, err := f.s.MintSourceRunToken(ctx, input, f.spec, job); err != ErrSourceForbidden || row != nil || secret != "" {
				t.Errorf("old implementation inherited successor authorization: %v", err)
			}
			if replay, err := f.s.ReserveSourceSubmission(ctx, launch); err != ErrSourceForbidden || replay != (SourceSubmission{}) {
				t.Errorf("successor reused old implementation: %v", err)
			}
		})
	}
}

func TestSourceRunGrantRace(t *testing.T) {
	f := newSource(t)
	l := f.launch("investigate")
	ctx := WithSourceRecheck(t.Context(), func() bool { return true })
	var calls int
	revoked := WithSourceRecheck(t.Context(), func() bool { calls++; return calls == 1 })
	if err := f.s.AdvanceSourceRun(revoked, l, uuid.NewString()); err != ErrSourceForbidden {
		t.Fatalf("policy rollback: %v", err)
	}
	for _, field := range []string{"namespace", "queue", "workflow", "binding", "first", "scope", "tenant"} {
		bad := l
		switch field {
		case "namespace":
			bad.Namespace = "other"
		case "queue":
			bad.TaskQueue = "other"
		case "workflow":
			bad.WorkflowType = "other"
		case "binding":
			bad.Binding = "sb_0000000000000000"
		case "first":
			bad.FirstRun = uuid.NewString()
		case "scope":
			bad.Scope = "implement"
		case "tenant":
			bad.Spec.Tenant += "x"
		}
		if err := f.s.AdvanceSourceRun(ctx, bad, uuid.NewString()); err == nil {
			t.Fatalf("accepted %s change", field)
		}
	}
	results := make(chan error, 8)
	for range cap(results) {
		go func() { results <- f.s.AdvanceSourceRun(ctx, l, uuid.NewString()) }()
	}
	wins := 0
	for range cap(results) {
		switch err := <-results; err {
		case nil:
			wins++
		case ErrSourceForbidden:
		default:
			t.Fatal(err)
		}
	}
	if wins != 1 {
		t.Fatalf("successors: %d", wins)
	}
	if _, err := f.s.pool.Exec(ctx, "DELETE FROM source_run_grants WHERE execution_id=$1", l.Execution); err == nil {
		t.Fatal("mutable grant")
	}
}

func TestSourceRunGrantDepth(t *testing.T) {
	f := newSource(t)
	l := f.launch("investigate")
	ctx := WithSourceRecheck(t.Context(), func() bool { return true })
	for range 16 {
		next := uuid.NewString()
		if err := f.s.AdvanceSourceRun(ctx, l, next); err != nil {
			t.Fatal(err)
		}
		l.CurrentRun = next
	}
	if err := f.s.AdvanceSourceRun(ctx, l, uuid.NewString()); err != ErrSourceForbidden {
		t.Fatalf("limit: %v", err)
	}
	if err := f.s.RevokeSourceRun(ctx, l); err != nil {
		t.Fatalf("could not revoke at bound: %v", err)
	}
}

func TestSourceRunGrantRevokeRace(t *testing.T) {
	f := newSource(t)
	l := f.launch("investigate")
	ctx := WithSourceRecheck(t.Context(), func() bool { return true })
	job, err := f.s.SourceJobForToken(ctx, f.run.Token)
	if err != nil {
		t.Fatal(err)
	}
	next := uuid.NewString()
	changed := make(chan error, 1)
	go func() { changed <- f.s.AdvanceSourceRun(ctx, l, next) }()
	if err = f.s.RevokeSourceRun(ctx, l); err != nil {
		t.Fatal(err)
	}
	if err = <-changed; err != nil && err != ErrSourceForbidden {
		t.Fatal(err)
	}
	for _, run := range []string{l.FirstRun, next} {
		if _, err = f.s.SourceRunForJob(ctx, f.spec, job, run); err == nil {
			t.Fatal("grant after revoke race")
		}
	}
}

// A request that started before revocation must recheck under the execution
// lock even if its file-backed policy and bearer remain unchanged.
func TestSourceRunGrantRevokeBeforeWriteLock(t *testing.T) {
	f := newSource(t)
	ctx := t.Context()
	started, resume := make(chan struct{}), make(chan struct{})
	first := true
	blocked := WithSourceRecheck(ctx, func() bool {
		if first {
			first = false
			close(started)
			select {
			case <-resume:
			case <-ctx.Done():
				return false
			}
		}
		return true
	})
	done := make(chan error, 1)
	go func() {
		files := sourceFiles()
		_, err := f.s.WriteProposal(blocked, f.run, f.id, 0, files, proposalcontent.Digest(files))
		done <- err
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("write finished before authorization: %v", err)
	}
	err := f.s.RevokeSourceRun(WithSourceRecheck(ctx, func() bool { return true }), f.launch("investigate"))
	close(resume)
	if writeErr := <-done; err != nil || writeErr != ErrSourceForbidden {
		t.Fatalf("revoke=%v write=%v", err, writeErr)
	}
	var count int
	if err = f.s.pool.QueryRow(ctx, "SELECT count(*) FROM source_proposals WHERE binding_id=$1", f.id).Scan(&count); err != nil || count != 0 {
		t.Fatalf("stale write persisted: %d %v", count, err)
	}
}

func TestSourceMissingReservedSuccessor(t *testing.T) {
	ctx := WithSourceRecheck(t.Context(), func() bool { return true })
	f := newSource(t)
	l := f.launch("investigate")
	_, err := f.s.pool.Exec(ctx, `INSERT INTO source_submissions(execution_id,scope,binding_id,temporal_namespace,first_run,workflow,reserved_run)
 VALUES($1,'implement',$2,$3,$4,$5,$6)`, l.Execution, l.Binding, l.Namespace, l.FirstRun, "mctl-agents-private-implement-"+uuid.NewString()[:8], uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.s.ResolveSource(ctx, f.run); err != ErrSourceForbidden {
		t.Errorf("restored predecessor admitted: %v", err)
	}
	if err = f.s.AdvanceSourceRun(ctx, l, uuid.NewString()); err != ErrSourceForbidden {
		t.Errorf("advanced incomplete history: %v", err)
	}
	if err = f.s.RevokeSourceRun(ctx, l); err != nil {
		t.Fatal(err)
	}
}

func TestSourceOrdinaryTokenDoesNotDisableJob(t *testing.T) {
	ctx := WithSourceRecheck(t.Context(), func() bool { return true })
	f := newSource(t)
	job, err := f.s.SourceJobForToken(ctx, f.run.Token)
	if err != nil {
		t.Fatal(err)
	}
	in := MintAgentRunTokenInput{Agent: "issue-investigator", Scope: job.Scope, ExecutionID: job.Execution}
	for _, generic := range []MintAgentRunTokenInput{in, {Agent: "implementer", Scope: "implement", ExecutionID: job.Execution}} {
		if row, secret, err := f.s.MintAgentRunToken(ctx, generic); err != ErrSourceForbidden || row != nil || secret != "" {
			t.Errorf("generic mint accepted for %s: %v", generic.Scope, err)
		}
	}
	if _, err = f.s.ResolveSource(ctx, f.run); err != nil {
		t.Errorf("ordinary token disabled job: %v", err)
	}
	if _, _, err = f.s.MintSourceRunToken(ctx, in, f.spec, job); err != nil {
		t.Errorf("rotation failed: %v", err)
	}
	if err = f.s.AdvanceSourceRun(ctx, f.launch("investigate"), uuid.NewString()); err != nil {
		t.Errorf("advance failed: %v", err)
	}
}

func TestSourceLateFirstInvestigationExchange(t *testing.T) {
	ctx := WithSourceRecheck(t.Context(), func() bool { return true })
	f := unadmittedSource(t)
	job := fixtureJob(f.run.Execution, "investigate", f.reserve(t, "investigate"))
	if err := f.s.AdvanceSourceRun(ctx, f.launch("investigate"), uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	in := MintAgentRunTokenInput{Agent: "issue-investigator", Scope: job.Scope, ExecutionID: job.Execution}
	if row, secret, err := f.s.MintSourceRunToken(ctx, in, f.spec, job); err != ErrSourceForbidden || row != nil || secret != "" {
		t.Errorf("late first exchange accepted: %v", err)
	}
}

func TestSourceLostRotationLinks(t *testing.T) {
	ctx := WithSourceRecheck(t.Context(), func() bool { return true })
	f := newSource(t)
	in := MintAgentRunTokenInput{Agent: "issue-investigator", Scope: "investigate", ExecutionID: f.run.Execution}
	// Fixture only: restore just the bearer while an older rotation remains intact.
	if _, _, err := f.s.mintAgentRunToken(ctx, f.s.pool, in); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.ResolveSource(ctx, f.run); err != ErrSourceForbidden {
		t.Errorf("partial rotation accepted: %v", err)
	}
	if err := f.s.RevokeSourceRun(ctx, f.launch("investigate")); err != nil {
		t.Fatal(err)
	}
}
