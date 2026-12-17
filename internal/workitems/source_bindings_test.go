package workitems

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mctlhq/mctl-api/internal/proposalcontent"
)

func TestSourceDigest(t *testing.T) {
	// Same bytes as mctlhq/mctl-agents tests/test_proposal_digest_remote.py,
	// pinned by tests/fixtures/proposal-store-s1.json in #1215.
	f := sourceFiles()
	const want = "sha256:8aa09ba58c418ad07776b2486cc4c1dfadde3a7a74d5a282bcf5734a4fe46992"
	if !validFiles(f, want) {
		t.Fatal("shared digest")
	}
	f["tasks.md"] = []byte("a\x00b")
	if !validFiles(f, proposalcontent.Digest(f)) {
		t.Error("NUL is valid UTF-8")
	}
	f["tasks.md"] = []byte{0xff}
	if validFiles(f, proposalcontent.Digest(f)) {
		t.Fatal("invalid UTF-8 accepted")
	}
	f = sourceFiles()
	f["proposed-content.md"] = []byte{}
	if validFiles(f, want) {
		t.Fatal("absent and empty conflated")
	}
	f["unexpected"] = []byte("x")
	if validFiles(f, proposalcontent.Digest(f)) {
		t.Fatal("unexpected file")
	}
	delete(f, "unexpected")
	delete(f, "requirements.md")
	if validFiles(f, proposalcontent.Digest(f)) {
		t.Fatal("partial content")
	}
	f["requirements.md"] = make([]byte, 256<<10)
	if validFiles(f, proposalcontent.Digest(f)) {
		t.Fatal("oversized")
	}
}
func sourceFiles() map[string][]byte {
	return map[string][]byte{"requirements.md": []byte("# R\né \r\n"), "design.md": {}, "tasks.md": []byte("- [ ] one\n")}
}

type sourceFixture struct {
	s    *Store
	spec SourceSpec
	id   string
	run  ProposalRun
	wf   string
}

func newSource(t *testing.T) sourceFixture {
	t.Helper()
	f := unadmittedSource(t)
	row, _, err := f.s.MintSourceRunToken(t.Context(), MintAgentRunTokenInput{Agent: "issue-investigator", Scope: "investigate", ExecutionID: f.run.Execution}, f.spec, fixtureJob(f.run.Execution, "investigate", f.reserve(t, "investigate")))
	if err != nil {
		t.Fatal(err)
	}
	f.run.Token = row.ID
	return f
}

func unadmittedSource(t *testing.T) sourceFixture {
	t.Helper()
	ctx := t.Context()
	s := newStoreForTest(t)
	ddl, err := os.ReadFile("source_bindings.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.pool.Exec(ctx, string(ddl)); err != nil {
		t.Fatal(err)
	}
	item := open(t, s, CreateInput{})
	n := time.Now().UnixNano()
	wf := fmt.Sprintf("dev-loop-mctlhq-example-%d", n)
	e, _, err := s.AttachExecution(ctx, ExecutionInput{Mutation: as("service:mctl-agent"), WorkItemID: item.ID, Engine: EngineTemporal, EngineRef: wf + "#request", Phase: PhaseRunning})
	if err != nil {
		t.Fatal(err)
	}
	spec := SourceSpec{IssueURL: fmt.Sprintf("https://github.com/mctlhq/example/issues/%d", n), IssueRepoID: 1, Item: item.ID, Tenant: item.Tenant, Provider: "forgejo", Host: "git.mctl.ai", Owner: "fixture", Repo: "private-canary", RepoID: 2, Branch: "main", Reviewer: "reviewer"}
	id, err := s.BindSource(ctx, spec, "operator", strings.Repeat("a", 40), 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	return sourceFixture{s, spec, id, ProposalRun{"", e.ID, item.ID, "investigate", spec}, wf}
}

func (f sourceFixture) write(t *testing.T, v int64) ProposalVersion {
	t.Helper()
	files := sourceFiles()
	p, err := f.s.WriteProposal(t.Context(), f.run, f.id, v, files, proposalcontent.Digest(files))
	if err != nil || p.Version != v+1 || p.Status != "proposed" {
		t.Fatalf("write: %v", err)
	}
	return p
}
func TestSourceLifecycle(t *testing.T) {
	f := newSource(t)
	ctx := t.Context()
	bind := func(s SourceSpec) error {
		_, err := f.s.BindSource(ctx, s, "operator", strings.Repeat("b", 40), 1, 2)
		return err
	}
	if id, found, err := f.s.SourceIndex(ctx, f.spec); err != nil || !found || id != f.id {
		t.Fatalf("lookup %v", err)
	}
	if bind(f.spec) != ErrSourceExists {
		t.Fatal("second binding")
	}
	bad := f.spec
	bad.Host = "unknown.invalid"
	if bind(bad) != ErrSourceForbidden {
		t.Fatal("unknown host")
	}
	bad = f.spec
	bad.RepoID++
	if bind(bad) != ErrSourceForbidden {
		t.Fatal("repo id")
	}
	bad = f.spec
	bad.Tenant = "other"
	if bind(bad) != ErrSourceForbidden {
		t.Fatal("tenant mismatch")
	}
	p := f.write(t, 0)
	if _, err := f.s.ReadProposal(ctx, f.run, f.id, 2); err != ErrVersionAbsent {
		t.Fatal(err)
	}
	for _, field := range []string{"execution", "item", "token", "scope"} {
		r := f.run
		switch field {
		case "execution":
			r.Execution = "other"
		case "item":
			r.Item = "other"
		case "scope":
			r.Scope = "implement"
		case "token":
			r.Token = "other"
		}
		if _, err := f.s.ReadProposal(ctx, r, f.id, 2); err != ErrSourceForbidden {
			t.Fatalf("%s: %v", field, err)
		}
		if _, err := f.s.WriteProposal(ctx, r, f.id, 1, p.Files, p.Digest); err != ErrSourceForbidden {
			t.Fatalf("write %s: %v", field, err)
		}
	}
	if _, err := f.s.WriteProposal(ctx, f.run, f.id, 1, p.Files, "wrong"); err != ErrSourceInvalid {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	for range 2 {
		go func() { _, err := f.s.WriteProposal(ctx, f.run, f.id, 1, p.Files, p.Digest); results <- err }()
	}
	a, b := <-results, <-results
	if a == nil {
		a, b = b, a
	}
	if a != ErrSourceConflict || b != nil {
		t.Fatalf("CAS %v %v", a, b)
	}
	if _, err := f.s.pool.Exec(ctx, "UPDATE source_proposals SET digest='wrong' WHERE binding_id=$1", f.id); err == nil {
		t.Fatal("mutable version")
	}
	// Base the cutoff on the database timestamp, independent of the
	// clock skew between a local test process and its database container.
	var cutoff time.Time
	if err := f.s.pool.QueryRow(ctx, "SELECT max(created_at) + interval '1 second' FROM source_proposals WHERE binding_id=$1", f.id).Scan(&cutoff); err != nil {
		t.Fatal(err)
	}
	f.s.now = func() time.Time { return cutoff }
	if err := f.s.ArchiveSourceVersions(ctx, "sb_0000000000000000", cutoff); err != ErrSourceUnknown {
		t.Errorf("missing archive target: %v", err)
	}
	if err := f.s.ArchiveSourceVersions(ctx, f.id, cutoff); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.ReadProposal(ctx, f.run, f.id, 1); err != ErrSourceUnknown {
		t.Fatal(err)
	}
	if p, err := f.s.ReadProposal(ctx, f.run, f.id, 0); err != nil || p.Version != 2 {
		t.Fatal("head lost")
	}
	if err := f.s.RevokeSource(ctx, f.id, "operator"); err != nil {
		t.Fatal(err)
	}
	if err := f.s.ArchiveSourceVersions(ctx, f.id, cutoff); err != nil {
		t.Fatal(err)
	}
	if err := f.s.RevokeSource(ctx, f.id, "operator"); err != nil {
		t.Errorf("retry: %v", err)
	}
	if bind(f.spec) != ErrSourceExists {
		t.Fatal("rebound tombstone")
	}
	if _, err := f.s.ReadProposal(ctx, f.run, f.id, 2); err != ErrSourceUnknown {
		t.Fatal(err)
	}
	if _, err := f.s.WriteProposal(ctx, f.run, f.id, 2, p.Files, p.Digest); err != ErrSourceUnknown {
		t.Fatal(err)
	}
}

func TestSourceGrant(t *testing.T) {
	for _, tc := range []string{"approve", "deny", "stale", "digest", "revoked", "rollback", "reviewer", "attempt-gap", "slow-clock"} {
		t.Run(tc, func(t *testing.T) {
			f := newSource(t)
			ctx := t.Context()
			p := f.write(t, 0)
			in := approvalInput(f.s, f.id)
			in.ActionKind = "mctl-agents-approve"
			in.WorkItemID = f.run.Item
			in.ExecutionID = f.run.Execution
			in.AllowSource = func(spec SourceSpec) bool { return spec == f.spec }
			in.Target = SourceTarget(f.id, 1)
			in.ArtifactHash = p.Digest
			if tc == "digest" {
				in.ArtifactHash = "sha256:" + strings.Repeat("0", 64)
				if _, created, err := f.s.CreateActionApproval(ctx, in); err != ErrSourceForbidden || created {
					t.Errorf("bad digest accepted: %v", err)
				}
				if _, err := f.s.ReadProposal(ctx, f.run, f.id, 1); err != nil {
					t.Fatalf("invalid grant poisoned version: %v", err)
				}
				return
			}
			var prior string
			if tc == "approve" {
				prior = createApproval(t, f.s, in).ID
				in.IdempotencyKey += "-replacement"
			}
			a := createApproval(t, f.s, in)
			decision := ActionDecisionInput{ID: a.ID, Decision: DecisionApprove, DecidedBy: "github:alice", DecidedByPrincipalID: "reviewer", ContextDigest: "strong"}
			if tc == "deny" {
				decision.Decision = DecisionDeny
			}
			if _, err := f.s.DecideActionApproval(ctx, decision); !errors.Is(err, ErrSourceForbidden) {
				t.Fatalf("generic approval: %v", err)
			}
			if _, err := f.s.ProposalForDecision(ctx, a.ID, f.wf, a.Target, "other", f.spec); err == nil {
				t.Fatal("wrong reviewer")
			}
			if _, err := f.s.ProposalForDecision(ctx, a.ID, f.wf, a.Target, "reviewer", f.spec); err != nil {
				t.Fatalf("review: %v", err)
			}
			switch tc {
			case "slow-clock":
				f.s.now = func() time.Time { return a.CreatedAt.Add(-time.Second) }
			case "attempt-gap":
				if _, err := f.s.pool.Exec(ctx, "UPDATE work_item_executions SET attempt=2 WHERE id=$1", f.run.Execution); err != nil {
					t.Fatal(err)
				}
				if _, err := f.s.ProposalForDecision(ctx, a.ID, f.wf, a.Target, "reviewer", f.spec); err == nil {
					t.Error("review with missing attempt")
				}
			case "reviewer":
				decision.DecidedByPrincipalID = "other"
			case "revoked":
				if err := f.s.RevokeSource(ctx, f.id, "operator"); err != nil {
					t.Fatal(err)
				}
			case "stale":
				f.write(t, 1)
			case "rollback":
				// Force the grant UPDATE to fail after inserting its disposition.
				decision.AuthorityBasis = "invalid\x00text"
			}
			_, err := f.s.DecideSourceProposal(ctx, decision, f.wf, a.Target, f.spec)
			success := tc == "approve" || tc == "deny"
			if (err == nil) != success {
				t.Fatalf("decision: %v", err)
			}
			var status string
			if err := f.s.pool.QueryRow(ctx, `SELECT coalesce((SELECT status FROM source_dispositions WHERE binding_id=$1),'proposed')`, f.id).Scan(&status); err != nil {
				t.Fatal(err)
			}
			current, err := f.s.ActionApproval(ctx, a.ID)
			if err != nil {
				t.Fatal(err)
			}
			want, grant := "proposed", ApprovalPending
			if tc == "approve" {
				want, grant = "accepted", ApprovalApproved
			}
			if tc == "deny" {
				want, grant = "rejected", ApprovalDenied
			}
			if success {
				workflow := "mctl-agents-private-implement-01234567"
				if tc == "deny" {
					if _, denyErr := f.s.ReserveSourceSubmission(WithSourceRecheck(ctx, func() bool { return true }), f.launch("implement")); denyErr != ErrSourceForbidden {
						t.Fatalf("reserve after denial: %v", denyErr)
					}
				} else {
					workflow = f.reserve(t, "implement")
				}
				token, _, err := f.s.MintSourceRunToken(ctx, MintAgentRunTokenInput{Agent: "implementer", Scope: "implement", ExecutionID: f.run.Execution}, f.spec, fixtureJob(f.run.Execution, "implement", workflow))
				if tc == "deny" {
					if err != ErrSourceForbidden || token != nil {
						t.Fatal("implementer admitted after denial")
					}
				} else if err != nil {
					t.Fatal(err)
				}
				run := f.run
				run.Scope = "implement"
				if token != nil {
					run.Token = token.ID
				}
				for _, v := range []int64{0, 1, 2} {
					got, err := f.s.ReadProposal(ctx, run, f.id, v)
					if tc == "approve" && v != 2 {
						if err != nil || got.Digest != p.Digest || got.Status != "accepted" {
							t.Fatalf("accepted read %d: %v", v, err)
						}
					} else if err != ErrSourceForbidden || got.Files != nil {
						t.Fatalf("disclosed version %d: %v", v, err)
					}
				}
			}
			if tc == "approve" {
				if _, err := f.s.pool.Exec(ctx, "UPDATE action_approval_requests SET created_at=$2 WHERE id=$1", prior, a.CreatedAt.Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				if got, err := f.s.ReadProposal(ctx, f.run, f.id, 1); err != ErrSourceUnknown || got.Files != nil {
					t.Errorf("accepted a stale decision: %v", err)
				}
				if _, err := f.s.pool.Exec(ctx, "UPDATE action_approval_requests SET created_at=$2 WHERE id=$1", prior, a.CreatedAt.Add(-time.Second)); err != nil {
					t.Fatal(err)
				}
				if _, err := f.s.pool.Exec(ctx, "UPDATE action_approval_requests SET decided_by_principal_id='wrong' WHERE id=$1", a.ID); err != nil {
					t.Fatal(err)
				}
				if got, err := f.s.ReadProposal(ctx, f.run, f.id, 1); err != ErrSourceUnknown || got.Files != nil {
					t.Errorf("changed reviewer: %v", err)
				}
			}
			if status != want || current.State != grant {
				t.Fatalf("partial decision %s %s", status, current.State)
			}
		})
	}
}

func TestSourceReviewExpiresWhileWaiting(t *testing.T) {
	f := newSource(t)
	p := f.write(t, 0)
	in := approvalInput(f.s, f.id)
	in.ActionKind = "mctl-agents-approve"
	in.AllowSource = func(spec SourceSpec) bool { return spec == f.spec }
	in.Target = SourceTarget(f.id, 1)
	in.WorkItemID = f.run.Item
	in.ExecutionID = f.run.Execution
	in.ArtifactHash = p.Digest
	a := createApproval(t, f.s, in)
	// Simulate a fresh grant on the initial lookup and expiry by the
	// time the transaction has acquired its remaining locks.
	reads := 0
	f.s.now = func() time.Time {
		reads++
		if reads == 1 {
			return a.ExpiresAt.Add(-time.Second)
		}
		return a.ExpiresAt
	}
	out, err := f.s.ProposalForDecision(t.Context(), a.ID, f.wf, a.Target, f.spec.Reviewer, f.spec)
	if err == nil || out.Files != nil {
		t.Fatal("expired while waiting but content was returned")
	}
}

func TestSourceRunIsolation(t *testing.T) {
	for _, populated := range []bool{false, true} {
		t.Run(fmt.Sprintf("populated=%t", populated), func(t *testing.T) {
			f := newSource(t)
			ctx := t.Context()
			if populated {
				f.write(t, 0)
			}
			files := sourceFiles()
			in := ExecutionInput{Mutation: as("service:mctl-agent"), WorkItemID: f.spec.Item, Engine: EngineTemporal, EngineRef: f.wf + "#request", Phase: PhaseSucceeded}
			if _, _, err := f.s.AttachExecution(ctx, in); err != nil {
				t.Fatal(err)
			}
			in.EngineRef = f.wf + "#next"
			in.Phase = PhaseRunning
			next, _, err := f.s.AttachExecution(ctx, in)
			if err != nil {
				t.Fatal(err)
			}
			token, _, err := f.s.MintAgentRunToken(ctx, MintAgentRunTokenInput{Agent: "issue-investigator", Scope: "investigate", ExecutionID: next.ID})
			if err != nil {
				t.Fatal(err)
			}
			r := f.run
			r.Token = token.ID
			r.Execution = next.ID
			if got, err := f.s.ResolveSource(ctx, r); err != ErrSourceForbidden || got.ID != "" {
				t.Error("released another execution's binding")
			}
			for _, v := range []int64{0, 1, 2, 999999} {
				if got, err := f.s.ReadProposal(ctx, r, f.id, v); err != ErrSourceForbidden || got.Files != nil {
					t.Errorf("other execution read version %d: %v", v, err)
				}
			}
			for _, base := range []int64{0, 1, 2, 999999} {
				if _, err := f.s.WriteProposal(ctx, r, f.id, base, files, proposalcontent.Digest(files)); err != ErrSourceForbidden {
					t.Errorf("version oracle at base %d: %v", base, err)
				}
			}
			if err := f.s.RevokeSource(ctx, f.id, "operator"); err != nil {
				t.Fatal(err)
			}
			if got, err := f.s.ResolveSource(ctx, r); err != ErrSourceForbidden || got.ID != "" {
				t.Errorf("revoked binding disclosed: %v", err)
			}
			for _, id := range []string{f.id, "sb_0000000000000000"} {
				if _, err := f.s.ReadProposal(ctx, r, id, 1); err != ErrSourceForbidden {
					t.Errorf("binding disclosed on read: %v", err)
				}
				if _, err := f.s.WriteProposal(ctx, r, id, 0, files, proposalcontent.Digest(files)); err != ErrSourceForbidden {
					t.Errorf("binding disclosed on write: %v", err)
				}
			}

		})
	}
}

func TestSourceRunExpiresAtLock(t *testing.T) {
	f := newSource(t)
	ctx := t.Context()
	p := f.write(t, 0)
	// The database sees a live token. The store clock at the point of
	// authorization after locking sees that the deadline has passed.
	f.s.now = func() time.Time { return time.Now().Add(7 * 24 * time.Hour) }
	if got, err := f.s.ResolveSource(ctx, f.run); err != ErrSourceForbidden || got.ID != "" {
		t.Error("released binding")
	}
	if got, err := f.s.ReadProposal(ctx, f.run, f.id, 1); err != ErrSourceForbidden || got.Files != nil {
		t.Error("released content")
	}
	if _, err := f.s.WriteProposal(ctx, f.run, f.id, 1, p.Files, p.Digest); err != ErrSourceForbidden {
		t.Error("published with expired token")
	}
}

func TestSourceIncompleteRestore(t *testing.T) {
	for _, scenario := range []string{"gap", "lost-disposition", "lost-grant", "pending", "lost-execution", "lost-revocation", "archive-gap", "bad-content", "bad-history", "mislinked", "intent", "kind", "target"} {
		t.Run(scenario, func(t *testing.T) {
			f := newSource(t)
			ctx := t.Context()
			files := sourceFiles()
			digest := proposalcontent.Digest(files)
			var err error
			base := int64(1)
			switch scenario {
			case "gap":
				base = 2
				_, err = f.s.pool.Exec(ctx, `INSERT INTO source_proposals(binding_id,version,execution_id,digest,files) VALUES($1,2,$2,$3,$4)`, f.id, f.run.Execution, digest, files)
			case "lost-revocation":
				f.write(t, 0)
				_, err = f.s.pool.Exec(ctx, "INSERT INTO source_archives(binding_id,version) VALUES($1,1)", f.id)
			case "archive-gap":
				// A time-based cutoff can legitimately skip a version if the
				// database clock steps backwards. Give all three versions the
				// same transaction timestamp so no cutoff could hide only v2.
				_, err = f.s.pool.Exec(ctx, `INSERT INTO source_proposals(binding_id,version,execution_id,digest,files)
 VALUES ($1,1,$2,$3,$4),($1,2,$2,$3,$4),($1,3,$2,$3,$4)`, f.id, f.run.Execution, digest, files)
				if err != nil {
					t.Fatal(err)
				}
				if got, err := f.s.ReadProposal(ctx, f.run, f.id, 0); err != nil || got.Version != 3 {
					t.Fatalf("invalid history before archival: %v", err)
				}
				base = 3
				_, err = f.s.pool.Exec(ctx, "INSERT INTO source_archives(binding_id,version) VALUES($1,2)", f.id)
			case "bad-history":
				base = 2
				_, err = f.s.pool.Exec(ctx, `INSERT INTO source_proposals(binding_id,version,execution_id,digest,files) VALUES($1,1,$2,$3,$4),($1,2,$2,$5,$4)`, f.id, f.run.Execution, "sha256:"+strings.Repeat("0", 64), files, digest)
			case "bad-content":
				_, err = f.s.pool.Exec(ctx, `INSERT INTO source_proposals(binding_id,version,execution_id,digest,files) VALUES($1,1,$2,$3,$4)`, f.id, f.run.Execution, "sha256:"+strings.Repeat("0", 64), files)
			case "lost-execution":
				_, err = f.s.pool.Exec(ctx, `INSERT INTO source_proposals(binding_id,version,execution_id,digest,files) VALUES($1,1,'missing',$2,$3)`, f.id, digest, files)
			case "lost-disposition", "pending", "mislinked", "intent", "kind", "target":
				f.write(t, 0)
				in := approvalInput(f.s, f.id)
				in.ActionKind = "mctl-agents-approve"
				in.WorkItemID = f.run.Item
				in.ExecutionID = f.run.Execution
				in.AllowSource = func(spec SourceSpec) bool { return spec == f.spec }
				in.Target = SourceTarget(f.id, 1)
				in.ArtifactHash = digest
				if scenario == "kind" || scenario == "target" {
					a := createApproval(t, f.s, in)
					if scenario == "kind" {
						_, err = f.s.pool.Exec(ctx, "UPDATE action_approval_requests SET action_kind='other' WHERE id=$1", a.ID)
					} else {
						_, err = f.s.pool.Exec(ctx, "UPDATE action_approval_requests SET target='other' WHERE id=$1", a.ID)
					}
					break
				}
				if scenario == "mislinked" || scenario == "intent" {
					a := createApproval(t, f.s, in)
					if scenario == "mislinked" {
						_, err = f.s.pool.Exec(ctx, "UPDATE action_approval_requests SET work_item_id='missing',target='source:other:1' WHERE id=$1", a.ID)
					} else {
						_, err = f.s.pool.Exec(ctx, "UPDATE action_approval_requests SET intent_hash='changed' WHERE id=$1", a.ID)
					}
					break
				}
				if scenario == "pending" {
					a := createApproval(t, f.s, in)
					_, err = f.s.pool.Exec(ctx, "UPDATE action_approval_requests SET target=$2 WHERE id=$1", a.ID, SourceTarget(f.id, 2))
					break
				}
				a := createApproval(t, f.s, in)
				_, err = f.s.pool.Exec(ctx, "UPDATE action_approval_requests SET state='approved',decided_at=now() WHERE id=$1", a.ID)
			case "lost-grant":
				f.write(t, 0)
				_, err = f.s.pool.Exec(ctx, `INSERT INTO source_dispositions(binding_id,version,approval_id,status) VALUES($1,1,$2,'accepted')`, f.id, f.id)
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, v := range []int64{0, 1, 3} {
				if got, err := f.s.ReadProposal(ctx, f.run, f.id, v); err != ErrSourceUnknown || got.Files != nil {
					t.Errorf("read %d: %v", v, err)
				}
			}
			if _, err := f.s.WriteProposal(ctx, f.run, f.id, base, files, digest); err != ErrSourceUnknown {
				t.Errorf("write: %v", err)
			}
		})
	}
}

func TestSourceOrphanGrant(t *testing.T) {
	f := newSource(t)
	ctx := t.Context()
	spec := f.spec
	spec.Item = open(t, f.s, CreateInput{}).ID
	spec.IssueURL = fmt.Sprintf("https://github.com/mctlhq/example/issues/%d", time.Now().UnixNano())
	in := approvalInput(f.s, spec.Item)
	in.WorkItemID = spec.Item
	in.Target = "fixture/restore"
	a := createApproval(t, f.s, in)
	if _, found, err := f.s.SourceIndex(ctx, spec); err != nil || found {
		t.Fatalf("unrelated valid grant: %v", err)
	}
	if _, err := f.s.pool.Exec(ctx, "UPDATE action_approval_requests SET action_kind='glovo.x' WHERE id=$1", a.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.SourceIndex(ctx, spec); err != ErrSourceUnknown {
		t.Errorf("reclassified grant: %v", err)
	}
	if _, err := f.s.pool.Exec(ctx, "UPDATE action_approval_requests SET action_kind='github.merge_pr',target='other' WHERE id=$1", a.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.SourceIndex(ctx, spec); err != ErrSourceUnknown {
		t.Errorf("drifted target: %v", err)
	}
	if _, err := f.s.pool.Exec(ctx, "UPDATE action_approval_requests SET target=$2,state='approved',decided_at=now() WHERE id=$1", a.ID, SourceTarget("sb_0000000000000000", 1)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.SourceIndex(ctx, spec); err != ErrSourceUnknown {
		t.Errorf("lookup: %v", err)
	}
	if _, err := f.s.BindSource(ctx, spec, "operator", strings.Repeat("a", 40), 1, 2); err != ErrSourceUnknown {
		t.Errorf("bind: %v", err)
	}
}

func TestSourceIndexDrift(t *testing.T) {
	f := newSource(t)
	ctx := t.Context()
	spec := f.spec
	n := time.Now().UnixNano()
	spec.IssueURL = fmt.Sprintf("https://github.com/mctlhq/example/issues/%d", n)
	spec.Item = open(t, f.s, CreateInput{}).ID
	b := SourceBinding{SourceSpec: spec, ID: fmt.Sprintf("sb_%016x", n), SHA: strings.Repeat("a", 40), Creator: "operator"}
	raw, seal := b.sealed()
	if _, err := f.s.pool.Exec(ctx, `INSERT INTO source_bindings(id,issue_url,issue_repo_id,issue_number,item_id,record,seal) VALUES($1,$2,99,$3,$4,$5,$6)`, b.ID, spec.IssueURL+"0", n, spec.Item, raw, seal); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.pool.Exec(ctx, `INSERT INTO source_revocations(binding_id,revoked_by) VALUES($1,'operator')`, b.ID); err != nil {
		t.Fatal(err)
	}
	spec.Item = open(t, f.s, CreateInput{}).ID
	if _, _, err := f.s.SourceIndex(ctx, spec); err != ErrSourceUnknown {
		t.Errorf("lookup: %v", err)
	}
	if _, err := f.s.BindSource(ctx, spec, "operator", b.SHA, 1, 2); err != ErrSourceUnknown {
		t.Errorf("rebind: %v", err)
	}
}

func TestSourcePublicExclusion(t *testing.T) {
	f := newSource(t)
	ctx := t.Context()
	for _, revoked := range []bool{false, true} {
		if revoked {
			if err := f.s.RevokeSource(ctx, f.id, "operator"); err != nil {
				t.Fatal(err)
			}
		}
		if err := f.s.CheckPublicApproval(ctx, "", "", f.wf, false); err != ErrSourceForbidden {
			t.Fatalf("legacy dispatch: %v", err)
		}
		in := approvalInput(f.s, f.id)
		in.ActionKind = "mctl-agents-approve"
		in.ExecutionID = f.run.Execution
		if _, _, err := f.s.CreateActionApproval(ctx, in); err != ErrSourceForbidden {
			t.Fatalf("public creation: %v", err)
		}
	}
	spec := f.spec
	spec.Item = open(t, f.s, CreateInput{}).ID
	spec.IssueURL = fmt.Sprintf("https://github.com/mctlhq/example/issues/%d", time.Now().UnixNano())
	in := approvalInput(f.s, spec.Item)
	in.ActionKind = "mctl-agents-approve"
	in.WorkItemID = spec.Item
	e, _, err := f.s.AttachExecution(ctx, ExecutionInput{Mutation: as("service:mctl-agent"), WorkItemID: spec.Item, Engine: EngineTemporal, EngineRef: spec.workflow() + "#public", Phase: PhaseSucceeded})
	if err != nil {
		t.Fatal(err)
	}
	in.ExecutionID = e.ID
	createApproval(t, f.s, in)
	if _, err := f.s.BindSource(ctx, spec, "operator", strings.Repeat("a", 40), 1, 2); err != ErrSourceForbidden {
		t.Fatalf("bound public approval: %v", err)
	}
	if err := f.s.CheckPublicApproval(ctx, spec.Item, e.ID, spec.workflow(), true); err != nil {
		t.Fatal(err)
	}
}

func TestSourceDispatchGuard(t *testing.T) {
	f := newSource(t)
	ctx := t.Context()
	if err := f.s.DispatchPublicApproval(ctx, f.wf, false, func() error { t.Error("bound signal"); return nil }); err != ErrSourceForbidden {
		t.Fatal(err)
	}
	spec := f.spec
	spec.Item = open(t, f.s, CreateInput{}).ID
	spec.IssueURL = fmt.Sprintf("https://github.com/mctlhq/example/issues/%d", time.Now().UnixNano())
	called := false
	err := f.s.DispatchPublicApproval(ctx, spec.workflow(), true, func() error {
		called = true
		if _, _, err := f.s.SourceIndex(ctx, spec); err != ErrSourceForbidden {
			t.Errorf("signal without durable reservation: %v", err)
		}
		return ErrSourceUnknown
	})
	if err != ErrSourceUnknown || !called {
		t.Fatalf("unbound signal: %v", err)
	}
	if _, _, err := f.s.SourceIndex(ctx, spec); err != ErrSourceForbidden {
		t.Errorf("rebound after signal: %v", err)
	}
	tx, err := f.s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SET LOCAL search_path=pg_catalog; CREATE TEMP TABLE action_approval_requests (target text,work_item_id text,execution_id text); CREATE TEMP TABLE work_item_executions (id text,work_item_id text,engine text,engine_ref text)"); err != nil {
		t.Fatal(err)
	}
	if err := checkPublicApproval(ctx, tx, "", "", f.wf, true); err != ErrSourceUnknown {
		t.Errorf("lost schema: %v", err)
	}
	if err := checkPublicApproval(ctx, tx, "", "", f.wf, false); err != nil {
		t.Errorf("pre-migration: %v", err)
	}
	f.s.requireSourceSchema = true
	if _, err := f.s.insertExecution(ctx, tx, as("service:mctl-agent"), f.spec.Item, EngineTemporal, "other#retry", PhaseRunning, "", 2, AttachPathAttach, time.Now()); err != ErrSourceUnknown {
		t.Fatalf("missing required schema: %v", err)
	}
	if _, err := tx.Exec(ctx, "CREATE TEMP TABLE source_submissions(execution_id text)"); err != nil {
		t.Fatal(err)
	}
	if err := checkPublicApproval(ctx, tx, "", "", f.wf, false); err != ErrSourceUnknown {
		t.Fatalf("surviving private reservation ignored: %v", err)
	}
	if _, err := tx.Exec(ctx, "DROP TABLE pg_temp.source_submissions; CREATE TEMP TABLE source_bindings(id text)"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := sourceIndex(ctx, tx, spec, 1); err != ErrSourceUnknown {
		t.Errorf("partial schema: %v", err)
	}
}

func TestSourceRouteLinks(t *testing.T) {
	f := newSource(t)
	ctx := t.Context()
	spec := f.spec
	spec.Item = open(t, f.s, CreateInput{}).ID
	n := time.Now().UnixNano()
	spec.IssueURL = fmt.Sprintf("https://github.com/mctlhq/example/issues/%d", n)
	wf := fmt.Sprintf("dev-loop-mctlhq-earlier-%d", n)
	if err := f.s.DispatchPublicApproval(ctx, wf, true, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.AttachExecution(ctx, ExecutionInput{Mutation: as("service:mctl-agent"), WorkItemID: spec.Item, Engine: EngineTemporal, EngineRef: wf + "#retry", Phase: PhaseSucceeded}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.SourceIndex(ctx, spec); err != ErrSourceForbidden {
		t.Errorf("late attachment: %v", err)
	}
	var reserved bool
	if err := f.s.pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM source_public_routes WHERE workflow=$1 AND item_id=$2)", wf, spec.Item).Scan(&reserved); err != nil || !reserved {
		t.Errorf("no durable item reservation: %v", err)
	}
	in := approvalInput(f.s, spec.Item)
	in.WorkItemID = spec.Item
	in.ExecutionID = "lost-" + spec.Item
	a := createApproval(t, f.s, in)
	if _, err := f.s.pool.Exec(ctx, "UPDATE action_approval_requests SET action_kind='mctl-agents-approve',target='source:missing:1' WHERE id=$1", a.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.s.DispatchPublicApproval(ctx, wf, true, func() error { t.Error("signalled despite surviving grant"); return nil }); err == nil {
		t.Error("lost grant link")
	}
	other := open(t, f.s, CreateInput{}).ID
	if _, _, err := f.s.AttachExecution(ctx, ExecutionInput{Mutation: as("service:mctl-agent"), WorkItemID: other, Engine: EngineTemporal, EngineRef: wf + "#later", Phase: PhaseRunning}); err == nil {
		t.Error("attached despite orphan grant")
	}
}

func TestSourceExclusiveAttachment(t *testing.T) {
	f := newSource(t)
	ctx := t.Context()
	other := open(t, f.s, CreateInput{}).ID
	in := ExecutionInput{Mutation: as("service:mctl-agent"), WorkItemID: other, Engine: EngineTemporal, EngineRef: f.wf + "#retry", Phase: PhaseSucceeded}
	if _, _, err := f.s.AttachExecution(ctx, in); err == nil {
		t.Error("attached private workflow to another item")
	}
	in.WorkItemID = f.spec.Item
	in.EngineRef = f.wf + "#request"
	if _, _, err := f.s.AttachExecution(ctx, in); err != nil {
		t.Fatal(err)
	}
	if err := f.s.DispatchPublicApproval(ctx, f.wf+"-public", true, func() error {
		in.EngineRef = f.wf + "-public#request"
		if _, _, err := f.s.AttachExecution(ctx, in); err == nil {
			t.Error("attached public workflow to private item")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSourceSharedHistory(t *testing.T) {
	f := newSource(t)
	ctx := t.Context()
	spec := f.spec
	spec.Item = open(t, f.s, CreateInput{}).ID
	spec.IssueURL = fmt.Sprintf("https://github.com/mctlhq/example/issues/%d", time.Now().UnixNano())
	wf := spec.workflow()
	for range 2 {
		if _, _, err := f.s.AttachExecution(ctx, ExecutionInput{Mutation: as("service:mctl-agent"), WorkItemID: spec.Item, Engine: EngineTemporal, EngineRef: wf + "#request", Phase: PhaseSucceeded}); err != nil {
			t.Fatal(err)
		}
		spec.Item = open(t, f.s, CreateInput{}).ID
	}
	if _, err := f.s.BindSource(ctx, spec, "operator", strings.Repeat("a", 40), 1, 2); err == nil {
		t.Fatal("bound a workflow shared across items")
	}
}

func TestSourceClosedBeforeBind(t *testing.T) {
	f := newSource(t)
	ctx := t.Context()
	spec := f.spec
	spec.Item = open(t, f.s, CreateInput{}).ID
	spec.IssueURL = fmt.Sprintf("https://github.com/mctlhq/example/issues/%d", time.Now().UnixNano())
	if _, _, err := f.s.SourceIndex(ctx, spec); err != nil {
		t.Fatal(err)
	}
	in := ExecutionInput{Mutation: as("service:mctl-agent"), WorkItemID: spec.Item, Engine: EngineTemporal, EngineRef: spec.workflow() + "#first", Phase: PhaseSucceeded}
	if _, _, err := f.s.AttachExecution(ctx, in); err != nil {
		t.Fatal(err)
	}
	in.EngineRef = spec.workflow() + "#retry"
	in.Phase = PhaseRunning
	if _, _, err := f.s.AttachExecution(ctx, in); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.BindSource(ctx, spec, "operator", strings.Repeat("a", 40), 1, 2); err != ErrSourceForbidden {
		t.Errorf("closed first attempt: %v", err)
	}
	if _, found, err := f.s.SourceIndex(ctx, spec); err != nil || found {
		t.Errorf("reserved after refusal: %v", err)
	}
}

func TestSourceIncompleteAdmission(t *testing.T) {
	f := newSource(t)
	ctx := t.Context()
	spec := f.spec
	spec.Item = open(t, f.s, CreateInput{}).ID
	spec.IssueURL = fmt.Sprintf("https://github.com/mctlhq/example/issues/%d", time.Now().UnixNano())
	in := ExecutionInput{Mutation: as("service:mctl-agent"), WorkItemID: spec.Item, Engine: EngineTemporal, EngineRef: spec.workflow() + "#first", Phase: PhaseRunning}
	e, _, err := f.s.AttachExecution(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.pool.Exec(ctx, "UPDATE work_item_executions SET attempt=2 WHERE id=$1", e.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.SourceIndex(ctx, spec); err == nil {
		t.Error("gap treated as free")
	}
	if _, err := f.s.BindSource(ctx, spec, "operator", strings.Repeat("a", 40), 1, 2); err == nil {
		t.Error("bound across gap")
	}
}

func TestSourceDedicatedIntent(t *testing.T) {
	for _, in := range []ActionIntent{
		GlovoIntent(GlovoBinding{ExecutionID: "exec", WorkItemID: "item", BasketFingerprint: "digest"}),
		GlovoBasketIntent(GlovoBasketBinding{BasketID: "basket", BasketFingerprint: "digest"}),
	} {
		a := ActionApprovalRequest{ExecutionID: in.ExecutionID, WorkItemID: in.WorkItemID, ActionKind: in.ActionKind, Target: in.Target, ArgsDigest: in.ArgsDigest, PolicyRuleID: in.PolicyRuleID, PolicyVersion: in.PolicyVersion, ArtifactHash: in.ArgsDigest, IntentHash: IntentHash(in)}
		if !matchesStoredIntent(&a) {
			t.Fatal("valid dedicated grant")
		}
		a.ArtifactHash = "other"
		if matchesStoredIntent(&a) {
			t.Fatal("changed duplicate fingerprint")
		}
	}
}

func TestSourceGrantCreationClock(t *testing.T) {
	f := newSource(t)
	p := f.write(t, 0)
	in := approvalInput(f.s, f.id)
	in.ActionKind = "mctl-agents-approve"
	in.Target = SourceTarget(f.id, 1)
	in.WorkItemID = f.run.Item
	in.ExecutionID = f.run.Execution
	in.ArtifactHash = p.Digest
	now := f.s.now().Truncate(time.Microsecond)
	f.s.now = func() time.Time { return now }
	in.AllowSource = func(spec SourceSpec) bool { return spec == f.spec }
	first := createApproval(t, f.s, in)
	p = f.write(t, 1)
	in.IdempotencyKey += "-second"
	in.Target = SourceTarget(f.id, 2)
	in.ArtifactHash = p.Digest
	now = first.CreatedAt
	if _, _, err := f.s.CreateActionApproval(t.Context(), in); err != ErrSourceConflict {
		t.Fatalf("equal timestamp: %v", err)
	}
	now = first.CreatedAt.Add(-time.Second)
	in.AllowSource = func(spec SourceSpec) bool {
		now = first.CreatedAt.Add(time.Second)
		return spec == f.spec
	}
	second := createApproval(t, f.s, in)
	if !second.CreatedAt.Equal(now) {
		t.Errorf("grant was timestamped before validation")
	}
	// A newer grant for another workflow must not supersede this execution.
	other := open(t, f.s, CreateInput{}).ID
	e, _, err := f.s.AttachExecution(t.Context(), ExecutionInput{Mutation: as("service:mctl-agent"), WorkItemID: other, Engine: EngineTemporal, EngineRef: f.wf + "-other#run", Phase: PhaseRunning})
	if err != nil {
		t.Fatal(err)
	}
	now = second.CreatedAt.Add(time.Second)
	unrelated := approvalInput(f.s, other)
	unrelated.WorkItemID, unrelated.ExecutionID, unrelated.ActionKind = other, e.ID, "mctl-agents-approve"
	if !createApproval(t, f.s, unrelated).CreatedAt.After(second.CreatedAt) {
		t.Fatal("expected a newer unrelated grant")
	}
	if _, err := f.s.ProposalForDecision(t.Context(), second.ID, f.wf, second.Target, f.spec.Reviewer, f.spec); err != nil {
		t.Errorf("newest grant: %v", err)
	}
	for _, stamp := range []time.Time{second.CreatedAt, second.CreatedAt.Add(time.Second)} {
		if _, err := f.s.pool.Exec(t.Context(), "UPDATE action_approval_requests SET created_at=$2 WHERE id=$1", first.ID, stamp); err != nil {
			t.Fatal(err)
		}
		if got, err := f.s.ReadProposal(t.Context(), f.run, f.id, 2); err != ErrSourceUnknown || got.Files != nil {
			t.Errorf("accepted reordered grant history: %v", err)
		}
	}
}

func TestSourceGrantPolicyAtCommit(t *testing.T) {
	f := newSource(t)
	p := f.write(t, 0)
	in := approvalInput(f.s, f.id)
	in.ActionKind = "mctl-agents-approve"
	in.Target = SourceTarget(f.id, 1)
	in.WorkItemID = f.run.Item
	in.ExecutionID = f.run.Execution
	in.ArtifactHash = p.Digest
	calls := 0
	in.AllowSource = func(spec SourceSpec) bool { calls++; return calls == 1 && spec == f.spec }
	if got, created, err := f.s.CreateActionApproval(t.Context(), in); err != ErrSourceForbidden || created || got != nil {
		t.Fatalf("revoked grant creation: %v", err)
	}
	calls = 0
	in.AllowSource = func(spec SourceSpec) bool { return spec == f.spec }
	createApproval(t, f.s, in)
	in.AllowSource = func(spec SourceSpec) bool { calls++; return calls == 1 && spec == f.spec }
	if got, _, err := f.s.CreateActionApproval(t.Context(), in); err != ErrSourceForbidden || got != nil {
		t.Fatalf("revoked replay: %v", err)
	}
}

func TestSourceExpiresDuringPolicyCheck(t *testing.T) {
	f := newSource(t)
	p := f.write(t, 0)
	now := f.s.now()
	f.s.now = func() time.Time { return now }
	late := func() context.Context {
		calls := 0
		now = time.Now()
		return WithSourceRecheck(t.Context(), func() bool {
			calls++
			if calls == 2 {
				now = now.Add(7 * 24 * time.Hour)
			}
			return true
		})
	}
	if _, err := f.s.ReadProposal(late(), f.run, f.id, 2); err != ErrSourceForbidden {
		t.Errorf("absence: %v", err)
	}
	if _, err := f.s.ReadProposal(late(), f.run, f.id, 1); err != ErrSourceForbidden {
		t.Errorf("content: %v", err)
	}
	if _, err := f.s.ResolveSource(late(), f.run); err != ErrSourceForbidden {
		t.Errorf("binding: %v", err)
	}
	if _, err := f.s.WriteProposal(late(), f.run, f.id, 1, p.Files, p.Digest); err != ErrSourceForbidden {
		t.Errorf("write: %v", err)
	}
}

func TestSourceRevokedExecutionRecord(t *testing.T) {
	f := newSource(t)
	ctx := t.Context()
	if err := f.s.RevokeSource(ctx, f.id, "operator"); err != nil {
		t.Fatal(err)
	}
	in := ExecutionInput{Mutation: as("service:mctl-agent"), WorkItemID: f.spec.Item, Engine: EngineTemporal, EngineRef: f.wf + "#request", Phase: PhaseSucceeded}
	if _, _, err := f.s.AttachExecution(ctx, in); err != nil {
		t.Fatal(err)
	}
	in.EngineRef = f.wf + "#next"
	in.Phase = PhaseRunning
	if _, _, err := f.s.AttachExecution(ctx, in); err != nil {
		t.Fatal(err)
	}
	if err := f.s.CheckPublicApproval(ctx, f.spec.Item, "", f.wf, true); err != ErrSourceForbidden {
		t.Fatalf("public approval: %v", err)
	}
}

func TestSourceReadDeadlineAfterTransaction(t *testing.T) {
	f := newSource(t)
	f.write(t, 0)
	for _, v := range []int64{1, 2} {
		now := time.Now()
		f.s.now = func() time.Time { return now }
		calls := 0
		ctx := WithSourceRecheck(t.Context(), func() bool {
			calls++
			if calls == 3 {
				now = now.Add(7 * 24 * time.Hour)
			}
			return true
		})
		if got, err := f.s.ReadProposal(ctx, f.run, f.id, v); err != ErrSourceForbidden || got.Files != nil {
			t.Errorf("version %d after transaction: %v", v, err)
		}
	}
}

func TestSourcePublicRouteMerge(t *testing.T) {
	f := newSource(t)
	ctx := t.Context()
	a, b := open(t, f.s, CreateInput{}).ID, open(t, f.s, CreateInput{}).ID
	w1, w2, w3 := f.wf+"-one", f.wf+"-two", f.wf+"-three"
	attach := func(item, wf string) {
		if _, _, err := f.s.AttachExecution(ctx, ExecutionInput{Mutation: as("service:mctl-agent"), WorkItemID: item, Engine: EngineTemporal, EngineRef: wf + "#" + item, Phase: PhaseSucceeded}); err != nil {
			t.Fatal(err)
		}
	}
	attach(a, w1)
	attach(b, w2)
	attach(b, w3)
	if err := f.s.DispatchPublicApproval(ctx, w1, true, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	attach(a, w2)
	for _, pair := range [][2]string{{a, w1}, {a, w2}, {b, w2}, {b, w3}} {
		var found bool
		if err := f.s.pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM source_public_routes WHERE item_id=$1 AND workflow=$2)", pair[0], pair[1]).Scan(&found); err != nil || !found {
			t.Errorf("missing durable pair: %v", err)
		}
	}
}

func TestSourceProposalRouteEvidence(t *testing.T) {
	f := newSource(t)
	ctx := t.Context()
	spec := f.spec
	spec.Item = open(t, f.s, CreateInput{}).ID
	spec.IssueURL = fmt.Sprintf("https://github.com/mctlhq/example/issues/%d", time.Now().UnixNano())
	wf := spec.workflow()
	e, _, err := f.s.AttachExecution(ctx, ExecutionInput{Mutation: as("service:mctl-agent"), WorkItemID: spec.Item, Engine: EngineTemporal, EngineRef: wf + "#first", Phase: PhaseRunning})
	if err != nil {
		t.Fatal(err)
	}
	files := sourceFiles()
	if _, err := f.s.pool.Exec(ctx, `INSERT INTO source_proposals(binding_id,version,execution_id,digest,files) VALUES($1,1,$2,$3,$4)`, f.id, e.ID, proposalcontent.Digest(files), files); err != nil {
		t.Fatal(err)
	}
	if err := f.s.DispatchPublicApproval(ctx, wf, true, func() error { t.Error("public signal despite private proposal"); return nil }); err == nil {
		t.Error("public route")
	}
	if _, err := f.s.BindSource(ctx, spec, "operator", strings.Repeat("a", 40), 1, 2); err == nil {
		t.Error("bound a second time")
	}
}

func TestSourceLostAttemptWitness(t *testing.T) {
	f := newSource(t)
	ctx := t.Context()
	if _, err := f.s.pool.Exec(ctx, `INSERT INTO agent_run_tokens(id,token_hash,agent,execution_id,work_item_id,created_at,expires_at)
 VALUES($1,$2,'issue-investigator',$3,$4,now(),now()+interval '1 hour')`, f.id, []byte(f.id), "lost-"+f.id, f.spec.Item); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.ResolveSource(ctx, f.run); err == nil {
		t.Error("resolved despite missing execution")
	}
	in := ExecutionInput{Mutation: as("service:mctl-agent"), WorkItemID: f.spec.Item, Engine: EngineTemporal, EngineRef: f.wf + "#later", Phase: PhaseSucceeded}
	if _, _, err := f.s.AttachExecution(ctx, in); err == nil {
		t.Error("attached despite missing execution")
	}
}

func TestSourceMovedExecution(t *testing.T) {
	f := newSource(t)
	ctx := t.Context()
	spec := f.spec
	spec.Item = open(t, f.s, CreateInput{}).ID
	spec.IssueURL = fmt.Sprintf("https://github.com/mctlhq/example/issues/%d", time.Now().UnixNano())
	other := open(t, f.s, CreateInput{}).ID
	e, _, err := f.s.AttachExecution(ctx, ExecutionInput{Mutation: as("service:mctl-agent"), WorkItemID: other, Engine: EngineTemporal, EngineRef: spec.workflow() + "#first", Phase: PhaseSucceeded})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.pool.Exec(ctx, "UPDATE work_item_executions SET engine_ref=$2 WHERE id=$1", e.ID, "moved-"+e.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.SourceIndex(ctx, spec); err == nil {
		t.Error("ignored provenance")
	}
	if _, err := f.s.BindSource(ctx, spec, "operator", strings.Repeat("a", 40), 1, 2); err == nil {
		t.Error("bound moved workflow")
	}
	if err := f.s.DispatchPublicApproval(ctx, spec.workflow(), true, func() error { t.Error("signalled moved workflow"); return nil }); err == nil {
		t.Error("ignored provenance on dispatch")
	}
}

func TestSourceAttemptOrder(t *testing.T) {
	f := newSource(t)
	ctx := t.Context()
	in := ExecutionInput{Mutation: as("service:mctl-agent"), WorkItemID: f.spec.Item, Engine: EngineTemporal, EngineRef: f.wf + "#request", Phase: PhaseSucceeded}
	if _, _, err := f.s.AttachExecution(ctx, in); err != nil {
		t.Fatal(err)
	}
	in.EngineRef = f.wf + "#next"
	in.Phase = PhaseRunning
	e, _, err := f.s.AttachExecution(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct {
		id      string
		attempt int
	}{{e.ID, 3}, {f.run.Execution, 2}, {e.ID, 1}} {
		if _, err := f.s.pool.Exec(ctx, "UPDATE work_item_executions SET attempt=$2 WHERE id=$1", v.id, v.attempt); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkSourceAttempts(ctx, f.s.pool, f.spec.Item); err == nil {
		t.Error("ignored event ordering")
	}
	if _, err := f.s.pool.Exec(ctx, "UPDATE work_item_executions SET resumed_from_execution_id=$2 WHERE id=$1", e.ID, f.run.Execution); err != nil {
		t.Fatal(err)
	}
	if err := checkSourceAttempts(ctx, f.s.pool, f.spec.Item); err == nil {
		t.Error("ignored future parent")
	}
}

func TestSourceRestoredEventAndGrant(t *testing.T) {
	f := newSource(t)
	ctx := t.Context()
	if _, err := f.s.pool.Exec(ctx, "UPDATE work_item_events SET detail='{}' WHERE work_item_id=$1 AND kind='execution_attached'", f.spec.Item); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.ResolveSource(ctx, f.run); err == nil {
		t.Error("missing event identity")
	}
	item := open(t, f.s, CreateInput{}).ID
	wf := f.wf + "-restored"
	in := approvalInput(f.s, item)
	in.WorkItemID = item
	in.ActionKind = "mctl-agents-approve"
	e, _, err := f.s.AttachExecution(ctx, ExecutionInput{Mutation: as("service:mctl-agent"), WorkItemID: item, Engine: EngineTemporal, EngineRef: wf + "#public", Phase: PhaseSucceeded})
	if err != nil {
		t.Fatal(err)
	}
	in.ExecutionID = "missing-" + item
	if got, created, err := f.s.CreateActionApproval(ctx, in); err == nil || got != nil || created {
		t.Fatal("accepted public grant without an execution")
	}
	if err := f.s.CheckPublicApproval(ctx, item, e.ID, wf, true); err != nil {
		t.Fatal(err)
	}
	in.ExecutionID = e.ID
	a := createApproval(t, f.s, in)
	if _, err := f.s.pool.Exec(ctx, "UPDATE action_approval_requests SET execution_id=$2 WHERE id=$1", a.ID, "missing-"+item); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.pool.Exec(ctx, "INSERT INTO source_public_routes(workflow,item_id) VALUES($1,$2)", wf, item); err != nil {
		t.Fatal(err)
	}
	if err := f.s.DispatchPublicApproval(ctx, wf, true, func() error { t.Error("signalled missing execution"); return nil }); err == nil {
		t.Error("ignored orphan grant")
	}
}

func TestSourceRestoreWitnesses(t *testing.T) {
	f := newSource(t)
	ctx := t.Context()
	item := open(t, f.s, CreateInput{}).ID
	wf := f.wf + "-earlier"
	if _, err := f.s.pool.Exec(ctx, `INSERT INTO work_item_events(work_item_id,seq,kind,actor_principal,detail,created_at)
 VALUES($1,2,'execution_attached','fixture',jsonb_build_object('execution_id','lost','engine','temporal','engine_ref',$2::text),now())`, item, wf+"#one"); err != nil {
		t.Fatal(err)
	}
	if err := f.s.DispatchPublicApproval(ctx, wf, true, func() error { t.Error("legacy signal from damaged history"); return nil }); err == nil {
		t.Error("missing workflow execution")
	}
	if _, err := f.s.pool.Exec(ctx, `INSERT INTO work_item_requests(work_item_id,idempotency_key,operation,request_hash,actor,result_id,created_at)
 VALUES($1,'resume','resume','hash','fixture','',now())`, f.spec.Item); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.ResolveSource(ctx, f.run); err == nil {
		t.Error("empty resume result")
	}
}

func TestSourceRestoreBrokenForeignKeys(t *testing.T) {
	f := newSource(t)
	ctx := t.Context()
	tx, err := f.s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := tx.Rollback(ctx); err != nil {
			t.Error(err)
		}
	}()
	// Shadow tables only in this transaction to simulate a partial restore.
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE TEMP TABLE work_items ON COMMIT DROP AS SELECT * FROM work_items")
	exec("CREATE TEMP TABLE execution_provenance ON COMMIT DROP AS SELECT * FROM execution_provenance")
	check := func() error { return checkRouteHistory(ctx, tx, "", "", f.wf) }
	if err := check(); err != nil {
		t.Fatal(err)
	}
	exec("UPDATE execution_provenance SET root_execution_id='missing' WHERE execution_id=$1", f.run.Execution)
	if check() == nil {
		t.Error("missing provenance root")
	}
	exec("UPDATE execution_provenance SET root_execution_id=execution_id WHERE execution_id=$1", f.run.Execution)
	exec("CREATE TEMP TABLE work_item_executions ON COMMIT DROP AS SELECT * FROM work_item_executions")
	exec(`INSERT INTO work_item_executions(id,work_item_id,attempt,resumed_from_execution_id,engine,engine_ref)
 VALUES('separate',$1,2,'','temporal','separate'),('child',$1,3,'separate','temporal','child')`, f.spec.Item)
	exec(`INSERT INTO execution_provenance(execution_id,engine,engine_run,parent_execution_id,root_execution_id)
 VALUES('child','temporal','child','separate',$1)`, f.run.Execution)
	if check() == nil {
		t.Error("accepted unrelated root across a provenance gap")
	}
	exec("UPDATE execution_provenance SET root_execution_id='separate' WHERE execution_id='child'")
	if err := check(); err != nil {
		t.Fatal(err)
	}
	exec("DELETE FROM work_items WHERE id=$1", f.spec.Item)
	if check() == nil {
		t.Error("missing execution owner")
	}
	exec("INSERT INTO work_items(id) VALUES ($1)", f.spec.Item)
	if err := check(); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO execution_provenance(execution_id,engine,engine_run,parent_execution_id)
 VALUES('lost-child','temporal','different',$1)`, f.run.Execution)
	if check() == nil {
		t.Error("missing resumed execution")
	}
}

func TestSourcePreMigrationGrant(t *testing.T) {
	s := newStoreForTest(t)
	ctx := t.Context()
	item := open(t, s, CreateInput{}).ID
	in := approvalInput(s, item)
	in.WorkItemID = item
	in.ExecutionID = "missing-" + item
	in.ActionKind = "mctl-agents-approve"
	if _, created, err := s.CreateActionApproval(ctx, in); err != ErrSourceUnknown || created {
		t.Fatalf("accepted grant for missing execution: %v", err)
	}
}

func TestSourcePublicGrantLinkedToDisposition(t *testing.T) {
	f := newSource(t)
	ctx := t.Context()
	f.write(t, 0)
	item := open(t, f.s, CreateInput{}).ID
	wf := f.wf + "-separate"
	e, _, err := f.s.AttachExecution(ctx, ExecutionInput{Mutation: as("service:mctl-agent"), WorkItemID: item, Engine: EngineTemporal, EngineRef: wf + "#public", Phase: PhaseSucceeded})
	if err != nil {
		t.Fatal(err)
	}
	in := approvalInput(f.s, item)
	in.WorkItemID, in.ExecutionID, in.ActionKind = item, e.ID, "mctl-agents-approve"
	a := createApproval(t, f.s, in)
	if err := f.s.CheckPublicApproval(ctx, item, e.ID, wf, true); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.pool.Exec(ctx, "INSERT INTO source_dispositions(binding_id,version,approval_id,status) VALUES($1,1,$2,'accepted')", f.id, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.s.DispatchPublicApproval(ctx, wf, true, func() error { t.Error("public signal with private disposition"); return nil }); err == nil {
		t.Error("overlooked cross-linked disposition")
	}
}
