package proposalreview

import (
	"context"
	"errors"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	base, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	namespace := pgx.Identifier{"proposal_review_" + uuid.NewString()}.Sanitize()
	if _, err = base.Exec(t.Context(), "CREATE SCHEMA "+namespace); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = base.Exec(ctx, "DROP SCHEMA "+namespace+" CASCADE")
		_ = base.Close(ctx)
	})
	parsed, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := parsed.Query()
	q.Set("search_path", namespace)
	parsed.RawQuery = q.Encode()
	store, err := NewStore(t.Context(), parsed.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	return store
}
func TestProposalReviewStoreConcurrencyAndSupersession(t *testing.T) {
	s := testStore(t)
	now := time.Now().UTC()
	job := candidate{Approval: "first", Target: "repo/proposal", Digest: "digest", IssueHash: "hash", GrantAt: now}
	var group sync.WaitGroup
	for range 2 {
		group.Go(func() {
			if err := s.enqueue(t.Context(), job); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	var count int
	if err := s.pool.QueryRow(t.Context(), "SELECT count(*) FROM proposal_review_jobs").Scan(&count); err != nil || count != 1 {
		t.Fatalf("queued %d, error %v", count, err)
	}
	newer := job
	newer.Approval = "second"
	newer.GrantAt = now.Add(time.Second)
	if err := s.enqueue(t.Context(), newer); err != nil {
		t.Fatal(err)
	}
	first, err := s.panel(t.Context(), "first", job.Target, job.Digest)
	if err != nil || first.Current == nil || first.Current.State != "closed" {
		t.Fatalf("old queued job was not closed: %+v %v", first, err)
	}
	if _, err := s.pool.Exec(t.Context(), `UPDATE proposal_review_jobs SET state='completed',outcome='PASS',
	  findings='[{"severity":"P3","message":"note"}]',reviewed_at=now() WHERE approval_ref='second'`); err != nil {
		t.Fatal(err)
	}
	third := job
	third.Approval = "third"
	third.GrantAt = now.Add(2 * time.Second)
	if err := s.enqueue(t.Context(), third); err != nil {
		t.Fatal(err)
	}
	duplicate, err := s.panel(t.Context(), "third", job.Target, job.Digest)
	if err != nil || duplicate.Check.Reason != "duplicate_content" || duplicate.Current == nil || len(duplicate.Current.Findings) != 1 {
		t.Fatalf("duplicate did not resolve to completed job: %+v %v", duplicate, err)
	}
	if err := s.saveCheck(t.Context(), "fourth", Check{Reason: "initiator_unknown"}); err != nil {
		t.Fatal(err)
	}
	refused, err := s.panel(t.Context(), "fourth", job.Target, job.Digest)
	if err != nil || refused.Current != nil || refused.Previous == nil || refused.Check.Reason != "initiator_unknown" {
		t.Fatalf("old job masked current refusal: %+v %v", refused, err)
	}
}
func TestProposalReviewStoreFailedJobDoesNotBlockNewGrant(t *testing.T) {
	s := testStore(t)
	for _, state := range []string{"failed", "expired"} {
		job := candidate{Approval: state, Target: "repo/proposal", Digest: state, IssueHash: "hash", GrantAt: time.Now().UTC()}
		if err := s.enqueue(t.Context(), job); err != nil {
			t.Fatal(err)
		}
		if _, err := s.pool.Exec(t.Context(), "UPDATE proposal_review_jobs SET state=$1 WHERE approval_ref=$1", state); err != nil {
			t.Fatal(err)
		}
		job.Approval += "-new"
		job.GrantAt = job.GrantAt.Add(time.Second)
		if err := s.enqueue(t.Context(), job); err != nil {
			t.Fatal(err)
		}
		p, err := s.panel(t.Context(), job.Approval, job.Target, job.Digest)
		if err != nil || p.Current == nil || p.Current.State != "queued" {
			t.Fatalf("new job blocked by %s: %+v %v", state, p, err)
		}
	}
}

func TestAnonymousPlannerBudgetAcrossConcurrentCallers(t *testing.T) {
	s := testStore(t)
	// All callers are in the same hour regardless of when the test runs.
	at := time.Date(2026, 12, 10, 12, 59, 59, 0, time.UTC)
	if available, err := s.anonymousBudgetAvailableAt(t.Context(), &at); err != nil || !available {
		t.Fatalf("initial budget available=%t, error=%v", available, err)
	}
	var admitted atomic.Int32
	var group sync.WaitGroup
	for range 40 {
		group.Go(func() {
			switch err := s.reserveAnonymousRequestAt(t.Context(), &at); {
			case err == nil:
				admitted.Add(1)
			case !errors.Is(err, errAnonymousBudget):
				t.Error(err)
			}
		})
	}
	group.Wait()
	if got := admitted.Load(); got != 20 {
		t.Fatalf("admitted %d requests, want 20", got)
	}
	if available, err := s.anonymousBudgetAvailableAt(t.Context(), &at); err != nil || available {
		t.Fatalf("spent budget available=%t, error=%v", available, err)
	}
	next := at.Add(time.Second)
	if available, err := s.anonymousBudgetAvailableAt(t.Context(), &next); err != nil || !available {
		t.Fatalf("renewed budget available=%t, error=%v", available, err)
	}
	if err := s.reserveAnonymousRequestAt(t.Context(), &next); err != nil {
		t.Fatalf("new budget window rejected first request: %v", err)
	}
	var used int
	if err := s.pool.QueryRow(t.Context(), "SELECT requests FROM proposal_review_anonymous_budget").Scan(&used); err != nil || used != 1 {
		t.Fatalf("requests after rollover=%d, error=%v", used, err)
	}
}

func TestGrantRetryBackoff(t *testing.T) {
	s := testStore(t)
	for _, reason := range []string{"duplicate_content", "read_failed:issue", "proposal_digest_mismatch", "execution_ambiguous", "not_required"} {
		if err := s.saveCheck(t.Context(), reason, Check{Reason: reason}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.pool.Exec(t.Context(), `UPDATE proposal_review_checks SET updated_at=now()-interval '2 minutes' WHERE approval_ref=$1`, reason); err != nil {
			t.Fatal(err)
		}
		for range 3 {
			if needed, err := s.needsCheck(t.Context(), reason); err != nil || needed {
				t.Fatalf("%s scheduled prematurely: %v, %v", reason, needed, err)
			}
		}
		if _, err := s.pool.Exec(t.Context(), `UPDATE proposal_review_checks SET updated_at=now()-interval '16 minutes' WHERE approval_ref=$1`, reason); err != nil {
			t.Fatal(err)
		}
		if needed, err := s.needsCheck(t.Context(), reason); err != nil || needed != (reason != "not_required") {
			t.Fatalf("%s after backoff: %v, %v", reason, needed, err)
		}
	}
}
