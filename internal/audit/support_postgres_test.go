package audit

import (
	"context"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
)

// mctl-api#813 against a real PostgreSQL: the tenant column round-trips,
// ListSupport filters by tenant and by execution, newest first and bounded,
// and List keeps support.request rows out of the operations feed.
func TestPostgresLogger_ListSupport(t *testing.T) {
	connStr := os.Getenv("TEST_DATABASE_URL")
	if connStr == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping Postgres-backed audit test")
	}
	ctx := context.Background()
	p, err := NewPostgresLogger(ctx, connStr)
	if err != nil {
		t.Fatal(err)
	}
	suffix := uuid.NewString()[:8]
	tenant, exec, other := "t-"+suffix, "we_"+suffix, "we_other_"+suffix
	var ids []string
	log := func(e Entry) {
		e.ID = uuid.NewString()
		ids = append(ids, e.ID)
		p.Log(e)
		time.Sleep(2 * time.Millisecond) // distinct timestamps for ordering
	}
	t.Cleanup(func() {
		for _, id := range ids {
			_, _ = p.pool.Exec(ctx, `DELETE FROM audit_events WHERE id=$1`, id)
		}
		p.pool.Close()
	})

	log(Entry{Operation: OperationSupportRequest, Status: "succeeded", Tenant: tenant, ViaExecutionID: exec,
		PrincipalID: "prn_ALICE", ViaPrincipalID: "prn_AGENT", Parameters: map[string]string{"layer": "rest"}})
	log(Entry{Operation: OperationAgentScopeDenied, Status: "denied", Tenant: tenant, ViaExecutionID: exec})
	log(Entry{Operation: OperationSupportRequest, Status: "succeeded", Tenant: tenant, ViaExecutionID: other})
	log(Entry{Operation: OperationAgentScopeDenied, Status: "denied", ViaExecutionID: exec}) // no tenant: not a support row
	log(Entry{Operation: "deploy-service", Status: "pending", Tenant: tenant, ViaExecutionID: exec})
	log(Entry{Operation: OperationSupportRequest, Status: "succeeded", Tenant: "u-" + suffix, ViaExecutionID: "we_u_" + suffix})

	byTenant, err := p.ListSupport(ctx, SupportFilter{Tenant: tenant, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(byTenant) != 3 || byTenant[0].ViaExecutionID != other || byTenant[2].Operation != OperationSupportRequest {
		t.Fatalf("by tenant = %+v, want 3 rows newest first", byTenant)
	}
	first := byTenant[2]
	if first.Tenant != tenant || first.PrincipalID != "prn_ALICE" || first.ViaPrincipalID != "prn_AGENT" ||
		first.Parameters["layer"] != "rest" {
		t.Errorf("row did not round-trip: %+v", first)
	}

	byExec, err := p.ListSupport(ctx, SupportFilter{ExecutionID: exec, Limit: 100})
	if err != nil || len(byExec) != 2 || byExec[0].Operation != OperationAgentScopeDenied {
		t.Fatalf("by execution = %+v, %v", byExec, err)
	}
	limited, err := p.ListSupport(ctx, SupportFilter{Tenant: tenant, Limit: 1})
	if err != nil || len(limited) != 1 || limited[0].ViaExecutionID != other {
		t.Fatalf("limit = %+v, %v", limited, err)
	}
	before, err := p.ListSupport(ctx, SupportFilter{Tenant: tenant, Limit: 100, Before: byTenant[0].Timestamp})
	if err != nil || len(before) != 2 {
		t.Fatalf("before = %+v, %v", before, err)
	}

	for _, e := range p.List(500) {
		if e.Operation == OperationSupportRequest {
			t.Fatalf("List returned a support.request row: %+v", e)
		}
	}
}

// ListFeed leaves the collaboration rows a reader may not see out before the
// limit, and keeps the ones that name the reader in any of the three roles.
func TestPostgresLogger_ListFeedCollabRows(t *testing.T) {
	connStr := os.Getenv("TEST_DATABASE_URL")
	if connStr == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping Postgres-backed audit test")
	}
	ctx := context.Background()
	p, err := NewPostgresLogger(ctx, connStr)
	if err != nil {
		t.Fatal(err)
	}
	suffix := uuid.NewString()[:8]
	me, other := "prn_me_"+suffix, "prn_other_"+suffix
	var ids []string
	log := func(e Entry) string {
		e.ID = uuid.NewString()
		ids = append(ids, e.ID)
		p.Log(e)
		time.Sleep(2 * time.Millisecond) // distinct timestamps for ordering
		return e.ID
	}
	t.Cleanup(func() {
		for _, id := range ids {
			_, _ = p.pool.Exec(ctx, `DELETE FROM audit_events WHERE id=$1`, id)
		}
		p.pool.Close()
	})

	deploy := log(Entry{Operation: "deploy-service", Status: "submitted", Parameters: map[string]string{"tenant_name": suffix}})
	var mine []string
	for _, key := range []string{"caller_principal", "owner_principal", "recipient_principal"} {
		mine = append(mine, log(Entry{Operation: "collab.snapshot.read", Status: "succeeded", Parameters: map[string]string{key: me}}))
	}
	log(Entry{Operation: OperationSupportRequest, Status: "succeeded", Parameters: map[string]string{"caller_principal": me}})
	var hidden []string
	for range 5 {
		hidden = append(hidden, log(Entry{Operation: "collab.snapshot.search", Status: "succeeded", Parameters: map[string]string{"caller_principal": other}}))
	}
	// A row with no parameters names nobody, not the reader without a principal.
	bare := log(Entry{Operation: "collab.snapshot.list", Status: "succeeded"})

	feed := func(limit int, c CollabReader) []string {
		t.Helper()
		es, err := p.ListFeed(ctx, limit, c)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for i := range es {
			got = append(got, es[i].ID)
		}
		return got
	}
	if got, want := feed(4, CollabReader{Principal: me}), []string{mine[2], mine[1], mine[0], deploy}; !slices.Equal(got, want) {
		t.Errorf("participant feed = %v, want %v", got, want)
	}
	for name, c := range map[string]CollabReader{"no collaboration rows": {}, "stranger": {Principal: "prn_none_" + suffix}} {
		if got := feed(1, c); !slices.Equal(got, []string{deploy}) {
			t.Errorf("%s feed = %v, want the deploy row", name, got)
		}
	}
	if got, want := feed(2, CollabReader{All: true}), []string{bare, hidden[4]}; !slices.Equal(got, want) {
		t.Errorf("admin feed = %v, want %v", got, want)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if es, err := p.ListFeed(cancelled, 5, CollabReader{}); err == nil {
		t.Errorf("a read that failed answered %d rows and no error", len(es))
	}
}
