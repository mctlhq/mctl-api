// Copyright 2026 MCTL Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mctlhq/mctl-api/internal/collab"
)

// newPGSnapshots is newPGCollab with the real snapshot service behind the
// snapshot routes, in a schema of its own.
func newPGSnapshots(t *testing.T) *pgCollab {
	t.Helper()
	p, _ := newPGSnapshotsAt(t)
	return p
}

// newPGSnapshotsAt is newPGSnapshots with the URL of its schema, for a test that
// changes stored rows.
func newPGSnapshotsAt(t *testing.T) (*pgCollab, string) {
	t.Helper()
	conn := os.Getenv("TEST_DATABASE_URL")
	if conn == "" {
		if os.Getenv("COLLAB_E2E_REQUIRE_DB") == "1" {
			t.Fatal("TEST_DATABASE_URL not set and COLLAB_E2E_REQUIRE_DB=1")
		}
		t.Skip("TEST_DATABASE_URL not set; skipping Postgres-backed collab handler test")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	schema := "collab_api_" + strings.ToLower(randPrn(t)[4:])
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), `DROP SCHEMA `+schema+` CASCADE`)
		_ = admin.Close(context.Background())
	})
	u, err := url.Parse(conn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()

	p := &pgCollab{a: randPrn(t), b: randPrn(t), c: randPrn(t)}
	p.roles = &pgRoles{roles: map[string][][]string{}}
	p.roles.set("ta", p.a, [][]string{{"owner"}})
	s, err := collab.NewStore(ctx, u.String(), collab.WithOwnerRoleReader(p.roles), collab.WithSnapshots())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(s.Close)
	p.store = s
	p.collabHarness = newCollabHarnessWith(t, s, p.roles, func(o *Options) { o.CollabSnapshots = s })
	return p, u.String()
}

// The snapshot routes over the real service: the owner facts on every record
// shown to the owner, none to anyone else, and the error codes of the
// refusals the service answers.
func TestCollabPGSnapshotRoutesOverTheService(t *testing.T) {
	p := newPGSnapshots(t)
	ctx := context.Background()
	id := p.createProject(p.a, "snapshots")
	inv, err := p.store.RequestInvitation(ctx, id, p.a, p.b, time.Now().Add(time.Hour), "inv-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.store.ConfirmInvitation(ctx, inv.ID, p.a); err != nil {
		t.Fatal(err)
	}
	if _, err := p.store.AcceptInvitation(ctx, inv.ID, p.b); err != nil {
		t.Fatal(err)
	}
	g, err := p.store.RequestGrant(ctx, id, p.a, p.b, collab.OperationQuery, time.Now().Add(time.Hour), "g-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.store.ConfirmGrant(ctx, g.ID, p.a); err != nil {
		t.Fatal(err)
	}

	base := "/projects/" + id
	refused := func(caller, method, path, body string, status int, code string) {
		t.Helper()
		got := p.mustStatus(p.do(caller, method, path, body), status)
		if got["code"] != code {
			t.Fatalf("%s %s: %v, want %s", method, path, got, code)
		}
	}
	ownerFacts := func(what string, record any) {
		t.Helper()
		m, _ := record.(map[string]any)
		for _, key := range []string{"audience", "salt", "base_version", "stage_expires_at"} {
			if _, ok := m[key]; !ok {
				t.Fatalf("%s has no %s: %v", what, key, record)
			}
		}
	}
	stageBody := fmt.Sprintf(`{"audience":[%q],"idempotency_key":"s-1","documents":[{"path":"docs/a.md","section":"",
		"revision":"","kind":"original","classification":"internal","content":"alpha\n"}]}`, p.b)
	staged := p.mustStatus(p.do(p.a, http.MethodPost, base+"/snapshots", stageBody), http.StatusCreated)
	ownerFacts("stage", staged)
	ownerFacts("replayed stage", p.mustStatus(p.do(p.a, http.MethodPost, base+"/snapshots", stageBody), http.StatusOK))
	snapshotID, _ := staged["snapshot_id"].(string)

	// Nothing published yet: the stages are the owner's answer.
	got := p.mustStatus(p.do(p.a, http.MethodGet, base+"/snapshot", ""), http.StatusOK)
	stages, _ := got["stages"].([]any)
	if _, published := got["snapshot"]; published || len(stages) != 1 {
		t.Fatalf("owner get before publication: %v", got)
	}
	ownerFacts("stage listed", stages[0])
	refused(p.b, http.MethodGet, base+"/snapshot", "", http.StatusNotFound, "collab_snapshot_not_found")

	digest, _ := staged["manifest_digest"].(string)
	if _, err := p.store.PublishSnapshot(ctx, snapshotID, p.a, digest); err != nil {
		t.Fatal(err)
	}
	got = p.mustStatus(p.do(p.a, http.MethodGet, base+"/snapshot", ""), http.StatusOK)
	ownerFacts("publication", got["snapshot"])
	if stages, ok := got["stages"].([]any); !ok || len(stages) != 0 {
		t.Fatalf("owner get after publication: %v", got)
	}
	shared := p.mustStatus(p.do(p.b, http.MethodGet, base+"/snapshot", ""), http.StatusOK)
	if _, ok := shared["stages"]; ok || strings.Contains(fmt.Sprint(shared), "salt") {
		t.Fatalf("grantee get: %v", shared)
	}
	if list := p.mustStatus(p.do(p.b, http.MethodGet, "/snapshots", ""), http.StatusOK); len(list["snapshots"].([]any)) != 1 {
		t.Fatalf("list: %v", list)
	}
	// The rows of a grantee's search and read name the owner too, as the real
	// service reports it, so that the owner may read them.
	namesOwner := func(op string) {
		t.Helper()
		e := p.lastAudit()
		if e.Operation != op || e.Parameters["caller_principal"] != p.b || e.Parameters["owner_principal"] != p.a {
			t.Fatalf("audit %s = %s %v, want caller %s and owner %s", op, e.Operation, e.Parameters, p.b, p.a)
		}
	}
	found := p.mustStatus(p.do(p.b, http.MethodPost, base+"/snapshot/search", `{"query":"alpha"}`), http.StatusOK)
	namesOwner("collab.snapshot.search")
	matches, _ := found["matches"].([]any)
	if len(matches) != 1 {
		t.Fatalf("search: %v", found)
	}
	source := matches[0].(map[string]any)["source"].(map[string]any)["source_id"].(string)
	sources := base + "/snapshots/" + snapshotID + "/sources/"
	if read := p.mustStatus(p.do(p.b, http.MethodGet, sources+source, ""), http.StatusOK); read["content"] != "alpha\n" {
		t.Fatalf("read: %v", read)
	}
	namesOwner("collab.snapshot.read")

	refused(p.b, http.MethodGet, sources+source+"?start_line=2&end_line=2", "", http.StatusBadRequest, "collab_invalid")
	refused(p.b, http.MethodGet, sources+"src_"+strings.Repeat("0", 32), "", http.StatusNotFound, "collab_snapshot_not_found")
	refused(p.b, http.MethodGet, base+"/snapshots/csn_"+strings.Repeat("0", 26)+"/sources/"+source, "",
		http.StatusConflict, "collab_snapshot_superseded")
	for _, r := range []struct{ method, path, body string }{
		{http.MethodGet, base + "/snapshot", ""},
		{http.MethodPost, base + "/snapshot/search", `{"query":"alpha"}`},
		{http.MethodGet, sources + source, ""},
		{http.MethodPost, base + "/snapshots", stageBody},
		{http.MethodDelete, base + "/snapshot", ""},
	} {
		refused(p.c, r.method, r.path, r.body, http.StatusNotFound, "collab_project_not_found")
	}
	refused(p.b, http.MethodPost, base+"/snapshots", stageBody, http.StatusForbidden, "collab_not_owner")
	refused(p.b, http.MethodDelete, base+"/snapshot", "", http.StatusForbidden, "collab_not_owner")

	p.roles.fail(errors.New("tenant values do not parse"))
	refused(p.b, http.MethodGet, base+"/snapshot", "", http.StatusServiceUnavailable, "collab_role_unavailable")
	refused(p.b, http.MethodGet, "/snapshots", "", http.StatusServiceUnavailable, "collab_role_unavailable")
	p.roles.fail(nil)
	if _, _, err := p.store.RevokeGrant(ctx, g.ID, p.a, false); err != nil {
		t.Fatal(err)
	}
	refused(p.b, http.MethodGet, base+"/snapshot", "", http.StatusForbidden, "collab_access_denied")
	if gone := p.mustStatus(p.do(p.a, http.MethodDelete, base+"/snapshot", ""), http.StatusOK); len(gone["unshared"].([]any)) != 1 {
		t.Fatalf("unshare: %v", gone)
	}
}

// A stored audience that cannot be decoded is a failed read whose log line and
// answer repeat nothing of it.
func TestCollabPGSnapshotMalformedAudienceIsNotLogged(t *testing.T) {
	p, dsn := newPGSnapshotsAt(t)
	ctx := context.Background()
	id := p.createProject(p.a, "snapshots")
	inv, err := p.store.RequestInvitation(ctx, id, p.a, p.b, time.Now().Add(time.Hour), "inv-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.store.ConfirmInvitation(ctx, inv.ID, p.a); err != nil {
		t.Fatal(err)
	}
	if _, err := p.store.AcceptInvitation(ctx, inv.ID, p.b); err != nil {
		t.Fatal(err)
	}
	staged := p.mustStatus(p.do(p.a, http.MethodPost, "/projects/"+id+"/snapshots", fmt.Sprintf(
		`{"audience":[%q],"idempotency_key":"s-1","documents":[{"path":"docs/a.md","section":"",
		"revision":"","kind":"original","classification":"internal","content":"alpha\n"}]}`, p.b)), http.StatusCreated)
	const value = "918273645546372819918273645546372819"
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close(context.Background()) }()
	tag, err := db.Exec(ctx, `UPDATE collab_snapshots SET audience =
		'[{"principal_id":`+value+`,"invitation_id":"x"}]' WHERE id = $1`, staged["snapshot_id"])
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("corrupt: %v %v", tag, err)
	}
	logs := &lockedBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	rec := p.do(p.a, http.MethodGet, "/projects/"+id+"/snapshot", "")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("get = %d %s", rec.Code, rec.Body.String())
	}
	out := logs.String()
	if !strings.Contains(out, "stored audience is malformed") || strings.Contains(out, "unmarshal") {
		t.Fatalf("logs: %s", out)
	}
	for where, s := range map[string]string{"a log": out, "the answer": rec.Body.String()} {
		if strings.Contains(s, value[:6]) {
			t.Errorf("%s holds the stored value: %s", where, s)
		}
	}
}
