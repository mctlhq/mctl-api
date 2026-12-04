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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/collab"
	"github.com/mctlhq/mctl-api/internal/openapi"
)

// collabSnapshotRouteCount is the number of REST routes mountSnapshots
// adds to the collaboration router when its service is set (mctl-api#1231).
const collabSnapshotRouteCount = 6

// fakeCollabSnapshots is the snapshot service of the route tests: it records
// every call and answers what the test put into it.
type fakeCollabSnapshots struct {
	mu    sync.Mutex
	calls []string

	err     error
	staged  collab.Snapshot
	list    collab.SnapshotList
	read    collab.SnapshotRead
	search  collab.SearchResult
	source  collab.SourceRead
	unshare collab.UnshareResult

	stageIn  collab.StageInput
	searchIn collab.SearchInput
	readIn   collab.ReadInput
	args     []string
}

func (f *fakeCollabSnapshots) rec(call string, args ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
	f.args = args
}

func (f *fakeCollabSnapshots) called() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeCollabSnapshots) StageSnapshot(_ context.Context, in collab.StageInput) (collab.Snapshot, error) {
	f.rec("StageSnapshot")
	f.stageIn = in
	return f.staged, f.err
}

func (f *fakeCollabSnapshots) ListSnapshots(_ context.Context, caller string) (collab.SnapshotList, error) {
	f.rec("ListSnapshots", caller)
	return f.list, f.err
}

func (f *fakeCollabSnapshots) GetSnapshot(_ context.Context, projectID, caller string) (collab.SnapshotRead, error) {
	f.rec("GetSnapshot", projectID, caller)
	return f.read, f.err
}

func (f *fakeCollabSnapshots) SearchSnapshot(_ context.Context, in collab.SearchInput) (collab.SearchResult, error) {
	f.rec("SearchSnapshot")
	f.searchIn = in
	return f.search, f.err
}

func (f *fakeCollabSnapshots) ReadSource(_ context.Context, in collab.ReadInput) (collab.SourceRead, error) {
	f.rec("ReadSource")
	f.readIn = in
	return f.source, f.err
}

func (f *fakeCollabSnapshots) UnshareProject(_ context.Context, projectID, actor string) (collab.UnshareResult, error) {
	f.rec("UnshareProject", projectID, actor)
	return f.unshare, f.err
}

var (
	snapProject = "cprj_" + strings.Repeat("0", 25) + "P"
	snapID      = "csn_" + strings.Repeat("0", 25) + "S"
	snapStageID = "csn_" + strings.Repeat("0", 25) + "T"
	snapSource  = "src_" + strings.Repeat("a", 32)
	snapDigest  = "sha256:" + strings.Repeat("b", 64)
)

// Sentinels stand for the text that must never reach audit rows or logs.
const (
	sentContent  = "SENTINEL-CONTENT"
	sentPath     = "SENTINEL-PATH"
	sentSection  = "SENTINEL-SECTION"
	sentRevision = "SENTINEL-REVISION"
	sentQuery    = "SENTINEL-QUERY"
	sentSnippet  = "SENTINEL-SNIPPET"
	sentTitle    = "SENTINEL-TITLE"
	sentSalt     = "5e4713e15e4713e15e4713e15e4713e1"
	sentRaw      = "SENTINEL-RAW"
)

func snapSourceFixture() collab.Source {
	return collab.Source{SourceID: snapSource, Path: sentPath, Section: sentSection, Revision: sentRevision,
		Kind: collab.SourceKindSummary, Classification: collab.ClassificationInternal, Size: 27, Lines: 2,
		ContentSHA256: snapDigest}
}

// snapFixture is a published snapshot as a grantee gets it: no owner facts.
func snapFixture() collab.Snapshot {
	at := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	until := at.Add(30 * 24 * time.Hour)
	return collab.Snapshot{ID: snapID, ProjectID: snapProject, ProjectTitle: sentTitle, OwnerPrincipal: collabA,
		State: collab.SnapshotStatePublished, EffectiveState: collab.SnapshotStatePublished, Version: 4,
		ManifestDigest: snapDigest, Sources: []collab.Source{snapSourceFixture()}, AudienceCount: 2, RetainDays: 30,
		CreatedAt: at, PublishedAt: &at, RetainUntil: &until}
}

func snapOwnerFacts() *collab.SnapshotOwnerFacts {
	return &collab.SnapshotOwnerFacts{Audience: []string{collabB, collabC}, BaseVersion: 3, Salt: sentSalt,
		StageExpiresAt: time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)}
}

func snapStageFixture() collab.Snapshot {
	s := snapFixture()
	s.ID, s.State, s.EffectiveState, s.Version = snapStageID, collab.SnapshotStateStaged, collab.SnapshotStateStaged, 0
	s.PublishedAt, s.RetainUntil = nil, nil
	s.Owner = snapOwnerFacts()
	return s
}

func snapEvidence() collab.AccessEvidence {
	return collab.AccessEvidence{GrantID: "cgr_1", AuthorityRevision: 7, ExpiresAt: time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)}
}

func newFakeSnapshots() *fakeCollabSnapshots {
	owned := snapFixture()
	owned.Owner = snapOwnerFacts()
	return &fakeCollabSnapshots{
		staged: snapStageFixture(),
		list:   collab.SnapshotList{Items: []collab.SnapshotRead{{Snapshot: snapFixture(), Evidence: snapEvidence()}}, Truncated: true},
		read: collab.SnapshotRead{Snapshot: owned, Stages: []collab.Snapshot{snapStageFixture()},
			Evidence: collab.AccessEvidence{AuthorityRevision: 7}},
		search: collab.SearchResult{Ref: snapFixture().Ref(), Evidence: snapEvidence(), OwnerPrincipal: collabA, Truncated: true,
			Matches: []collab.SearchMatch{{Source: snapSourceFixture(), StartLine: 1, EndLine: 2, Snippet: sentSnippet}}},
		source: collab.SourceRead{Ref: snapFixture().Ref(), Evidence: snapEvidence(), OwnerPrincipal: collabA, Source: snapSourceFixture(),
			PublishedAt: *snapFixture().PublishedAt, RetainUntil: *snapFixture().RetainUntil,
			StartLine: 2, EndLine: 2, Complete: false, Content: sentContent},
		unshare: collab.UnshareResult{ProjectID: snapProject, Unshared: []string{snapID}, Discarded: []string{snapStageID}},
	}
}

func newSnapshotHarness(t *testing.T, svc collab.SnapshotService) (*collabHarness, *fakeCollab) {
	t.Helper()
	st := &fakeCollab{project: ownedProject()}
	h := newCollabHarnessWith(t, st, collabRoles{}, func(o *Options) { o.CollabSnapshots = svc })
	h.store = st
	return h, st
}

func snapStageBody() string {
	return `{"audience":["` + collabB + `","` + collabC + `"],"idempotency_key":"k1","documents":[{"path":"` + sentPath +
		`","section":"` + sentSection + `","revision":"` + sentRevision + `","kind":"original","classification":"internal","content":"` +
		sentContent + `"}]}`
}

const snapSearchBody = `{"query":"` + sentQuery + `"}`

type snapRoute struct {
	name, method, path, body, call, op, spec string
	// errs are the refusals of contract C14 that apply to the route.
	errs []error
}

var snapErrCodes = []struct {
	err    error
	status int
	code   string
}{
	{collab.ErrInvalid, 400, "collab_invalid"},
	{collab.ErrNotFound, 404, "collab_project_not_found"},
	{collab.ErrNotOwner, 403, "collab_not_owner"},
	{&collab.DeniedError{Reason: collab.ReasonNoGrant}, 403, "collab_access_denied"},
	{collab.ErrOwnerRoleUnavailable, 503, "collab_role_unavailable"},
	{collab.ErrArchived, 409, "collab_project_archived"},
	{collab.ErrNotMember, 409, "collab_not_member"},
	{collab.ErrStateConflict, 409, "collab_state_conflict"},
	{collab.ErrIdempotencyConflict, 409, "collab_idempotency_conflict"},
	{collab.ErrLimitSnapshots, 409, "collab_limit_snapshots"},
	{collab.ErrContentTooLarge, 413, "collab_content_too_large"},
	{&collab.ContentError{Index: 1, Rule: "r", Kind: collab.ErrUnsafePath}, 422, "collab_unsafe_path"},
	{&collab.ContentError{Index: 1, Rule: "r", Kind: collab.ErrProhibitedContent}, 422, "collab_prohibited_content"},
	{collab.ErrBusy, 503, "collab_busy"},
	{collab.ErrSnapshotNotFound, 404, "collab_snapshot_not_found"},
	{collab.ErrSnapshotSuperseded, 409, "collab_snapshot_superseded"},
	{collab.ErrSnapshotUnavailable, 503, "collab_snapshot_unavailable"},
	{collab.ErrDigestMismatch, 409, "collab_digest_mismatch"},
}

func snapRoutes() []snapRoute {
	readErrs := []error{collab.ErrInvalid, collab.ErrNotFound, collab.ErrAccessDenied, collab.ErrOwnerRoleUnavailable,
		collab.ErrArchived, collab.ErrSnapshotNotFound, collab.ErrSnapshotSuperseded, collab.ErrSnapshotUnavailable,
		collab.ErrDigestMismatch, collab.ErrBusy}
	return []snapRoute{
		{"stage", "POST", "/projects/" + snapProject + "/snapshots", snapStageBody(), "StageSnapshot", "collab.snapshot.stage",
			"post /api/v1/collab/projects/{id}/snapshots",
			[]error{collab.ErrInvalid, collab.ErrNotFound, collab.ErrNotOwner, collab.ErrAccessDenied, collab.ErrOwnerRoleUnavailable,
				collab.ErrArchived, collab.ErrNotMember, collab.ErrStateConflict, collab.ErrIdempotencyConflict, collab.ErrLimitSnapshots,
				collab.ErrContentTooLarge, collab.ErrUnsafePath, collab.ErrProhibitedContent, collab.ErrBusy}},
		{"list", "GET", "/snapshots", "", "ListSnapshots", "collab.snapshot.list", "get /api/v1/collab/snapshots",
			[]error{collab.ErrOwnerRoleUnavailable, collab.ErrSnapshotUnavailable, collab.ErrBusy}},
		{"get", "GET", "/projects/" + snapProject + "/snapshot", "", "GetSnapshot", "collab.snapshot.get",
			"get /api/v1/collab/projects/{id}/snapshot",
			[]error{collab.ErrNotFound, collab.ErrAccessDenied, collab.ErrOwnerRoleUnavailable, collab.ErrArchived,
				collab.ErrSnapshotNotFound, collab.ErrSnapshotUnavailable, collab.ErrDigestMismatch, collab.ErrBusy}},
		{"search", "POST", "/projects/" + snapProject + "/snapshot/search", snapSearchBody, "SearchSnapshot", "collab.snapshot.search",
			"post /api/v1/collab/projects/{id}/snapshot/search", readErrs},
		{"read", "GET", "/projects/" + snapProject + "/snapshots/" + snapID + "/sources/" + snapSource, "", "ReadSource",
			"collab.snapshot.read", "get /api/v1/collab/projects/{id}/snapshots/{snapshot_id}/sources/{source_id}", readErrs},
		{"unshare", "DELETE", "/projects/" + snapProject + "/snapshot", "", "UnshareProject", "collab.snapshot.unshare",
			"delete /api/v1/collab/projects/{id}/snapshot",
			[]error{collab.ErrNotFound, collab.ErrNotOwner, collab.ErrBusy}},
	}
}

func snapRouteNamed(name string) snapRoute {
	routes := snapRoutes()
	for i := range routes {
		if routes[i].name == name {
			return routes[i]
		}
	}
	panic("no route " + name)
}

func decodeSnap(t *testing.T, rec *httptest.ResponseRecorder, status int) map[string]any {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d: %s", rec.Code, status, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("body: %v", err)
	}
	return out
}

func wantJSON(t *testing.T, got any, want string) {
	t.Helper()
	var w any
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatalf("want is not JSON: %v: %s", err, want)
	}
	if !reflect.DeepEqual(got, w) {
		g, _ := json.Marshal(got)
		e, _ := json.Marshal(w)
		t.Errorf("body\n got %s\nwant %s", g, e)
	}
}

func wantAudit(t *testing.T, h *collabHarness, op, caller string, want map[string]string) {
	t.Helper()
	e := h.lastAudit()
	if e.Operation != op || e.Status != "succeeded" || e.RefusalCode != "" {
		t.Errorf("audit = %s %s %q, want %s succeeded", e.Operation, e.Status, e.RefusalCode, op)
	}
	want["caller_principal"] = caller
	if !reflect.DeepEqual(e.Parameters, want) {
		t.Errorf("%s audit parameters\n got %v\nwant %v", op, e.Parameters, want)
	}
}

var snapSourceJSON = `{"source_id":"` + snapSource + `","path":"` + sentPath + `","section":"` + sentSection +
	`","revision":"` + sentRevision + `","kind":"summary","provenance":"summary","classification":"internal","size":27,"lines":2,` +
	`"content_sha256":"` + snapDigest + `"}`

// snapRecordJSON is the fields of the published fixture that every caller gets.
var snapRecordJSON = `"snapshot_id":"` + snapID + `","project_id":"` + snapProject + `","project_title":"` + sentTitle +
	`","owner_principal":"` + collabA + `","state":"published","version":4,"manifest_digest":"` + snapDigest +
	`","sources":[` + snapSourceJSON + `],"audience_count":2,"retain_days":30,"created_at":"2026-12-04T10:00:00Z",` +
	`"published_at":"2026-12-04T10:00:00Z","retain_until":"2027-01-03T10:00:00Z"`

var snapOwnerJSON = `"audience":["` + collabB + `","` + collabC + `"],"salt":"` + sentSalt +
	`","base_version":3,"stage_expires_at":"2026-12-05T10:00:00Z"`

var snapStageJSON = `"snapshot_id":"` + snapStageID + `","project_id":"` + snapProject + `","project_title":"` + sentTitle +
	`","owner_principal":"` + collabA + `","state":"staged","manifest_digest":"` + snapDigest +
	`","sources":[` + snapSourceJSON + `],"audience_count":2,"retain_days":30,"created_at":"2026-12-04T10:00:00Z",` + snapOwnerJSON

const snapGrantJSON = `"grant_id":"cgr_1","authority_revision":7,"access_expires_at":"2026-12-09T00:00:00Z"`

var snapRefJSON = `"snapshot_id":"` + snapID + `","version":4,"manifest_digest":"` + snapDigest + `"`

func TestCollabSnapshotStage(t *testing.T) {
	svc := newFakeSnapshots()
	h, st := newSnapshotHarness(t, svc)
	r := snapRouteNamed("stage")
	// Names of the actor or the owner in the body change nothing.
	body := strings.Replace(r.body, `{`, `{"actor":"`+collabD+`","owner_principal":"`+collabD+`","owner_tenant":"x","project_id":"p9",`, 1)
	rec := h.do(collabA, r.method, r.path+"?actor="+collabD, body)
	got := decodeSnap(t, rec, http.StatusCreated)
	wantJSON(t, got, `{`+snapStageJSON+`,"decide_url":"https://connect.mctl.ai/collab/publications/`+snapStageID+
		`","replayed":false,"content_is_untrusted_data":true}`)
	want := collab.StageInput{ProjectID: snapProject, Actor: collabA, Audience: []string{collabB, collabC},
		RetainDays: 30, IdempotencyKey: "k1", Documents: []collab.SourceInput{{Path: sentPath, Section: sentSection,
			Revision: sentRevision, Kind: "original", Classification: "internal", Content: sentContent}}}
	if !reflect.DeepEqual(svc.stageIn, want) {
		t.Errorf("stage input\n got %+v\nwant %+v", svc.stageIn, want)
	}
	wantAudit(t, h, r.op, collabA, map[string]string{"project_id": snapProject, "owner_principal": collabA,
		"snapshot_id": snapStageID, "state": "staged", "replayed": "false", "audience_count": "2", "documents": "1",
		"bytes": strconv.Itoa(len(sentContent))})

	svc.staged.Replayed = true
	got = decodeSnap(t, h.do(collabA, r.method, r.path, r.body), http.StatusOK)
	if got["replayed"] != true || got["decide_url"] != "https://connect.mctl.ai/collab/publications/"+snapStageID {
		t.Errorf("replay = %v", got)
	}
	if len(st.calls) != 0 {
		t.Errorf("the project was read ahead of the service: %v", st.calls)
	}
}

func TestCollabSnapshotStageShapes(t *testing.T) {
	r := snapRouteNamed("stage")
	with := func(extra string) string { return strings.Replace(r.body, `{`, `{`+extra+`,`, 1) }
	for name, c := range map[string]struct {
		body   string
		retain int // 0: refused
	}{
		"default":         {r.body, 30},
		"null retain":     {with(`"retain_days":null`), 30},
		"one day":         {with(`"retain_days":1`), 1},
		"thirty days":     {with(`"retain_days":30`), 30},
		"zero days":       {with(`"retain_days":0`), 0},
		"31 days":         {with(`"retain_days":31`), 0},
		"negative days":   {with(`"retain_days":-1`), 0},
		"fraction":        {with(`"retain_days":1.5`), 0},
		"no audience":     {`{"documents":[{"content":"x"}],"idempotency_key":"k"}`, 0},
		"no documents":    {`{"audience":["a"],"idempotency_key":"k"}`, 0},
		"no key":          {`{"audience":["a"],"documents":[{"content":"x"}]}`, 0},
		"not an object":   {`[]`, 0},
		"null":            {`null`, 0},
		"empty":           {``, 0},
		"wrong item type": {`{"audience":"a","documents":[{"content":"x"}],"idempotency_key":"k"}`, 0},
	} {
		svc := newFakeSnapshots()
		h, _ := newSnapshotHarness(t, svc)
		rec := h.do(collabA, r.method, r.path, c.body)
		if c.retain != 0 {
			if rec.Code != 201 || svc.stageIn.RetainDays != c.retain {
				t.Errorf("%s = %d retain %d, want %d: %s", name, rec.Code, svc.stageIn.RetainDays, c.retain, rec.Body.String())
			}
			continue
		}
		if rec.Code != 400 || collabCode(rec) != "collab_invalid" || len(svc.called()) != 0 {
			t.Errorf("%s = %d %s calls %v", name, rec.Code, rec.Body.String(), svc.called())
		}
		if e := h.lastAudit(); e.Operation != r.op || e.Status != "denied" || e.RefusalCode != "collab_invalid" {
			t.Errorf("%s audit = %+v", name, e)
		}
	}
}

func TestCollabSnapshotList(t *testing.T) {
	svc := newFakeSnapshots()
	h, st := newSnapshotHarness(t, svc)
	got := decodeSnap(t, h.do(collabB, "GET", "/snapshots", ""), 200)
	wantJSON(t, got, `{"snapshots":[{`+snapRecordJSON+`,`+snapGrantJSON+`}],"truncated":true,"content_is_untrusted_data":true}`)
	if !slices.Equal(svc.args, []string{collabB}) || len(st.calls) != 0 {
		t.Errorf("args %v store %v", svc.args, st.calls)
	}
	wantAudit(t, h, "collab.snapshot.list", collabB, map[string]string{"owner_principal": collabA, "items": "1", "truncated": "true", "snapshot_id_1": snapID})

	// The owner's own item carries the owner facts and the owner path no grant.
	owned := snapFixture()
	owned.Owner = snapOwnerFacts()
	svc.list = collab.SnapshotList{Items: []collab.SnapshotRead{{Snapshot: owned, Evidence: collab.AccessEvidence{AuthorityRevision: 7}}}}
	got = decodeSnap(t, h.do(collabA, "GET", "/snapshots", ""), 200)
	wantJSON(t, got, `{"snapshots":[{`+snapRecordJSON+`,`+snapOwnerJSON+`,"authority_revision":7}],"truncated":false,"content_is_untrusted_data":true}`)

	svc.list = collab.SnapshotList{}
	got = decodeSnap(t, h.do(collabA, "GET", "/snapshots", ""), 200)
	wantJSON(t, got, `{"snapshots":[],"truncated":false,"content_is_untrusted_data":true}`)
}

func TestCollabSnapshotGetOwner(t *testing.T) {
	svc := newFakeSnapshots()
	h, st := newSnapshotHarness(t, svc)
	r := snapRouteNamed("get")
	got := decodeSnap(t, h.do(collabA, r.method, r.path, ""), 200)
	wantJSON(t, got, `{"snapshot":{`+snapRecordJSON+`,`+snapOwnerJSON+`},"stages":[{`+snapStageJSON+
		`}],"authority_revision":7,"content_is_untrusted_data":true}`)
	if !slices.Equal(svc.args, []string{snapProject, collabA}) || len(st.calls) != 0 {
		t.Errorf("args %v store %v", svc.args, st.calls)
	}
	wantAudit(t, h, r.op, collabA, map[string]string{"project_id": snapProject, "owner_principal": collabA,
		"authority_revision_observed": "7", "snapshot_id": snapID, "version": "4", "state": "published", "sources": "1", "stages": "1"})

	// No stage is an empty list for the owner.
	svc.read.Stages = nil
	got = decodeSnap(t, h.do(collabA, r.method, r.path, ""), 200)
	if s, ok := got["stages"].([]any); !ok || len(s) != 0 {
		t.Errorf("stages = %v", got["stages"])
	}

	// Nothing published: the stages alone are the owner's answer.
	svc.read = collab.SnapshotRead{Stages: []collab.Snapshot{snapStageFixture()}, Evidence: collab.AccessEvidence{AuthorityRevision: 7}}
	got = decodeSnap(t, h.do(collabA, r.method, r.path, ""), 200)
	wantJSON(t, got, `{"stages":[{`+snapStageJSON+`}],"authority_revision":7,"content_is_untrusted_data":true}`)
	wantAudit(t, h, r.op, collabA, map[string]string{"project_id": snapProject, "owner_principal": collabA,
		"authority_revision_observed": "7", "sources": "0", "stages": "1"})
}

// A caller the service did not treat as the owner sees no audience principal,
// salt, base version or stage, whatever else the answer holds.
func TestCollabSnapshotNonOwnerView(t *testing.T) {
	stageNoFacts := snapStageFixture()
	stageNoFacts.Owner = nil
	for name, read := range map[string]collab.SnapshotRead{
		"grantee":                   {Snapshot: snapFixture(), Evidence: snapEvidence()},
		"stages beside a grantee":   {Snapshot: snapFixture(), Stages: []collab.Snapshot{snapStageFixture()}, Evidence: snapEvidence()},
		"stages without facts":      {Stages: []collab.Snapshot{stageNoFacts}, Evidence: snapEvidence()},
		"one stage without facts":   {Stages: []collab.Snapshot{snapStageFixture(), stageNoFacts}, Evidence: snapEvidence()},
		"nothing published at all":  {Evidence: snapEvidence()},
		"stage facts under no read": {Snapshot: snapFixture(), Stages: []collab.Snapshot{stageNoFacts}, Evidence: snapEvidence()},
	} {
		svc := newFakeSnapshots()
		svc.read = read
		svc.list = collab.SnapshotList{Items: []collab.SnapshotRead{read}}
		h, _ := newSnapshotHarness(t, svc)
		for _, route := range []string{"get", "list"} {
			if route == "list" && read.Snapshot.ID == "" {
				continue
			}
			r := snapRouteNamed(route)
			rec := h.do(collabB, r.method, r.path, "")
			decodeSnap(t, rec, 200)
			for _, banned := range []string{collabB, collabC, sentSalt, `"salt"`, `"base_version"`, `"audience"`,
				`"stage_expires_at"`, `"stages"`, snapStageID} {
				if strings.Contains(rec.Body.String(), banned) {
					t.Errorf("%s %s: the answer holds %s: %s", name, route, banned, rec.Body.String())
				}
			}
		}
	}
}

func TestCollabSnapshotSearch(t *testing.T) {
	svc := newFakeSnapshots()
	h, st := newSnapshotHarness(t, svc)
	r := snapRouteNamed("search")
	got := decodeSnap(t, h.do(collabB, r.method, r.path+"?query=other&snapshot_id=x", r.body), 200)
	wantJSON(t, got, `{`+snapRefJSON+`,`+snapGrantJSON+`,"matches":[{"source":`+snapSourceJSON+
		`,"start_line":1,"end_line":2,"snippet":"`+sentSnippet+`"}],"truncated":true,"insufficient_evidence":false,"content_is_untrusted_data":true}`)
	if want := (collab.SearchInput{ProjectID: snapProject, Caller: collabB, Query: sentQuery}); svc.searchIn != want {
		t.Errorf("search input = %+v", svc.searchIn)
	}
	wantAudit(t, h, r.op, collabB, map[string]string{"project_id": snapProject, "owner_principal": collabA, "grant_id": "cgr_1",
		"authority_revision_observed": "7", "snapshot_id": snapID, "version": "4", "matches": "1", "truncated": "true"})
	if len(st.calls) != 0 {
		t.Errorf("store %v", st.calls)
	}

	// No match is said, never invented.
	svc.search = collab.SearchResult{Ref: snapFixture().Ref(), Evidence: snapEvidence(), InsufficientEvidence: true}
	got = decodeSnap(t, h.do(collabB, r.method, r.path, `{"query":"abc","snapshot_id":"`+snapID+`","caller":"`+collabA+`"}`), 200)
	wantJSON(t, got, `{`+snapRefJSON+`,`+snapGrantJSON+`,"matches":[],"truncated":false,"insufficient_evidence":true,"content_is_untrusted_data":true}`)
	if want := (collab.SearchInput{ProjectID: snapProject, Caller: collabB, SnapshotID: snapID, Query: "abc"}); svc.searchIn != want {
		t.Errorf("pinned search input = %+v", svc.searchIn)
	}
}

func TestCollabSnapshotSearchQueryBounds(t *testing.T) {
	r := snapRouteNamed("search")
	for q, ok := range map[string]bool{
		"": false, "ab": false, "abc": true, "éé": true,
		strings.Repeat("q", 200): true, strings.Repeat("q", 201): false, strings.Repeat("é", 101): false,
	} {
		svc := newFakeSnapshots()
		h, _ := newSnapshotHarness(t, svc)
		rec := h.do(collabB, r.method, r.path, `{"query":"`+q+`"}`)
		if ok && (rec.Code != 200 || svc.searchIn.Query != q) {
			t.Errorf("%d bytes = %d %s", len(q), rec.Code, rec.Body.String())
		}
		if !ok && (rec.Code != 400 || collabCode(rec) != "collab_invalid" || len(svc.called()) != 0) {
			t.Errorf("%d bytes = %d calls %v", len(q), rec.Code, svc.called())
		}
	}
}

func TestCollabSnapshotReadSource(t *testing.T) {
	svc := newFakeSnapshots()
	h, st := newSnapshotHarness(t, svc)
	r := snapRouteNamed("read")
	got := decodeSnap(t, h.do(collabB, r.method, r.path+"?start_line=2&end_line=2&caller="+collabA, ""), 200)
	wantJSON(t, got, `{`+snapRefJSON+`,`+snapGrantJSON+`,"source":`+snapSourceJSON+
		`,"published_at":"2026-12-04T10:00:00Z","retain_until":"2027-01-03T10:00:00Z","start_line":2,"end_line":2,`+
		`"complete":false,"content":"`+sentContent+`","content_is_untrusted_data":true}`)
	if want := (collab.ReadInput{ProjectID: snapProject, Caller: collabB, SnapshotID: snapID, SourceID: snapSource,
		StartLine: 2, EndLine: 2}); svc.readIn != want {
		t.Errorf("read input = %+v", svc.readIn)
	}
	wantAudit(t, h, r.op, collabB, map[string]string{"project_id": snapProject, "owner_principal": collabA, "grant_id": "cgr_1",
		"authority_revision_observed": "7", "snapshot_id": snapID, "version": "4", "source_id": snapSource,
		"start_line": "2", "end_line": "2", "bytes": strconv.Itoa(len(sentContent)), "complete": "false"})
	if len(st.calls) != 0 {
		t.Errorf("store %v", st.calls)
	}
}

func TestCollabSnapshotReadSourceRange(t *testing.T) {
	r := snapRouteNamed("read")
	for query, want := range map[string][2]int{
		"": {0, 0}, "?other=1": {0, 0}, "?start_line=0&end_line=0": {0, 0}, "?start_line=1&end_line=1": {1, 1},
		"?start_line=2&end_line=9": {2, 9},
	} {
		svc := newFakeSnapshots()
		h, _ := newSnapshotHarness(t, svc)
		rec := h.do(collabB, r.method, r.path+query, "")
		if rec.Code != 200 || svc.readIn.StartLine != want[0] || svc.readIn.EndLine != want[1] {
			t.Errorf("%q = %d %+v", query, rec.Code, svc.readIn)
		}
	}
	for _, query := range []string{
		"?start_line=1", "?end_line=1", "?start_line=&end_line=", "?start_line=0&end_line=3", "?start_line=3&end_line=2",
		"?start_line=3&end_line=0", "?start_line=-1&end_line=2", "?start_line=%2B1&end_line=2", "?start_line=a&end_line=2",
		"?start_line=1&end_line=b", "?start_line=1&start_line=2&end_line=3", "?start_line=1&end_line=2&end_line=3",
		"?start_line=1&end_line=2147483648", "?start_line=%zz", "?start_line=1;end_line=2", "?start_line=%zz&end_line=%zz",
	} {
		svc := newFakeSnapshots()
		h, _ := newSnapshotHarness(t, svc)
		rec := h.do(collabB, r.method, r.path+query, "")
		if rec.Code != 400 || collabCode(rec) != "collab_invalid" || len(svc.called()) != 0 {
			t.Errorf("%q = %d %s calls %v", query, rec.Code, rec.Body.String(), svc.called())
		}
	}
}

func TestCollabSnapshotUnshare(t *testing.T) {
	svc := newFakeSnapshots()
	h, st := newSnapshotHarness(t, svc)
	r := snapRouteNamed("unshare")
	got := decodeSnap(t, h.do(collabA, r.method, r.path+"?actor="+collabD, `{"actor":"`+collabD+`"}`), 200)
	wantJSON(t, got, `{"project_id":"`+snapProject+`","unshared":["`+snapID+`"],"discarded":["`+snapStageID+`"]}`)
	if !slices.Equal(svc.args, []string{snapProject, collabA}) || len(st.calls) != 0 {
		t.Errorf("args %v store %v", svc.args, st.calls)
	}
	wantAudit(t, h, r.op, collabA, map[string]string{"project_id": snapProject, "owner_principal": collabA,
		"unshared": "1", "discarded": "1", "unshared_id_1": snapID, "discarded_id_1": snapStageID})

	// Repeating it is an empty result, as lists.
	svc.unshare = collab.UnshareResult{ProjectID: snapProject}
	got = decodeSnap(t, h.do(collabA, r.method, r.path, ""), 200)
	wantJSON(t, got, `{"project_id":"`+snapProject+`","unshared":[],"discarded":[]}`)
}

// Every audit read surface passes rows through audit.RedactEntry, which masks
// long values: the ids of many snapshots have to survive it.
func TestCollabSnapshotAuditIDsSurviveRedaction(t *testing.T) {
	ids := func(from, n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = "csn_" + strings.Repeat("0", 22) + strconv.Itoa(from+i)
		}
		return out
	}
	svc := newFakeSnapshots()
	svc.list = collab.SnapshotList{}
	listed := ids(1000, collab.MaxSharedSnapshotsListed)
	for _, id := range listed {
		s := snapFixture()
		s.ID = id
		svc.list.Items = append(svc.list.Items, collab.SnapshotRead{Snapshot: s, Evidence: snapEvidence()})
	}
	unshared, discarded := ids(2000, 5), ids(3000, 20)
	svc.unshare = collab.UnshareResult{ProjectID: snapProject, Unshared: unshared, Discarded: discarded}
	h, _ := newSnapshotHarness(t, svc)
	for route, want := range map[string]map[string][]string{
		"list":    {"snapshot_id": listed},
		"unshare": {"unshared_id": unshared, "discarded_id": discarded},
	} {
		r := snapRouteNamed(route)
		decodeSnap(t, h.do(collabA, r.method, r.path, ""), 200)
		got := audit.RedactEntry(h.lastAudit()).Parameters
		for key, list := range want {
			for i, id := range list {
				if k := key + "_" + strconv.Itoa(i+1); got[k] != id {
					t.Errorf("%s %s = %q, want %s", route, k, got[k], id)
				}
			}
		}
		for k, v := range got {
			if v == "[REDACTED]" {
				t.Errorf("%s %s is masked", route, k)
			}
		}
	}
}

// The state of a view is the effective one: a stage or publication past its
// time is expired, whatever the row still says.
func TestCollabSnapshotViewEffectiveState(t *testing.T) {
	published := snapFixture()
	published.Owner = snapOwnerFacts()
	published.EffectiveState = "expired"
	stage := snapStageFixture()
	stage.EffectiveState = "expired"
	svc := newFakeSnapshots()
	svc.read = collab.SnapshotRead{Snapshot: published, Stages: []collab.Snapshot{stage}, Evidence: snapEvidence()}
	svc.list = collab.SnapshotList{Items: []collab.SnapshotRead{{Snapshot: published, Evidence: snapEvidence()}}}
	svc.staged = stage
	h, _ := newSnapshotHarness(t, svc)
	state := func(v any) any {
		m, _ := v.(map[string]any)
		return m["state"]
	}
	first := func(v any) any {
		l, _ := v.([]any)
		if len(l) != 1 {
			t.Fatalf("not one record: %v", v)
		}
		return l[0]
	}
	call := func(route string, status int) map[string]any {
		r := snapRouteNamed(route)
		return decodeSnap(t, h.do(collabA, r.method, r.path, r.body), status)
	}
	got := call("get", 200)
	if state(got["snapshot"]) != "expired" || state(first(got["stages"])) != "expired" {
		t.Errorf("get = %v and %v, want expired", state(got["snapshot"]), state(first(got["stages"])))
	}
	if s := h.lastAudit().Parameters["state"]; s != "expired" {
		t.Errorf("get audit state = %q", s)
	}
	if s := state(first(call("list", 200)["snapshots"])); s != "expired" {
		t.Errorf("list = %v, want expired", s)
	}
	if s := call("stage", 201)["state"]; s != "expired" {
		t.Errorf("stage = %v, want expired", s)
	}
	// A record the service gave no effective state shows its stored one.
	svc.staged.EffectiveState = ""
	if s := call("stage", 201)["state"]; s != "staged" {
		t.Errorf("without an effective state = %v, want staged", s)
	}
}

func TestCollabSnapshotRouteErrors(t *testing.T) {
	var doc struct {
		Paths map[string]map[string]struct {
			Responses map[string]struct {
				Description string `yaml:"description"`
			} `yaml:"responses"`
		} `yaml:"paths"`
	}
	if err := yaml.Unmarshal(openapi.Spec, &doc); err != nil {
		t.Fatal(err)
	}
	covered := map[string]bool{}
	for _, r := range snapRoutes() {
		method, path, _ := strings.Cut(r.spec, " ")
		op, ok := doc.Paths[path][method]
		if !ok {
			t.Fatalf("%s is not in OpenAPI", r.spec)
		}
		for _, sentinel := range r.errs {
			found := false
			for _, c := range snapErrCodes {
				if !errors.Is(c.err, sentinel) {
					continue
				}
				found, covered[c.code] = true, true
				svc := newFakeSnapshots()
				svc.err = c.err
				h, st := newSnapshotHarness(t, svc)
				rec := h.do(collabB, r.method, r.path, r.body)
				if rec.Code != c.status || collabCode(rec) != c.code {
					t.Errorf("%s %v = %d %s, want %d %s", r.name, c.err, rec.Code, rec.Body.String(), c.status, c.code)
				}
				// A refusal releases nothing of the record the service also returned.
				if strings.Contains(rec.Body.String(), "SENTINEL") || strings.Contains(rec.Body.String(), snapDigest) {
					t.Errorf("%s %v released data: %s", r.name, c.err, rec.Body.String())
				}
				status := "denied"
				if c.status >= 500 {
					status = "error"
				}
				if e := h.lastAudit(); e.Operation != r.op || e.Status != status || e.RefusalCode != c.code {
					t.Errorf("%s %v audit = %s %s %s", r.name, c.err, e.Operation, e.Status, e.RefusalCode)
				}
				if !slices.Equal(svc.called(), []string{r.call}) || len(st.calls) != 0 {
					t.Errorf("%s %v calls %v store %v", r.name, c.err, svc.called(), st.calls)
				}
				if !strings.Contains(op.Responses[strconv.Itoa(c.status)].Description, c.code) {
					t.Errorf("OpenAPI %s %d does not name %s", r.spec, c.status, c.code)
				}
			}
			if !found {
				t.Errorf("%s: no code row for %v", r.name, sentinel)
			}
		}
		// Any other failure is a failed store, never an empty answer, and its
		// text stays on the server.
		svc := newFakeSnapshots()
		svc.err = errors.New("pq: " + sentRaw)
		h, _ := newSnapshotHarness(t, svc)
		rec := h.do(collabB, r.method, r.path, r.body)
		if rec.Code != 503 || collabCode(rec) != "collab_store_unavailable" || strings.Contains(rec.Body.String(), "SENTINEL") {
			t.Errorf("%s unknown error = %d %s", r.name, rec.Code, rec.Body.String())
		}
	}
	for _, c := range snapErrCodes {
		if !covered[c.code] {
			t.Errorf("no route covers %s", c.code)
		}
	}
}

// Who may see a project is the service's answer: the route asks it with the
// verified principal and passes "not found" on unchanged.
func TestCollabSnapshotNonMemberGetsProjectNotFound(t *testing.T) {
	for _, r := range snapRoutes() {
		if r.name == "list" {
			continue
		}
		svc := newFakeSnapshots()
		svc.err = collab.ErrNotFound
		h, st := newSnapshotHarness(t, svc)
		rec := h.do(collabD, r.method, r.path, r.body)
		if rec.Code != 404 || collabCode(rec) != "collab_project_not_found" || len(st.calls) != 0 {
			t.Errorf("%s = %d %s store %v", r.name, rec.Code, rec.Body.String(), st.calls)
		}
		caller := svc.stageIn.Actor + svc.searchIn.Caller + svc.readIn.Caller
		if len(svc.args) == 2 {
			caller = svc.args[1]
		}
		if caller != collabD {
			t.Errorf("%s asked as %q", r.name, caller)
		}
	}
}

func TestCollabSnapshotRawInput(t *testing.T) {
	deep := strings.Repeat("[", 33) + strings.Repeat("]", 33)
	for _, name := range []string{"stage", "search"} {
		r := snapRouteNamed(name)
		marker := sentContent
		if name == "search" {
			marker = sentQuery
		}
		for bad, body := range map[string]string{
			"lone high surrogate": strings.Replace(r.body, marker, marker+`\ud800`, 1),
			"lone low surrogate":  strings.Replace(r.body, marker, marker+`\udc00`, 1),
			"surrogate in a key":  strings.Replace(r.body, `{`, `{"\ud800":1,`, 1),
			"invalid utf-8":       strings.Replace(r.body, marker, marker+"\xff", 1),
			"encoded surrogate":   strings.Replace(r.body, marker, marker+"\xed\xa0\x80", 1),
			"duplicate key":       strings.Replace(r.body, `{`, `{"x":"`+sentRaw+`","x":1,`, 1),
			"byte order mark":     "\xef\xbb\xbf" + r.body,
			"trailing value":      r.body + `{}`,
			"too deep":            strings.Replace(r.body, `{`, `{"x":`+deep+`,`, 1),
		} {
			svc := newFakeSnapshots()
			h, _ := newSnapshotHarness(t, svc)
			rec := h.do(collabA, r.method, r.path, body)
			if rec.Code != 400 || collabCode(rec) != "collab_invalid" || len(svc.called()) != 0 {
				t.Errorf("%s %s = %d %s calls %v", name, bad, rec.Code, rec.Body.String(), svc.called())
			}
			if strings.Contains(rec.Body.String(), "SENTINEL") {
				t.Errorf("%s %s echoes input: %s", name, bad, rec.Body.String())
			}
		}
		// A paired surrogate and an escaped key are strict JSON: the check is
		// not the bridge pre-check, which refuses escaped keys.
		svc := newFakeSnapshots()
		h, _ := newSnapshotHarness(t, svc)
		body := strings.Replace(strings.Replace(r.body, marker, marker+`😀`, 1), `{`, `{"x":1,`, 1)
		if rec := h.do(collabA, r.method, r.path, body); rec.Code >= 300 || len(svc.called()) != 1 {
			t.Errorf("%s strict body = %d %s", name, rec.Code, rec.Body.String())
		}
	}
}

func TestCollabSnapshotBodyLimits(t *testing.T) {
	for name, limit := range map[string]int{"stage": 2 << 20, "search": 64 << 10} {
		r := snapRouteNamed(name)
		pad := func(n int) string { return r.body + strings.Repeat(" ", n-len(r.body)) }
		svc := newFakeSnapshots()
		h, _ := newSnapshotHarness(t, svc)
		// At the limit, which for stage is also above the 1 MiB cap of the
		// bridge pre-check.
		if rec := h.do(collabA, r.method, r.path, pad(limit)); rec.Code >= 300 || len(svc.called()) != 1 {
			t.Errorf("%s at the limit = %d %s", name, rec.Code, rec.Body.String())
		}
		svc = newFakeSnapshots()
		h, _ = newSnapshotHarness(t, svc)
		rec := h.do(collabA, r.method, r.path, pad(limit+1))
		if rec.Code != 413 || collabCode(rec) != "collab_content_too_large" || len(svc.called()) != 0 {
			t.Errorf("%s over the limit = %d %s calls %v", name, rec.Code, rec.Body.String(), svc.called())
		}
		if e := h.lastAudit(); e.Operation != r.op || e.RefusalCode != "collab_content_too_large" {
			t.Errorf("%s audit = %+v", name, e)
		}
	}
}

// A body is bounded in JSON values before any decoder builds from it: 2 MiB of
// empty documents decoded into hundreds of MiB.
func TestCollabSnapshotBodyValueLimit(t *testing.T) {
	// The values of each body before the padding: containers and scalars.
	for name, base := range map[string]int{"stage": 13, "search": 2} {
		r := snapRouteNamed(name)
		// withValues pads the body with an ignored array to n values.
		withValues := func(n int) string {
			zeros := n - base - 1 // the array is a value itself
			return strings.Replace(r.body, `{`, `{"x":[0`+strings.Repeat(",0", zeros-1)+`],`, 1)
		}
		svc := newFakeSnapshots()
		h, _ := newSnapshotHarness(t, svc)
		if rec := h.do(collabA, r.method, r.path, withValues(10000)); rec.Code >= 300 || len(svc.called()) != 1 {
			t.Errorf("%s at 10000 values = %d %s", name, rec.Code, rec.Body.String())
		}
		svc = newFakeSnapshots()
		h, _ = newSnapshotHarness(t, svc)
		rec := h.do(collabA, r.method, r.path, withValues(10001))
		if rec.Code != 413 || collabCode(rec) != "collab_content_too_large" || len(svc.called()) != 0 {
			t.Errorf("%s at 10001 values = %d %s calls %v", name, rec.Code, rec.Body.String(), svc.called())
		}
		if e := h.lastAudit(); e.Operation != r.op || e.Status != "denied" || e.RefusalCode != "collab_content_too_large" {
			t.Errorf("%s audit = %+v", name, e)
		}
	}

	r := snapRouteNamed("stage")
	head := `{"audience":["a"],"idempotency_key":"k","documents":[{}`
	body := head + strings.Repeat(",{}", (2<<20-len(head)-2)/3) + `]}`
	svc := newFakeSnapshots()
	h, _ := newSnapshotHarness(t, svc)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	rec := h.do(collabA, r.method, r.path, body)
	runtime.ReadMemStats(&after)
	if rec.Code != 413 || collabCode(rec) != "collab_content_too_large" || len(svc.called()) != 0 {
		t.Fatalf("flat body = %d %s calls %v", rec.Code, rec.Body.String(), svc.called())
	}
	// Reading 2 MiB costs a few times its size; decoding it cost over 400 MiB.
	if got := (after.TotalAlloc - before.TotalAlloc) >> 20; got > 64 {
		t.Errorf("a refused flat body allocated %d MiB", got)
	}
}

// encoding/json matches field names without case and takes the last, so a body
// may spell a field only as its exact name.
func TestCollabSnapshotFieldNameCase(t *testing.T) {
	for name, bad := range map[string][]string{
		"stage": {
			`"retain_days":1,"Retain_Days":30`, `"Retain_Days":30`, `"AUDIENCE":["` + collabD + `"]`,
			`"Documents":[]`, `"idempotency_Key":"other"`, "\"idempotency_\u212aey\":\"other\"",
			`"\u0041udience":["a"]`,
		},
		"search": {`"Query":"other"`, `"snapshot_ID":"x"`, "\"\u017fnapshot_id\":\"x\""},
	} {
		r := snapRouteNamed(name)
		for _, field := range bad {
			// After the exact fields, where the variant would win.
			body := strings.TrimSuffix(r.body, `}`) + `,` + field + `}`
			svc := newFakeSnapshots()
			h, _ := newSnapshotHarness(t, svc)
			rec := h.do(collabA, r.method, r.path, body)
			if rec.Code != 400 || collabCode(rec) != "collab_invalid" || len(svc.called()) != 0 {
				t.Errorf("%s %s = %d %s calls %v", name, field, rec.Code, rec.Body.String(), svc.called())
			}
		}
	}
	r := snapRouteNamed("stage")
	for _, field := range []string{"Path", "SECTION", "Revision", "kinD", "Classification", "Content", "\u017fection"} {
		body := strings.Replace(r.body, `"documents":[{`, `"documents":[{"path":"p","kind":"original"},{"`+field+`":"x",`, 1)
		svc := newFakeSnapshots()
		h, _ := newSnapshotHarness(t, svc)
		rec := h.do(collabA, r.method, r.path, body)
		if rec.Code != 400 || collabCode(rec) != "collab_invalid" || len(svc.called()) != 0 {
			t.Errorf("document %s = %d %s calls %v", field, rec.Code, rec.Body.String(), svc.called())
		}
	}
	// A key that is no field in any case is still ignored, at both levels.
	body := strings.Replace(r.body, `"documents":[{`, `"Extra":{"Content":1},"documents":[{"Note":1,`, 1)
	svc := newFakeSnapshots()
	h, _ := newSnapshotHarness(t, svc)
	if rec := h.do(collabA, r.method, r.path, body); rec.Code != 201 || len(svc.called()) != 1 {
		t.Errorf("unknown keys = %d %s", rec.Code, rec.Body.String())
	}
}

// A body that fails while it is read is not the shorter body that arrived.
func TestCollabSnapshotBodyReadFailure(t *testing.T) {
	for _, name := range []string{"stage", "search"} {
		r := snapRouteNamed(name)
		svc := newFakeSnapshots()
		h, _ := newSnapshotHarness(t, svc)
		req := httptest.NewRequest(r.method, "/api/v1/collab"+r.path,
			io.MultiReader(strings.NewReader(r.body), iotest.ErrReader(errors.New("connection reset"))))
		req.Host = auth.ConnectHost
		req.RemoteAddr = "127.0.0.1:5000"
		req.Header.Set("Authorization", "Bearer "+h.token(collabA))
		rec := httptest.NewRecorder()
		h.router.ServeHTTP(rec, req)
		if rec.Code != 400 || collabCode(rec) != "collab_invalid" || len(svc.called()) != 0 {
			t.Errorf("%s = %d %s calls %v", name, rec.Code, rec.Body.String(), svc.called())
		}
	}
}

func TestCollabSnapshotCallersRefused(t *testing.T) {
	svc := newFakeSnapshots()
	h, _ := newSnapshotHarness(t, svc)
	for name, aud := range map[string][]string{
		"default":         {connectTestBase},
		"support":         {connectTestSupport},
		"glovo":           {auth.GlovoResourceIntended},
		"connect+default": {auth.ConnectResource, connectTestBase},
		"aud-less":        nil,
	} {
		tok := forgeCollabToken(connectTestSecret, collabA, aud)
		for _, r := range snapRoutes() {
			rec := h.doTok(tok, r.method, r.path, r.body)
			if rec.Code != 401 && rec.Code != 403 {
				t.Errorf("%s %s = %d %s", name, r.name, rec.Code, rec.Body.String())
			}
		}
	}
	agent := auth.NewAgentUser("implementer", auth.AgentRun{RunID: "r", ExecutionID: "we_1"})
	surface := auth.NewSurfaceUser("telegram")
	users := map[string]*auth.User{
		"agent":     withPrincipal(t, agent, collabA),
		"delegated": withPrincipal(t, auth.NewDelegatedUser("alice", nil, agent), collabA),
		"relayed":   withPrincipal(t, auth.NewRelayedUser("alice", nil, surface), collabA),
		"service":   auth.NewServiceUser(),
		"none":      nil,
	}
	log := audit.NewLogger()
	hh := &Handlers{opts: Options{TenantAuthzMode: TenantAuthzPrincipal, AuditLog: log, CollabSnapshots: svc}}
	router := hh.collabRoutes(&fakeCollab{})
	for name, u := range users {
		for _, r := range snapRoutes() {
			req := httptest.NewRequest(r.method, "/api/v1/collab"+r.path, strings.NewReader(r.body))
			if u != nil {
				req = req.WithContext(auth.WithUser(req.Context(), u))
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != 403 || (collabCode(rec) != "collab_audience_refused" && collabCode(rec) != "collab_caller_refused") {
				t.Errorf("%s %s = %d %s", name, r.name, rec.Code, rec.Body.String())
			}
			if e := log.List(1)[0]; e.Operation != r.op || e.Status != "denied" {
				t.Errorf("%s %s audit = %+v", name, r.name, e)
			}
		}
	}
	// Outside principal mode nothing is served.
	legacy := &Handlers{opts: Options{TenantAuthzMode: TenantAuthzLegacy, AuditLog: log, CollabSnapshots: svc}}
	for _, r := range snapRoutes() {
		rec := httptest.NewRecorder()
		legacy.collabRoutes(&fakeCollab{}).ServeHTTP(rec, httptest.NewRequest(r.method, "/api/v1/collab"+r.path, strings.NewReader(r.body)))
		if rec.Code != 503 || collabCode(rec) != "connect_unavailable" {
			t.Errorf("legacy %s = %d %s", r.name, rec.Code, rec.Body.String())
		}
	}
	if len(svc.called()) != 0 {
		t.Fatalf("service called: %v", svc.called())
	}
}

// A delegated or relayed caller never holds the Connect audience, so no request
// can reach the write check of a route today; it is the second line. This reads
// the handlers: stage and unshare ask it as writes, the reads do not.
func TestCollabSnapshotCallerCheckClasses(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "handlers_collab_snapshot.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok {
			continue
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "collabCaller" && len(call.Args) == 4 {
				write, _ := call.Args[3].(*ast.Ident)
				if write == nil {
					t.Fatalf("%s: the write argument is not a literal", fn.Name.Name)
				}
				got[fn.Name.Name] = write.Name
			}
			return true
		})
	}
	want := map[string]string{"stageSnapshot": "true", "unshareSnapshot": "true", "listSnapshots": "false",
		"getSnapshot": "false", "searchSnapshot": "false", "readSource": "false"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("caller checks = %v, want %v", got, want)
	}
}

// Audit rows and logs carry ids and counts, on success, on every refusal and
// on a failed store: no content, label, query, snippet, salt, title or text
// taken from a path or query string.
func TestCollabSnapshotAuditRedaction(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	svc := newFakeSnapshots()
	h, _ := newSnapshotHarness(t, svc)
	rows := 0
	do := func(method, path, body string) {
		h.do(collabA, method, path, body)
		rows++
	}
	for _, r := range snapRoutes() {
		do(r.method, r.path, r.body)
	}
	svc.err = collab.ErrSnapshotNotFound
	for _, r := range snapRoutes() {
		do(r.method, r.path, r.body)
	}
	// Ids of any other shape are passed on to the service and never recorded.
	bad := "/projects/" + sentRaw + "/"
	do("POST", bad+"snapshots", snapStageBody())
	do("GET", bad+"snapshot", "")
	do("DELETE", bad+"snapshot", "")
	do("POST", bad+"snapshot/search", `{"query":"`+sentQuery+`","snapshot_id":"`+sentRaw+`"}`)
	do("GET", bad+"snapshots/"+sentRaw+"/sources/"+sentRaw, "")
	do("GET", bad+"snapshots/csn_"+sentRaw+"/sources/src_"+sentRaw+"?"+sentRaw+"=1", "")
	if svc.readIn.ProjectID != sentRaw || svc.readIn.SourceID != "src_"+sentRaw {
		t.Errorf("an odd id did not reach the service: %+v", svc.readIn)
	}
	svc.err = nil
	// Refused before the service.
	read := snapRouteNamed("read")
	do(read.method, read.path+"?start_line="+sentRaw+"&end_line=1", "")
	do("POST", "/projects/"+snapProject+"/snapshots", `{"audience":"`+sentRaw+`"}`)
	do("POST", "/projects/"+snapProject+"/snapshots", `{"x":"`+sentContent+`","x":1}`)
	do("POST", "/projects/"+snapProject+"/snapshot/search", `{"query":"`+strings.Repeat(sentQuery, 20)+`"}`)

	entries := h.log.List(200)
	if len(entries) != rows {
		t.Fatalf("audit rows = %d, want one per request, %d", len(entries), rows)
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	for where, text := range map[string]string{"audit": string(raw), "log": logs.String()} {
		for _, secret := range []string{"SENTINEL", sentSalt, snapDigest} {
			if strings.Contains(text, secret) {
				i := strings.Index(text, secret)
				t.Errorf("%s holds %s: ...%s...", where, secret, text[max(0, i-200):min(len(text), i+100)])
			}
		}
	}
	if !strings.Contains(logs.String(), `"msg":"audit"`) {
		t.Fatal("the log capture saw no audit line")
	}
}

// The snapshot surface has exactly its six routes. None publishes or discards:
// that is the owner's decide page.
func TestCollabSnapshotRouteSet(t *testing.T) {
	var got []string
	base := collabRouteListWith(t, &fakeCollab{}, Options{})
	for _, r := range collabRouteListWith(t, &fakeCollab{}, Options{CollabSnapshots: &fakeCollabSnapshots{}}) {
		if !slices.Contains(base, r) {
			got = append(got, r)
		}
	}
	var want []string
	for _, r := range snapRoutes() {
		want = append(want, r.spec)
	}
	sort.Strings(got)
	sort.Strings(want)
	if !slices.Equal(got, want) || len(got) != collabSnapshotRouteCount {
		t.Errorf("snapshot routes\n got %v\nwant %v", got, want)
	}
	svc := newFakeSnapshots()
	h, _ := newSnapshotHarness(t, svc)
	for _, path := range []string{
		"/projects/" + snapProject + "/snapshot/publish", "/projects/" + snapProject + "/snapshots/" + snapID + "/publish",
		"/projects/" + snapProject + "/snapshots/" + snapID + "/discard", "/snapshots/" + snapID + "/publish",
	} {
		for _, method := range []string{"POST", "PUT", "PATCH"} {
			if rec := h.do(collabA, method, path, `{}`); rec.Code != 404 && rec.Code != 405 {
				t.Errorf("%s %s = %d", method, path, rec.Code)
			}
		}
	}
	if len(svc.called()) != 0 {
		t.Errorf("service called: %v", svc.called())
	}
}

// With no snapshot service nothing of the surface answers.
func TestCollabSnapshotRoutesNotMounted(t *testing.T) {
	st := &fakeCollab{project: ownedProject()}
	h := newCollabHarness(t, st, collabRoles{})
	for _, r := range snapRoutes() {
		if rec := h.do(collabA, r.method, r.path, r.body); rec.Code != 404 && rec.Code != 405 {
			t.Errorf("%s = %d %s", r.name, rec.Code, rec.Body.String())
		}
	}
	// And with one, only on the Connect host.
	svc := newFakeSnapshots()
	h, _ = newSnapshotHarness(t, svc)
	for _, r := range snapRoutes() {
		req := httptest.NewRequest(r.method, "/api/v1/collab"+r.path, strings.NewReader(r.body))
		req.Host = "api.mctl.ai"
		req.Header.Set("Authorization", "Bearer "+h.token(collabA))
		rec := httptest.NewRecorder()
		h.router.ServeHTTP(rec, req)
		if rec.Code != 404 {
			t.Errorf("main host %s = %d", r.name, rec.Code)
		}
	}
	if len(svc.called()) != 0 {
		t.Errorf("service called: %v", svc.called())
	}
}
