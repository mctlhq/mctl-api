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
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/slog"
	"net/http/httptest"
	"reflect"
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

// collabInboxRouteCount is the number of REST routes mountInbox
// adds to the collaboration router when its service is set (mctl-api#1232).
const collabInboxRouteCount = 8

// fake service

type inboxCall struct {
	method string
	args   []any
}

type fakeCollabInbox struct {
	mu    sync.Mutex
	calls []inboxCall

	out  collab.Request
	page collab.RequestList
	err  error
	// answer, when set, replaces out and err for the calls about one request.
	answer func(requestID, caller string) (collab.Request, error)
}

func (f *fakeCollabInbox) rec(method string, args ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, inboxCall{method, args})
}

func (f *fakeCollabInbox) about(id, caller string) (collab.Request, error) {
	if f.answer != nil {
		return f.answer(id, caller)
	}
	return f.out, f.err
}

func (f *fakeCollabInbox) Ask(_ context.Context, in collab.AskInput) (collab.Request, error) {
	f.rec("Ask", in)
	return f.out, f.err
}

func (f *fakeCollabInbox) RequestStatus(_ context.Context, id, caller string) (collab.Request, error) {
	f.rec("RequestStatus", id, caller)
	return f.about(id, caller)
}

func (f *fakeCollabInbox) Inbox(_ context.Context, recipient string) (collab.RequestList, error) {
	f.rec("Inbox", recipient)
	return f.page, f.err
}

func (f *fakeCollabInbox) Claim(_ context.Context, in collab.ClaimInput) (collab.Request, error) {
	f.rec("Claim", in)
	return f.about(in.RequestID, in.Recipient)
}

func (f *fakeCollabInbox) StartRequest(_ context.Context, id, recipient string, fence int64) (collab.Request, error) {
	f.rec("StartRequest", id, recipient, fence)
	return f.about(id, recipient)
}

func (f *fakeCollabInbox) StageReply(_ context.Context, in collab.ReplyInput) (collab.Request, error) {
	f.rec("StageReply", in)
	return f.about(in.RequestID, in.Recipient)
}

func (f *fakeCollabInbox) RefuseRequest(_ context.Context, id, recipient, reason string) (collab.Request, error) {
	f.rec("RefuseRequest", id, recipient, reason)
	return f.about(id, recipient)
}

func (f *fakeCollabInbox) CancelRequest(_ context.Context, id, sender string) (collab.Request, error) {
	f.rec("CancelRequest", id, sender)
	return f.about(id, sender)
}

// fixtures

var (
	inboxProject  = "cprj_" + strings.Repeat("A", 26)
	inboxSnapshot = "csn_" + strings.Repeat("B", 26)
	inboxRequest  = "creq_" + strings.Repeat("C", 26)
	inboxUnknown  = "creq_" + strings.Repeat("D", 26)
)

const (
	inboxSentinelQuestion = "SENTINELQUESTION"
	inboxSentinelReply    = "SENTINELREPLY"
	inboxSentinelDigest   = "sha256:SENTINELDIGEST"
)

// inboxSample is a request from collabA to collabB that carries every content
// field, so that a view releasing one it must not is seen.
func inboxSample(state string) collab.Request {
	at := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	return collab.Request{
		ID: inboxRequest, ProjectID: inboxProject, SenderPrincipal: collabA, RecipientPrincipal: collabB,
		State: state, EffectiveState: state,
		Snapshot: collab.SnapshotRef{SnapshotID: inboxSnapshot, Version: 4, ManifestDigest: "sha256:manifest"},
		Hop:      1, ClaimFence: 2, CreatedAt: at, Deadline: at.Add(24 * time.Hour),
		Question: inboxSentinelQuestion,
		Reply: &collab.Reply{Outcome: collab.OutcomeAnswered, Text: inboxSentinelReply, Digest: inboxSentinelDigest, ApprovedAt: &at,
			Citations: []collab.Citation{{SourceID: "src_1", ContentSHA256: "sha256:cited", StartLine: 1, EndLine: 2}}},
		ReplyDigest: inboxSentinelDigest,
		Evidence:    collab.AccessEvidence{GrantID: "grant_1", AuthorityRevision: 7},
	}
}

func newInboxHarness(t *testing.T, svc collab.InboxService) *collabHarness {
	t.Helper()
	return newCollabHarnessWith(t, &fakeCollab{}, collabRoles{}, func(o *Options) { o.CollabInbox = svc })
}

type inboxRoute struct {
	name, method, path, body string
	// caller is the principal bound to the route's step in inboxSample.
	caller string
	call   string
	op     string
	ok     int
	limit  int // body limit, 0 for a route that reads no body
}

// inboxRoutes lists the eight routes with a valid call of each. id is the
// request id of the record routes.
func inboxRoutes(id string) []inboxRoute {
	return []inboxRoute{
		{"ask", "POST", "/projects/" + inboxProject + "/requests", `{"question":"why","idempotency_key":"k1"}`, collabA, "Ask", "request.ask", 201, collabBodyLimit},
		{"status", "GET", "/requests/" + id, "", collabA, "RequestStatus", "request.status", 200, 0},
		{"inbox", "GET", "/inbox", "", collabB, "Inbox", "request.inbox", 200, 0},
		{"claim", "POST", "/requests/" + id + "/claim", `{"idempotency_key":"k2"}`, collabB, "Claim", "request.claim", 200, collabBodyLimit},
		{"start", "POST", "/requests/" + id + "/start", `{"claim_fence":2}`, collabB, "StartRequest", "request.start", 200, collabBodyLimit},
		{"reply", "POST", "/requests/" + id + "/reply", `{"claim_fence":2,"outcome":"insufficient_evidence","text":"t"}`, collabB, "StageReply", "reply.stage", 201, collabReplyBodyLimit},
		{"refuse", "POST", "/requests/" + id + "/refuse", `{"reason":"declined"}`, collabB, "RefuseRequest", "request.refuse", 200, collabBodyLimit},
		{"cancel", "DELETE", "/requests/" + id, "", collabA, "CancelRequest", "request.cancel", 200, 0},
	}
}

func inboxRouteNamed(name string) inboxRoute {
	routes := inboxRoutes(inboxRequest)
	for i := range routes {
		if routes[i].name == name {
			return routes[i]
		}
	}
	panic("no inbox route " + name)
}

// inboxCallOK calls one route as its bound principal and returns the decoded
// body.
func inboxCallOK(t *testing.T, h *collabHarness, rt inboxRoute) map[string]any {
	t.Helper()
	rec := h.do(rt.caller, rt.method, rt.path, rt.body)
	if rec.Code != rt.ok {
		t.Fatalf("%s = %d %s", rt.name, rec.Code, rec.Body.String())
	}
	return inboxDecode(t, rec)
}

func inboxDecode(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("body %q: %v", rec.Body.String(), err)
	}
	return m
}

func inboxKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// tests

func TestCollabInboxNotMountedWithoutService(t *testing.T) {
	h := newCollabHarness(t, &fakeCollab{}, collabRoles{})
	for _, rt := range inboxRoutes(inboxRequest) {
		if rec := h.do(rt.caller, rt.method, rt.path, rt.body); rec.Code != 404 && rec.Code != 405 {
			t.Errorf("%s without a service = %d %s", rt.name, rec.Code, rec.Body.String())
		}
	}
}

func TestCollabInboxAsk(t *testing.T) {
	svc := &fakeCollabInbox{out: inboxSample(collab.RequestStatePending)}
	svc.out.Reply, svc.out.ReplyDigest = nil, ""
	h := newInboxHarness(t, svc)
	rt := inboxRouteNamed("ask")
	rt.body = `{"question":"why","idempotency_key":"k1","sender":"` + collabC + `","sender_principal":"` + collabC +
		`","recipient":"` + collabD + `","recipient_principal":"` + collabD + `","project_id":"other"}`
	v := inboxCallOK(t, h, rt)
	want := collab.AskInput{ProjectID: inboxProject, Sender: collabA, Question: "why", Deadline: 24 * time.Hour, IdempotencyKey: "k1"}
	if got := svc.calls[0].args[0]; got != want {
		t.Fatalf("input = %+v, want %+v", got, want)
	}
	if v["state"] != "pending" || v["question"] != inboxSentinelQuestion || v["sender_principal"] != collabA ||
		v["content_is_untrusted_data"] != true || v["grant_id"] != "grant_1" || v["authority_revision"] != float64(7) {
		t.Errorf("view = %v", v)
	}
	if at, ok := v["recipient_listed_at"]; !ok || at != nil || v["recipient_listing"] != "not_observed" {
		t.Errorf("unlisted request: recipient_listed_at %v (present %v), listing %v", at, ok, v["recipient_listing"])
	}
	ref, _ := v["snapshot"].(map[string]any)
	if ref["snapshot_id"] != inboxSnapshot || ref["version"] != float64(4) || ref["manifest_digest"] != "sha256:manifest" {
		t.Errorf("snapshot = %v", ref)
	}
	if _, ok := v["decide_url"]; ok {
		t.Error("ask answered with a decide_url")
	}

	// A named snapshot and deadline, both bounds included, and a replay.
	svc.out.Replayed = true
	for _, sec := range []int{300, 3600, 259200} {
		rt.body = `{"question":"why","idempotency_key":"k1","snapshot_id":"` + inboxSnapshot + `","deadline_seconds":` + strconv.Itoa(sec) + `}`
		rt.ok = 200
		if v := inboxCallOK(t, h, rt); v["replayed"] != true {
			t.Errorf("replay view = %v", v)
		}
		in := svc.calls[len(svc.calls)-1].args[0].(collab.AskInput)
		if in.Deadline != time.Duration(sec)*time.Second || in.SnapshotID != inboxSnapshot {
			t.Errorf("input = %+v, want deadline %ds", in, sec)
		}
	}
}

func TestCollabInboxShapeRefusals(t *testing.T) {
	svc := &fakeCollabInbox{out: inboxSample(collab.RequestStatePending)}
	h := newInboxHarness(t, svc)
	for name, c := range map[string]struct{ route, body string }{
		"no question":         {"ask", `{"idempotency_key":"k"}`},
		"empty question":      {"ask", `{"question":"","idempotency_key":"k"}`},
		"no ask key":          {"ask", `{"question":"q"}`},
		"deadline short":      {"ask", `{"question":"q","idempotency_key":"k","deadline_seconds":299}`},
		"deadline long":       {"ask", `{"question":"q","idempotency_key":"k","deadline_seconds":259201}`},
		"deadline zero":       {"ask", `{"question":"q","idempotency_key":"k","deadline_seconds":0}`},
		"deadline overflow":   {"ask", `{"question":"q","idempotency_key":"k","deadline_seconds":18446744374}`},
		"deadline fraction":   {"ask", `{"question":"q","idempotency_key":"k","deadline_seconds":600.5}`},
		"question not string": {"ask", `{"question":1,"idempotency_key":"k"}`},
		"not an object":       {"ask", `[1]`},
		"null":                {"ask", `null`},
		"no claim key":        {"claim", `{}`},
		"no start fence":      {"start", `{}`},
		"null start fence":    {"start", `{"claim_fence":null}`},
		"text start fence":    {"start", `{"claim_fence":"2"}`},
		"no reply fence":      {"reply", `{"outcome":"answered","text":"t"}`},
		"no outcome":          {"reply", `{"claim_fence":2,"text":"t"}`},
		"citations shape":     {"reply", `{"claim_fence":2,"outcome":"answered","text":"t","citations":{}}`},
		"no reason":           {"refuse", `{}`},
		"free text reason":    {"refuse", `{"reason":"because I say so"}`},
	} {
		rt := inboxRouteNamed(c.route)
		rec := h.do(rt.caller, rt.method, rt.path, c.body)
		if rec.Code != 400 || collabCode(rec) != "collab_invalid" {
			t.Errorf("%s = %d %s", name, rec.Code, rec.Body.String())
		}
		if e := h.lastAudit(); e.Operation != "collab."+rt.op || e.Status != "denied" || e.RefusalCode != "collab_invalid" {
			t.Errorf("%s audit = %+v", name, e)
		}
	}
	if len(svc.calls) != 0 {
		t.Fatalf("service called: %v", svc.calls)
	}
}

func TestCollabInboxRawBytesRefused(t *testing.T) {
	svc := &fakeCollabInbox{out: inboxSample(collab.RequestStatePending)}
	h := newInboxHarness(t, svc)
	// Each body is the route's valid one with one raw defect that
	// encoding/json would accept or repair, but for the BOM and trailing
	// bytes.
	defects := map[string]func(valid string) string{
		"lone surrogate": func(v string) string { return `{"x":"\ud800",` + v[1:] },
		"invalid UTF-8":  func(v string) string { return `{"x":"` + "\xff" + `",` + v[1:] },
		"duplicate key":  func(v string) string { return `{"x":1,"x":2,` + v[1:] },
		"too deep": func(v string) string {
			return `{"x":` + strings.Repeat("[", 40) + strings.Repeat("]", 40) + `,` + v[1:]
		},
		"BOM":            func(v string) string { return "\xef\xbb\xbf" + v },
		"trailing bytes": func(v string) string { return v + `{}` },
		"empty":          func(string) string { return "" },
	}
	for _, name := range []string{"ask", "claim", "start", "reply", "refuse"} {
		rt := inboxRouteNamed(name)
		for defect, mk := range defects {
			rec := h.do(rt.caller, rt.method, rt.path, mk(rt.body))
			if rec.Code != 400 || collabCode(rec) != "collab_invalid" || !strings.Contains(rec.Body.String(), "strict JSON") {
				t.Errorf("%s %s = %d %s", name, defect, rec.Code, rec.Body.String())
			}
		}
	}
	// The lone surrogate in the question and in the reply text themselves.
	for _, c := range []struct{ route, body string }{
		{"ask", `{"question":"a\udc00b","idempotency_key":"k"}`},
		{"reply", `{"claim_fence":2,"outcome":"insufficient_evidence","text":"a\ud800"}`},
	} {
		rt := inboxRouteNamed(c.route)
		if rec := h.do(rt.caller, rt.method, rt.path, c.body); rec.Code != 400 || collabCode(rec) != "collab_invalid" {
			t.Errorf("%s surrogate = %d %s", c.route, rec.Code, rec.Body.String())
		}
	}
	// A known field in another spelling, alone or beside the exact one:
	// encoding/json folds case, Unicode included, and keeps the last, so an
	// exact-key reader of the body would see something else than is stored.
	for name, c := range map[string]struct{ route, body string }{
		"second text":            {"reply", `{"claim_fence":2,"outcome":"insufficient_evidence","text":"first","TEXT":"second"}`},
		"second question":        {"ask", `{"question":"first","Question":"second","idempotency_key":"k"}`},
		"only spelling":          {"ask", `{"Question":"q","idempotency_key":"k"}`},
		"second fence":           {"start", `{"claim_fence":2,"CLAIM_FENCE":7}`},
		"escaped spelling":       {"start", `{"claim_fence":2,"\u0043laim_fence":7}`},
		"long s":                 {"refuse", "{\"reason\":\"declined\",\"rea\u017fon\":\"unavailable\"}"},
		"kelvin sign":            {"claim", "{\"idempotency_key\":\"a\",\"idempotency_\u212aey\":\"b\"}"},
		"citations":              {"reply", `{"claim_fence":2,"outcome":"answered","text":"t","Citations":[]}`},
		"inside a citation":      {"reply", `{"claim_fence":2,"outcome":"answered","text":"t","citations":[{"source_id":"a","Source_ID":"b"}]}`},
		"inside a later one":     {"reply", `{"claim_fence":2,"outcome":"answered","text":"t","citations":[{},{"END_LINE":2}]}`},
		"beside a mistyped twin": {"start", `{"Claim_Fence":"x","claim_fence":2}`},
	} {
		rt := inboxRouteNamed(c.route)
		rec := h.do(rt.caller, rt.method, rt.path, c.body)
		if rec.Code != 400 || collabCode(rec) != "collab_invalid" || !strings.Contains(rec.Body.String(), "must be spelled") {
			t.Errorf("%s = %d %s", name, rec.Code, rec.Body.String())
		}
		if e := h.lastAudit(); e.Operation != "collab."+rt.op || e.RefusalCode != "collab_invalid" {
			t.Errorf("%s audit = %+v", name, e)
		}
	}
	if len(svc.calls) != 0 {
		t.Fatalf("service called: %v", svc.calls)
	}
	// Members that are no field stay ignored, whatever they hold.
	rt := inboxRouteNamed("reply")
	body := `{"extra":{"TEXT":"x","Citations":[]},"Sender":"x","n":123456789012,"citations":[{"source_id":"a","Note":{"Source_ID":"b"}}],` + rt.body[1:]
	if rec := h.do(rt.caller, rt.method, rt.path, body); rec.Code != rt.ok {
		t.Errorf("unknown members = %d %s", rec.Code, rec.Body.String())
	}
}

// A body that fails mid-read is refused even when what arrived is a whole
// valid document.
func TestCollabInboxPartialBodyRefused(t *testing.T) {
	svc := &fakeCollabInbox{out: inboxSample(collab.RequestStatePending)}
	h := newInboxHarness(t, svc)
	for _, rt := range inboxRoutes(inboxRequest) {
		if rt.limit == 0 {
			continue
		}
		req := httptest.NewRequest(rt.method, "/api/v1/collab"+rt.path,
			io.MultiReader(strings.NewReader(rt.body), iotest.ErrReader(io.ErrUnexpectedEOF)))
		req.Host = auth.ConnectHost
		req.RemoteAddr = "127.0.0.1:5000"
		req.Header.Set("Authorization", "Bearer "+h.token(rt.caller))
		rec := httptest.NewRecorder()
		h.router.ServeHTTP(rec, req)
		if rec.Code != 400 || collabCode(rec) != "collab_invalid" {
			t.Errorf("%s = %d %s", rt.name, rec.Code, rec.Body.String())
		}
	}
	if len(svc.calls) != 0 {
		t.Fatalf("service called: %v", svc.calls)
	}
}

func TestCollabInboxBodyLimits(t *testing.T) {
	if collabReplyBodyLimit != 256<<10 || collabBodyLimit != 64<<10 {
		t.Fatalf("limits = %d, %d", collabReplyBodyLimit, collabBodyLimit)
	}
	svc := &fakeCollabInbox{out: inboxSample(collab.RequestStatePending)}
	h := newInboxHarness(t, svc)
	for _, rt := range inboxRoutes(inboxRequest) {
		if rt.limit == 0 {
			continue
		}
		pad := func(n int) string { return rt.body + strings.Repeat(" ", n-len(rt.body)) }
		before := len(svc.calls)
		if rec := h.do(rt.caller, rt.method, rt.path, pad(rt.limit+1)); rec.Code != 413 || collabCode(rec) != "collab_content_too_large" {
			t.Errorf("%s over the limit = %d %s", rt.name, rec.Code, rec.Body.String())
		}
		if len(svc.calls) != before {
			t.Errorf("%s over the limit reached the service", rt.name)
		}
		if e := h.lastAudit(); e.RefusalCode != "collab_content_too_large" || e.Operation != "collab."+rt.op {
			t.Errorf("%s audit = %+v", rt.name, e)
		}
		if rec := h.do(rt.caller, rt.method, rt.path, pad(rt.limit)); rec.Code != rt.ok {
			t.Errorf("%s at the limit = %d %s", rt.name, rec.Code, rec.Body.String())
		}
	}
}

func TestCollabInboxStatusViews(t *testing.T) {
	svc := &fakeCollabInbox{}
	h := newInboxHarness(t, svc)
	rt := inboxRouteNamed("status")
	read := func(caller string) (map[string]any, string) {
		t.Helper()
		rec := h.do(caller, "GET", rt.path, "")
		if rec.Code != 200 {
			t.Fatalf("status = %d %s", rec.Code, rec.Body.String())
		}
		return inboxDecode(t, rec), rec.Body.String()
	}

	// The sender of a completed request reads the reply.
	svc.out = inboxSample(collab.RequestStateCompleted)
	listed := svc.out.CreatedAt.Add(time.Minute)
	svc.out.RecipientListedAt = &listed
	v, _ := read(collabA)
	if got := svc.calls[0].args; !reflect.DeepEqual(got, []any{inboxRequest, collabA}) {
		t.Fatalf("args = %v", got)
	}
	reply, _ := v["reply"].(map[string]any)
	if reply["text"] != inboxSentinelReply || reply["attestation"] != "owner_approved_text" || reply["content_is_untrusted_data"] != true ||
		reply["digest"] != inboxSentinelDigest || reply["outcome"] != "answered" || reply["approved_at"] == nil {
		t.Errorf("reply = %v", reply)
	}
	cites, _ := reply["citations"].([]any)
	wantCite := map[string]any{"source_id": "src_1", "content_sha256": "sha256:cited", "start_line": float64(1), "end_line": float64(2)}
	if len(cites) != 1 || !reflect.DeepEqual(cites[0], wantCite) {
		t.Errorf("citations = %v", cites)
	}
	if v["question"] != inboxSentinelQuestion || v["reply_digest"] != inboxSentinelDigest || v["content_is_untrusted_data"] != true {
		t.Errorf("view = %v", v)
	}
	if v["recipient_listing"] != "observed" || v["recipient_listed_at"] != listed.Format(time.RFC3339) {
		t.Errorf("listing = %v %v", v["recipient_listing"], v["recipient_listed_at"])
	}
	// The recipient polls metadata: neither question nor reply.
	v, body := read(collabB)
	if strings.Contains(body, inboxSentinelQuestion) || strings.Contains(body, inboxSentinelReply) || v["reply"] != nil {
		t.Errorf("recipient status releases content: %s", body)
	}
	// Before completion the sender sees no reply and no digest of the draft,
	// whatever the service hands over.
	for _, state := range []string{collab.RequestStatePending, collab.RequestStateRunning, collab.RequestStateAwaitingApproval,
		collab.RequestStateRefused, collab.RequestStateCancelled, collab.RequestStateOutcomeUnknown} {
		svc.out = inboxSample(state)
		_, body := read(collabA)
		if strings.Contains(body, inboxSentinelReply) || strings.Contains(body, inboxSentinelDigest) || strings.Contains(body, `"reply"`) {
			t.Errorf("%s: sender reads the draft: %s", state, body)
		}
	}
	svc.out = inboxSample(collab.RequestStateAwaitingApproval)
	if v, _ := read(collabB); v["reply_digest"] != inboxSentinelDigest || v["decide_url"] != nil {
		t.Errorf("recipient awaiting approval = %v", v)
	}
	// The state shown is the effective one, never the stored one.
	svc.out = inboxSample(collab.RequestStateCompleted)
	svc.out.EffectiveState = collab.RequestStateOutcomeUnknown
	if v, body := read(collabA); v["state"] != "outcome_unknown" || strings.Contains(body, inboxSentinelReply) {
		t.Errorf("effective state ignored: %s", body)
	}
	svc.out = inboxSample(collab.RequestStatePending)
	svc.out.EffectiveState = collab.RequestStateUnavailable
	if v, _ := read(collabA); v["state"] != "unavailable" {
		t.Errorf("state = %v", v["state"])
	}
}

// The view states only what the server observed: no field says whether the
// recipient is online.
func TestCollabInboxViewFields(t *testing.T) {
	want := []string{"authority_revision", "claim_fence", "claimed_at", "content_is_untrusted_data", "created_at", "deadline",
		"decide_url", "ended_at", "grant_id", "hop", "id", "lease_expires_at", "project_id", "question", "reason",
		"recipient_listed_at", "recipient_listing", "recipient_principal", "replayed", "reply", "reply_digest",
		"sender_principal", "snapshot", "started_at", "state"}
	var got []string
	for _, f := range reflect.VisibleFields(reflect.TypeOf(collabRequestView{})) {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		got = append(got, name)
	}
	sort.Strings(got)
	if !slices.Equal(got, want) {
		t.Fatalf("view fields = %v, want %v", got, want)
	}
}

func TestCollabInboxList(t *testing.T) {
	first := inboxSample(collab.RequestStatePending)
	second := inboxSample(collab.RequestStateCompleted)
	second.ID = inboxUnknown
	listed := first.CreatedAt
	second.RecipientListedAt = &listed
	svc := &fakeCollabInbox{page: collab.RequestList{Items: []collab.Request{first, second}, Truncated: true}}
	h := newInboxHarness(t, svc)
	rec := h.do(collabB, "GET", "/inbox?recipient="+collabC+"&recipient_principal="+collabC, "")
	if rec.Code != 200 {
		t.Fatalf("inbox = %d %s", rec.Code, rec.Body.String())
	}
	if got := svc.calls[0].args; !reflect.DeepEqual(got, []any{collabB}) {
		t.Fatalf("recipient = %v, want the caller", got)
	}
	// Metadata only, even if the service hands content over.
	if b := rec.Body.String(); strings.Contains(b, inboxSentinelQuestion) || strings.Contains(b, inboxSentinelReply) || strings.Contains(b, `"question"`) || strings.Contains(b, `"reply"`) {
		t.Errorf("inbox releases content: %s", b)
	}
	m := inboxDecode(t, rec)
	items, _ := m["requests"].([]any)
	if m["truncated"] != true || len(items) != 2 {
		t.Fatalf("page = %v", m)
	}
	a, b := items[0].(map[string]any), items[1].(map[string]any)
	if a["id"] != inboxRequest || a["recipient_listed_at"] != nil || a["recipient_listing"] != "not_observed" || a["content_is_untrusted_data"] != true {
		t.Errorf("first = %v", a)
	}
	if b["id"] != inboxUnknown || b["recipient_listing"] != "observed" {
		t.Errorf("second = %v", b)
	}
	svc.page = collab.RequestList{}
	if rec := h.do(collabB, "GET", "/inbox", ""); strings.TrimSpace(rec.Body.String()) != `{"requests":[],"truncated":false}` {
		t.Errorf("empty inbox = %s", rec.Body.String())
	}
	// A failed listing is an error, never a shorter or empty one.
	svc.page, svc.err = collab.RequestList{Items: []collab.Request{first}}, errors.New("mark pass failed")
	rec = h.do(collabB, "GET", "/inbox", "")
	if rec.Code != 503 || collabCode(rec) != "collab_store_unavailable" || strings.Contains(rec.Body.String(), "requests") {
		t.Errorf("failed inbox = %d %s", rec.Code, rec.Body.String())
	}
}

func TestCollabInboxRecipientSteps(t *testing.T) {
	svc := &fakeCollabInbox{out: inboxSample(collab.RequestStateClaimed)}
	svc.out.Reply, svc.out.ReplyDigest = nil, ""
	h := newInboxHarness(t, svc)
	last := func() []any { return svc.calls[len(svc.calls)-1].args }

	rt := inboxRouteNamed("claim")
	rt.body = `{"idempotency_key":"k2","recipient":"` + collabC + `","request_id":"other"}`
	v := inboxCallOK(t, h, rt)
	if got, want := last()[0], (collab.ClaimInput{RequestID: inboxRequest, Recipient: collabB, IdempotencyKey: "k2"}); got != want {
		t.Fatalf("claim input = %+v", got)
	}
	if v["question"] != inboxSentinelQuestion || v["claim_fence"] != float64(2) || v["content_is_untrusted_data"] != true || v["decide_url"] != nil {
		t.Errorf("claim view = %v", v)
	}

	rt = inboxRouteNamed("start")
	rt.body = `{"claim_fence":9,"recipient_principal":"` + collabC + `"}`
	v = inboxCallOK(t, h, rt)
	if got := last(); !reflect.DeepEqual(got, []any{inboxRequest, collabB, int64(9)}) {
		t.Fatalf("start args = %v", got)
	}
	if v["question"] != inboxSentinelQuestion || v["decide_url"] != nil {
		t.Errorf("start view = %v", v)
	}

	svc.out = inboxSample(collab.RequestStateAwaitingApproval)
	rt = inboxRouteNamed("reply")
	rt.body = `{"claim_fence":2,"outcome":"answered","text":"because","recipient":"` + collabC + `","sender":"` + collabC +
		`","decide_url":"https://evil.example/x","citations":[{"source_id":"src_1","content_sha256":"sha256:cited","start_line":1,"end_line":2},{"source_id":"src_2"}]}`
	v = inboxCallOK(t, h, rt)
	wantIn := collab.ReplyInput{RequestID: inboxRequest, Recipient: collabB, ClaimFence: 2, Outcome: "answered", Text: "because",
		Citations: []collab.Citation{{SourceID: "src_1", ContentSHA256: "sha256:cited", StartLine: 1, EndLine: 2}, {SourceID: "src_2"}}}
	if got := last()[0]; !reflect.DeepEqual(got, wantIn) {
		t.Fatalf("reply input = %+v", got)
	}
	url := auth.ConnectBaseURL + "/collab/replies/" + inboxRequest
	if v["decide_url"] != url || v["state"] != "awaiting_approval" || v["reply_digest"] != inboxSentinelDigest {
		t.Errorf("reply view = %v", v)
	}
	// The staged answer releases no content back.
	if v["reply"] != nil || v["question"] != nil {
		t.Errorf("reply view releases content: %v", v)
	}
	svc.out.Replayed = true
	rt.ok = 200
	if v := inboxCallOK(t, h, rt); v["decide_url"] != url || v["replayed"] != true {
		t.Errorf("replayed reply = %v", v)
	}

	for _, reason := range []string{"declined", "out_of_scope", "unavailable"} {
		svc.out = inboxSample(collab.RequestStateRefused)
		svc.out.Reason = reason
		rt = inboxRouteNamed("refuse")
		rt.body = `{"reason":"` + reason + `","recipient":"` + collabC + `"}`
		v = inboxCallOK(t, h, rt)
		if got := last(); !reflect.DeepEqual(got, []any{inboxRequest, collabB, reason}) {
			t.Fatalf("refuse args = %v", got)
		}
		if v["state"] != "refused" || v["reason"] != reason || v["question"] != nil || v["reply"] != nil {
			t.Errorf("refuse view = %v", v)
		}
	}

	svc.out = inboxSample(collab.RequestStateCancelled)
	rec := h.do(collabA, "DELETE", "/requests/"+inboxRequest+"?sender="+collabC, `{"sender":"`+collabC+`"}`)
	if rec.Code != 200 {
		t.Fatalf("cancel = %d %s", rec.Code, rec.Body.String())
	}
	if got := last(); !reflect.DeepEqual(got, []any{inboxRequest, collabA}) {
		t.Fatalf("cancel args = %v", got)
	}
	if v := inboxDecode(t, rec); v["state"] != "cancelled" || v["question"] != nil || v["reply"] != nil {
		t.Errorf("cancel view = %v", v)
	}
}

func TestCollabInboxAuthorityLostViewHasNoDetail(t *testing.T) {
	// Lost in either state field, with every content field left behind.
	stored := inboxSample(collab.RequestStateAuthorityLost)
	stored.EffectiveState = ""
	effective := inboxSample(collab.RequestStateCompleted)
	effective.EffectiveState = collab.RequestStateAuthorityLost
	want := map[string]any{"id": inboxRequest, "project_id": inboxProject, "state": "authority_lost"}
	for _, lost := range []collab.Request{stored, effective} {
		svc := &fakeCollabInbox{out: lost, page: collab.RequestList{Items: []collab.Request{lost}}}
		h := newInboxHarness(t, svc)
		for _, rt := range inboxRoutes(inboxRequest) {
			v := inboxCallOK(t, h, rt)
			if rt.name == "inbox" {
				items, _ := v["requests"].([]any)
				if len(items) != 1 {
					t.Fatalf("inbox = %v", v)
				}
				v, _ = items[0].(map[string]any)
			}
			if !reflect.DeepEqual(v, want) {
				t.Errorf("%s = %v, want %v", rt.name, v, want)
			}
		}
		// The sender and the recipient learn the same.
		rec := h.do(collabB, "GET", "/requests/"+inboxRequest, "")
		if v := inboxDecode(t, rec); !reflect.DeepEqual(v, want) {
			t.Errorf("recipient status = %v", v)
		}
	}
}

// A store that lost the authority may hand back no claim fence. The audit row
// then states none: "0" would read as a request that was never claimed.
func TestCollabInboxAuditOfBareLostRecord(t *testing.T) {
	bare := collab.Request{ID: inboxRequest, ProjectID: inboxProject, SenderPrincipal: collabA, RecipientPrincipal: collabB,
		State: collab.RequestStateAuthorityLost, EffectiveState: collab.RequestStateAuthorityLost}
	fenced := bare
	fenced.ClaimFence = 2
	unclaimed := inboxSample(collab.RequestStatePending)
	unclaimed.ClaimFence = 0
	for name, c := range map[string]struct {
		q     collab.Request
		fence string // "" for no claim fence in the row
	}{
		"bare lost":       {bare, ""},
		"lost with fence": {fenced, "2"},
		"never claimed":   {unclaimed, "0"},
	} {
		for _, rt := range inboxRoutes(inboxRequest) {
			h := newInboxHarness(t, &fakeCollabInbox{out: c.q, page: collab.RequestList{Items: []collab.Request{c.q}}})
			inboxCallOK(t, h, rt)
			key := "claim_fence"
			if rt.name == "inbox" {
				key = "claim_fence_1"
			}
			p := h.lastAudit().Parameters
			if got, ok := p[key]; ok != (c.fence != "") || got != c.fence {
				t.Errorf("%s %s: %s = %q (present %v), want %q", name, rt.name, key, got, ok, c.fence)
			}
		}
	}
}

type inboxRefusal struct {
	err    error
	status int
	code   string
}

// inboxRefusals lists, for each route, the refusals the service can answer it
// with.
func inboxRefusals() map[string][]inboxRefusal {
	type refusal = inboxRefusal
	var (
		invalid     = refusal{collab.ErrInvalid, 400, "collab_invalid"}
		noProject   = refusal{collab.ErrNotFound, 404, "collab_project_not_found"}
		noRequest   = refusal{collab.ErrRequestNotFound, 404, "collab_request_not_found"}
		archived    = refusal{collab.ErrArchived, 409, "collab_project_archived"}
		denied      = refusal{&collab.DeniedError{Reason: collab.ReasonNoGrant}, 403, "collab_access_denied"}
		notAllowed  = refusal{collab.ErrOperationNotAllowed, 422, "collab_operation_not_allowed"}
		noSnapshot  = refusal{collab.ErrSnapshotNotFound, 404, "collab_snapshot_not_found"}
		superseded  = refusal{collab.ErrSnapshotSuperseded, 409, "collab_snapshot_superseded"}
		unavailable = refusal{collab.ErrSnapshotUnavailable, 503, "collab_snapshot_unavailable"}
		role        = refusal{collab.ErrOwnerRoleUnavailable, 503, "collab_role_unavailable"}
		busy        = refusal{collab.ErrBusy, 503, "collab_busy"}
		claimed     = refusal{collab.ErrRequestClaimed, 409, "collab_request_claimed"}
		stale       = refusal{collab.ErrStaleFence, 409, "collab_stale_fence"}
		closed      = refusal{collab.ErrRequestClosed, 409, "collab_request_closed"}
		conflict    = refusal{collab.ErrStateConflict, 409, "collab_state_conflict"}
		lost        = refusal{collab.ErrAuthorityLost, 409, "collab_authority_lost"}
		citation    = refusal{collab.ErrCitationInvalid, 422, "collab_citation_invalid"}
		prohibited  = refusal{&collab.ContentError{Rule: "r", Kind: collab.ErrProhibitedContent}, 422, "collab_prohibited_content"}
		tooLarge    = refusal{collab.ErrContentTooLarge, 413, "collab_content_too_large"}
		idem        = refusal{collab.ErrIdempotencyConflict, 409, "collab_idempotency_conflict"}
		quota       = refusal{collab.ErrLimitRequests, 429, "collab_limit_requests"}
		hop         = refusal{collab.ErrHopLimit, 409, "collab_hop_limit"}
		mismatch    = refusal{collab.ErrDigestMismatch, 409, "collab_digest_mismatch"}
		broken      = refusal{errors.New("dial tcp: password hunter2"), 503, "collab_store_unavailable"}
	)
	// A replayed ask releases the question again, so it can find the
	// authority lost. A store that does not allow asking cannot decide R and
	// answers every call that would run it with a denial.
	return map[string][]refusal{
		"ask": {invalid, noProject, archived, denied, notAllowed, noSnapshot, superseded, unavailable, role, busy,
			lost, prohibited, tooLarge, idem, quota, hop, broken},
		"status": {noRequest, denied, lost, role, busy, unavailable, mismatch, broken},
		"inbox":  {denied, role, busy, unavailable, broken},
		"claim": {invalid, noRequest, archived, denied, notAllowed, unavailable, role, busy, claimed, closed, conflict,
			lost, quota, broken},
		"start": {invalid, noRequest, archived, denied, notAllowed, unavailable, role, busy, stale, closed, conflict, lost,
			broken},
		"reply": {invalid, noRequest, archived, denied, notAllowed, unavailable, role, busy, stale, closed, conflict, lost,
			citation, prohibited, tooLarge, idem, broken},
		"refuse": {noRequest, closed, conflict, busy, broken},
		"cancel": {noRequest, closed, conflict, busy, broken},
	}
}

// The description of every route names each code the route can refuse with,
// under its status.
func TestCollabInboxOpenAPIRefusals(t *testing.T) {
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
	byRoute := inboxRefusals()
	for _, rt := range inboxRoutes("{id}") {
		path := "/api/v1/collab" + strings.Replace(rt.path, inboxProject, "{id}", 1)
		responses := doc.Paths[path][strings.ToLower(rt.method)].Responses
		if len(responses) == 0 || len(byRoute[rt.name]) == 0 {
			t.Fatalf("%s: %d responses, %d refusals", rt.name, len(responses), len(byRoute[rt.name]))
		}
		for _, c := range byRoute[rt.name] {
			status := strconv.Itoa(c.status)
			if !slices.Contains(strings.Split(responses[status].Description, ", "), c.code) {
				t.Errorf("%s: %s %s is not described: %q", rt.name, status, c.code, responses[status].Description)
			}
		}
	}
}

func TestCollabInboxErrors(t *testing.T) {
	byRoute := inboxRefusals()
	for _, rt := range inboxRoutes(inboxRequest) {
		cases := byRoute[rt.name]
		if len(cases) == 0 {
			t.Fatalf("no refusals listed for %s", rt.name)
		}
		svc := &fakeCollabInbox{}
		h := newInboxHarness(t, svc)
		for _, c := range cases {
			// A refused call that still carries a record releases nothing
			// of it.
			svc.out, svc.err = inboxSample(collab.RequestStateCompleted), c.err
			svc.page = collab.RequestList{Items: []collab.Request{svc.out}}
			rec := h.do(rt.caller, rt.method, rt.path, rt.body)
			if rec.Code != c.status || collabCode(rec) != c.code {
				t.Errorf("%s %v = %d %s, want %d %s", rt.name, c.err, rec.Code, rec.Body.String(), c.status, c.code)
			}
			if b := rec.Body.String(); strings.Contains(b, "SENTINEL") || strings.Contains(b, "hunter2") || strings.Contains(b, "decide_url") {
				t.Errorf("%s %v leaks: %s", rt.name, c.err, b)
			}
			status := "denied"
			if c.status >= 500 {
				status = "error"
			}
			if e := h.lastAudit(); e.Operation != "collab."+rt.op || e.Status != status || e.RefusalCode != c.code {
				t.Errorf("%s %v audit = %+v", rt.name, c.err, e)
			}
		}
	}
}

// A third party on a request id gets the bytes of an unknown id, whatever the
// service wrapped around the refusal; authority loss carries no detail either.
func TestCollabInboxThirdPartyIsUnknown(t *testing.T) {
	svc := &fakeCollabInbox{answer: func(id, _ string) (collab.Request, error) {
		if id == inboxRequest {
			return inboxSample(collab.RequestStatePending), fmt.Errorf("%w: it belongs to %s in %s", collab.ErrRequestNotFound, collabA, inboxProject)
		}
		return collab.Request{}, collab.ErrRequestNotFound
	}}
	h := newInboxHarness(t, svc)
	unknown := inboxRoutes(inboxUnknown)
	n := 0
	for i, rt := range inboxRoutes(inboxRequest) {
		if rt.name == "ask" || rt.name == "inbox" {
			continue
		}
		n++
		a := h.do(collabC, rt.method, rt.path, rt.body)
		b := h.do(collabC, unknown[i].method, unknown[i].path, unknown[i].body)
		if a.Code != 404 || collabCode(a) != "collab_request_not_found" {
			t.Errorf("%s = %d %s", rt.name, a.Code, a.Body.String())
		}
		if a.Code != b.Code || !bytes.Equal(a.Body.Bytes(), b.Body.Bytes()) || a.Header().Get("Content-Type") != b.Header().Get("Content-Type") {
			t.Errorf("%s: third party %d %q differs from unknown %d %q", rt.name, a.Code, a.Body.String(), b.Code, b.Body.String())
		}
	}
	if n != 6 {
		t.Fatalf("record routes = %d, want 6", n)
	}

	svc.answer = func(string, string) (collab.Request, error) {
		return collab.Request{}, fmt.Errorf("%w: grant grant_SENTINEL was revoked", collab.ErrAuthorityLost)
	}
	rec := h.do(collabB, "POST", "/requests/"+inboxRequest+"/start", `{"claim_fence":2}`)
	if rec.Code != 409 || collabCode(rec) != "collab_authority_lost" || strings.Contains(rec.Body.String(), "SENTINEL") {
		t.Errorf("authority lost = %d %s", rec.Code, rec.Body.String())
	}
}

func TestCollabInboxRefusesForeignAudiences(t *testing.T) {
	svc := &fakeCollabInbox{out: inboxSample(collab.RequestStatePending)}
	h := newInboxHarness(t, svc)
	for name, aud := range map[string][]string{
		"default":         {connectTestBase},
		"support":         {connectTestSupport},
		"connect+default": {auth.ConnectResource, connectTestBase},
		"aud-less":        nil,
	} {
		tok := forgeCollabToken(connectTestSecret, collabA, aud)
		for _, rt := range inboxRoutes(inboxRequest) {
			rec := h.doTok(tok, rt.method, rt.path, rt.body)
			if rec.Code < 400 || rec.Code == 404 {
				t.Errorf("%s %s = %d", name, rt.name, rec.Code)
			}
		}
	}
	if len(svc.calls) != 0 {
		t.Fatalf("service called: %v", svc.calls)
	}
}

// Every route but status is checked as a write, so a delegated or relayed
// caller is refused. No credential outside package auth is both of the Connect
// audience and relayed, so the flag each handler passes is read from source.
func TestCollabInboxCallerWriteFlags(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "handlers_collab_inbox.go", nil, 0)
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
			if sel, ok := call.Fun.(*ast.SelectorExpr); !ok || sel.Sel.Name != "collabCaller" {
				return true
			}
			flag, ok := call.Args[len(call.Args)-1].(*ast.Ident)
			if !ok {
				t.Fatalf("%s: the write flag is not a literal", fn.Name.Name)
			}
			if _, dup := got[fn.Name.Name]; dup {
				t.Fatalf("%s checks the caller twice", fn.Name.Name)
			}
			got[fn.Name.Name] = flag.Name
			return true
		})
	}
	want := map[string]string{"ask": "true", "list": "true", "status": "false", "claim": "true", "start": "true",
		"stageReply": "true", "refuse": "true", "cancel": "true"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("write flags = %v, want %v", got, want)
	}
}

func TestCollabInboxHasNoApproveRoute(t *testing.T) {
	var got []string
	base := collabRouteListWith(t, &fakeCollab{}, Options{})
	for _, r := range collabRouteListWith(t, &fakeCollab{}, Options{CollabInbox: &fakeCollabInbox{}}) {
		if !slices.Contains(base, r) {
			got = append(got, r)
		}
	}
	sort.Strings(got)
	want := []string{
		"delete /api/v1/collab/requests/{id}",
		"get /api/v1/collab/inbox",
		"get /api/v1/collab/requests/{id}",
		"post /api/v1/collab/projects/{id}/requests",
		"post /api/v1/collab/requests/{id}/claim",
		"post /api/v1/collab/requests/{id}/refuse",
		"post /api/v1/collab/requests/{id}/reply",
		"post /api/v1/collab/requests/{id}/start",
	}
	if !slices.Equal(got, want) || len(got) != collabInboxRouteCount {
		t.Fatalf("inbox routes = %v, want %v", got, want)
	}
	svc := &fakeCollabInbox{}
	h := newInboxHarness(t, svc)
	for _, verb := range []string{"approve", "reject", "confirm", "accept"} {
		for _, path := range []string{"/requests/" + inboxRequest + "/" + verb, "/requests/" + inboxRequest + "/reply/" + verb} {
			if rec := h.do(collabB, "POST", path, `{}`); rec.Code != 404 {
				t.Errorf("POST %s = %d", path, rec.Code)
			}
		}
	}
	if len(svc.calls) != 0 {
		t.Fatalf("service called: %v", svc.calls)
	}
}

// Every successful call, the reads included, leaves one row of ids, state and
// fence.
func TestCollabInboxAuditRows(t *testing.T) {
	sample := inboxSample(collab.RequestStateCompleted)
	record := map[string]string{"project_id": inboxProject, "request_id": inboxRequest, "sender_principal": collabA,
		"recipient_principal": collabB, "grant_id": "grant_1", "snapshot_id": inboxSnapshot, "state": "completed", "claim_fence": "2"}
	for _, rt := range inboxRoutes(inboxRequest) {
		svc := &fakeCollabInbox{out: sample, page: collab.RequestList{Items: []collab.Request{sample}}}
		h := newInboxHarness(t, svc)
		inboxCallOK(t, h, rt)
		entries := h.log.List(0)
		if len(entries) != 1 {
			t.Fatalf("%s: %d audit rows", rt.name, len(entries))
		}
		e := entries[0]
		want := map[string]string{"caller_principal": rt.caller}
		if rt.name == "inbox" {
			want["recipient_principal"], want["count"] = collabB, "1"
			want["request_id_1"], want["state_1"], want["claim_fence_1"] = inboxRequest, "completed", "2"
		} else {
			for k, v := range record {
				want[k] = v
			}
		}
		if e.Operation != "collab."+rt.op || e.Status != "succeeded" || !reflect.DeepEqual(e.Parameters, want) {
			t.Errorf("%s audit = %s %s %v, want %v", rt.name, e.Operation, e.Status, e.Parameters, want)
		}
	}
}

// A full inbox page stays readable in the audit log: the read masks long
// values as possible credentials.
func TestCollabInboxAuditSurvivesReadRedaction(t *testing.T) {
	var page collab.RequestList
	for i := 0; i < collab.MaxInboxPage; i++ {
		q := inboxSample(collab.RequestStateAwaitingApproval)
		q.ID = fmt.Sprintf("creq_%026d", i)
		page.Items = append(page.Items, q)
	}
	h := newInboxHarness(t, &fakeCollabInbox{page: page})
	inboxCallOK(t, h, inboxRouteNamed("inbox"))
	e := audit.RedactEntry(h.lastAudit())
	for i, q := range page.Items {
		if got := e.Parameters["request_id_"+strconv.Itoa(i+1)]; got != q.ID {
			t.Fatalf("request %d read back as %q", i+1, got)
		}
	}
	if want := 3*collab.MaxInboxPage + 3; len(e.Parameters) != want {
		t.Errorf("parameters = %d, want %d: %v", len(e.Parameters), want, inboxKeys(e.Parameters))
	}
}

// Question and reply reach no audit row and no log, on any outcome; neither
// does free text put where an id belongs.
func TestCollabInboxRedaction(t *testing.T) {
	var logs bytes.Buffer
	var mu sync.Mutex
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(inboxLockedWriter{&mu, &logs}, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	ask := `{"question":"SENTINELQUESTION","idempotency_key":"SENTINELKEY","snapshot_id":"SENTINELSNAP"}`
	reply := `{"claim_fence":2,"outcome":"SENTINELOUTCOME","text":"SENTINELREPLY","citations":[{"source_id":"SENTINELSOURCE","content_sha256":"SENTINELSHA"}]}`
	bodies := map[string][]string{
		"ask": {ask, `{"question":"SENTINELQUESTION"}`, `{"question":"SENTINELQUESTION","idempotency_key":"k","deadline_seconds":1}`,
			`{"question":"SENTINELQUESTION\ud800","idempotency_key":"k"}`, `{"SENTINELQUESTION":1,"SENTINELQUESTION":2}`,
			`{"question":["SENTINELQUESTION"]}`, `SENTINELQUESTION`},
		"claim":  {`{"idempotency_key":"SENTINELKEY"}`},
		"start":  {`{"claim_fence":2,"note":"SENTINELQUESTION"}`},
		"reply":  {reply, `{"text":"SENTINELREPLY"}`, `{"claim_fence":2,"outcome":"o","text":"SENTINELREPLY\ud800"}`, `SENTINELREPLY`},
		"refuse": {`{"reason":"declined"}`, `{"reason":"SENTINELREASON"}`},
		"status": {""}, "inbox": {""}, "cancel": {""},
	}
	sample := inboxSample(collab.RequestStateCompleted)
	outcomes := []error{nil, collab.ErrRequestClosed, &collab.ContentError{Rule: "r"}, collab.ErrRequestNotFound,
		errors.New("connection reset")}
	rows := 0
	for _, outcome := range outcomes {
		svc := &fakeCollabInbox{out: sample, page: collab.RequestList{Items: []collab.Request{sample}}, err: outcome}
		h := newInboxHarness(t, svc)
		// Well-formed ids, and free text where the ids belong.
		routes := inboxRoutes(inboxRequest)
		for _, r := range inboxRoutes("SENTINELPATH") {
			r.path = strings.Replace(r.path, inboxProject, "SENTINELPATH", 1)
			routes = append(routes, r)
		}
		for _, rt := range routes {
			for _, body := range bodies[rt.name] {
				h.do(rt.caller, rt.method, rt.path, body)
			}
		}
		for _, e := range h.log.List(0) {
			rows++
			raw, err := json.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), "SENTINEL") {
				t.Errorf("%v: audit row carries content: %s", outcome, raw)
			}
		}
	}
	if rows < 100 {
		t.Fatalf("only %d audit rows seen", rows)
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(logs.String(), "connection reset") {
		t.Fatal("the log capture saw no store error")
	}
	for _, s := range []string{inboxSentinelQuestion, inboxSentinelReply} {
		if strings.Contains(logs.String(), s) {
			t.Errorf("log carries %s", s)
		}
	}
}

type inboxLockedWriter struct {
	mu *sync.Mutex
	b  *bytes.Buffer
}

func (w inboxLockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}
