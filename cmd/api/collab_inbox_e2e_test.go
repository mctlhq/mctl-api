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

package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mctlhq/mctl-api/internal/api"
	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/auth/flowstore"
	"github.com/mctlhq/mctl-api/internal/collab"
	mctlmcp "github.com/mctlhq/mctl-api/internal/mcp"
)

// End to end tests of the question inbox (mctl-api#1232) over a real Postgres,
// through wireCollab: tools are called on the Connect MCP endpoint, and
// everything a person decides, the reply included, is decided on the real
// decide pages after a sign-in at a fake provider. The replies are typed by the
// test: this proves the transport, not any model's inference. All data is
// synthetic.
//
// The titles, paths, contents, questions and replies of the fixture hold the
// word "heron", which may reach no audit row, event or log line.

const (
	inboxE2EMarker = "heron"
	// inboxE2EWithheld is the fact of the document the owner did not select for
	// the sender. The server does hold it: in a stage of the same project that
	// is never published, and in a publication of another project whose audience
	// leaves the sender out.
	inboxE2EWithheld = "The heron key rotation window is on Thursdays."
	inboxE2ESecret   = "thursday"
)

var (
	inboxE2EShared = collab.SourceInput{Path: "docs/heron/adr-001.md", Section: "heron-decision", Revision: "heron-rev-1",
		Kind: collab.SourceKindOriginal, Classification: collab.ClassificationInternal,
		Content: "# Heron ADR 1\nProject Heron keeps its state in PostgreSQL.\nHeron backups run nightly.\n"}
	inboxE2ESharedV2 = collab.SourceInput{Path: inboxE2EShared.Path, Section: inboxE2EShared.Section, Revision: "heron-rev-2",
		Kind: collab.SourceKindOriginal, Classification: collab.ClassificationInternal,
		Content: "# Heron ADR 1, revised\nProject Heron keeps its state in SQLite.\n"}
	inboxE2EUnselected = collab.SourceInput{Path: "docs/heron/operations.md", Section: "", Revision: "heron-rev-1",
		Kind: collab.SourceKindOriginal, Classification: collab.ClassificationInternal, Content: inboxE2EWithheld + "\n"}
	inboxE2EOther = collab.SourceInput{Path: "notes/heron/consumer.md", Section: "", Revision: "heron-rev-7",
		Kind: collab.SourceKindOriginal, Classification: collab.ClassificationInternal,
		Content: "The heron consumer retries three times.\n"}
)

// The people of the fixture, by their subject at the provider.
const (
	inboxE2EAnna     = "anna"     // owns the first project, sends in the second
	inboxE2EBruno    = "bruno"    // sends in the first, owns the second
	inboxE2ECarol    = "carol"    // member of the first who may read, not ask
	inboxE2EStranger = "stranger" // member of nothing
)

// inboxE2ERoles gives the tenant owner role of "ta" to the two project owners.
type inboxE2ERoles struct {
	bootRoles
	owners map[string]bool
}

func (r inboxE2ERoles) MemberRolesForPrincipal(ns, prn string) ([][]string, error) {
	if ns == "ta" && r.owners[prn] {
		return [][]string{{"owner"}}, nil
	}
	return nil, nil
}

func (r inboxE2ERoles) LoadedMemberRolesForPrincipal(ns, prn string) ([][]string, error) {
	return r.MemberRolesForPrincipal(ns, prn)
}

type inboxE2E struct {
	db     *wiredSchema
	ts     *httptest.Server
	idp    *collabFakeIdP
	audit  *audit.Logger
	log    *wiredLog
	people collabIdPPrincipals
	keys   int
	// remount replaces the server with a fresh instance over the same
	// database and flow store, as a restarted replica.
	remount func(t *testing.T)
	// loseNext makes the server drop the answer of the next MCP call, after it
	// has served it.
	loseNext atomic.Bool
	// heard, if set, takes every answer whole: status line aside, all headers
	// and the body as sent.
	heard *strings.Builder
}

func newInboxE2E(t *testing.T) *inboxE2E {
	t.Helper()
	e := &inboxE2E{log: captureLog(t), db: newWiredSchema(t), idp: newCollabFakeIdP(t), audit: audit.NewLogger(),
		people: collabIdPPrincipals{inboxE2EAnna: bootNewPrn(), inboxE2EBruno: bootNewPrn(),
			inboxE2ECarol: bootNewPrn(), inboxE2EStranger: bootNewPrn()}}
	roles := inboxE2ERoles{owners: map[string]bool{e.people[inboxE2EAnna]: true, e.people[inboxE2EBruno]: true}}
	t.Setenv("AUTH_REQUIRED", "true")
	// The test database speaks no TLS.
	t.Setenv("ALLOW_INSECURE_DB", "true")
	flow, err := flowstore.NewPostgresStore(context.Background(), e.db.url)
	if err != nil {
		t.Fatalf("flow store: %v", err)
	}
	o := auth.NewOAuthServer(bootBase, "gh-client", "gh-secret", []byte(bootSecret),
		[]string{"https://claude.ai/api/mcp/auth_callback"}, auth.NewGitHubValidator(nil))
	o.PrincipalMode = true
	pa := &auth.PrincipalAuthz{Members: bootNoAdmins{}, Admins: map[string]bool{}}
	mw := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			u, err := o.ValidateJWT(tok)
			if err != nil {
				http.Error(w, err.Error(), http.StatusUnauthorized)
				return
			}
			_ = pa.Apply(u)
			next.ServeHTTP(w, r.WithContext(auth.WithToken(auth.WithUser(r.Context(), u), tok)))
		})
	}
	var router atomic.Pointer[http.Handler]
	e.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mcp" && e.loseNext.CompareAndSwap(true, false) {
			(*router.Load()).ServeHTTP(httptest.NewRecorder(), r)
			panic(http.ErrAbortHandler)
		}
		(*router.Load()).ServeHTTP(w, r)
	}))
	t.Cleanup(e.ts.Close)
	closeMounted := func() {}
	t.Cleanup(func() { closeMounted() })
	e.remount = func(t *testing.T) {
		t.Helper()
		closeMounted()
		surface, err := wireCollab(context.Background(), collabDeps{
			Config: config{TenantAuthzModeRaw: string(api.TenantAuthzPrincipal), OIDCProvidersRaw: e.idp.providers(),
				ZitadelLinkProvider: collabIdPProvider},
			Env: collabEnvFromLookup(lookupMap(wiredEnv(e.db.url, "COLLAB_SNAPSHOTS_ENABLED", "true", "COLLAB_INBOX_ENABLED", "true",
				"COLLAB_UI_CLIENT_ID", collabIdPClientID, "COLLAB_UI_CLIENT_SECRET", collabIdPClientSecret))),
			OAuth: o, MCP: mctlmcp.NewServer(e.ts.URL, ""), Roles: roles, Principals: e.people, Authz: pa, Flow: flow,
		})
		if err != nil {
			t.Fatalf("wireCollab: %v", err)
		}
		closeMounted = surface.Close
		options := api.Options{OAuthServer: o, AuthMiddleware: mw, AuditLog: e.audit,
			TenantAuthzMode: api.TenantAuthzPrincipal, PrincipalMembership: roles}
		surface.apply(&options)
		h := api.NewRouter(options)
		router.Store(&h)
	}
	e.remount(t)
	return e
}

func (e *inboxE2E) prn(who string) string { return e.people[who] }

func (e *inboxE2E) key() string {
	e.keys++
	return fmt.Sprintf("inbox-e2e-%d", e.keys)
}

// token is a Connect access token of a person.
func (e *inboxE2E) token(who string) string {
	enc := base64.RawURLEncoding
	hdr, _ := json.Marshal(map[string]string{"alg": "HS256", "typ": "JWT"})
	body, _ := json.Marshal(map[string]any{"iss": bootBase, "sub": e.prn(who), "pid": e.prn(who), "aud": []string{auth.ConnectResource},
		"groups": []string{}, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()})
	in := enc.EncodeToString(hdr) + "." + enc.EncodeToString(body)
	mac := hmac.New(sha256.New, []byte(bootSecret))
	mac.Write([]byte(in))
	return in + "." + enc.EncodeToString(mac.Sum(nil))
}

type inboxE2EAnswered struct {
	status   int
	body     string
	location string
	cookies  []*http.Cookie
}

// send is one request to the Connect host, without following redirects.
func (e *inboxE2E) send(t *testing.T, method, path string, header http.Header, body string) inboxE2EAnswered {
	t.Helper()
	req, err := http.NewRequest(method, e.ts.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = auth.ConnectHost
	for k, v := range header {
		req.Header[k] = v
	}
	client := &http.Client{Timeout: 40 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if e.heard != nil {
		fmt.Fprintf(e.heard, "%v\n%s\n", resp.Header, b)
	}
	return inboxE2EAnswered{status: resp.StatusCode, body: string(b), location: resp.Header.Get("Location"), cookies: resp.Cookies()}
}

// tool calls a Connect MCP tool as a person and returns its text and whether it
// is an error. A call that got no tool result at all fails the test.
func (e *inboxE2E) tool(t *testing.T, who, tool string, args map[string]any) (string, bool) {
	t.Helper()
	header, call := e.toolCall(t, who, tool, args)
	got := e.send(t, http.MethodPost, "/mcp", header, call)
	data := got.body
	if i := strings.Index(data, "data:"); i >= 0 && !strings.HasPrefix(data, "{") {
		data, _, _ = strings.Cut(data[i+len("data:"):], "\n")
	}
	var answer struct {
		Result *struct {
			Content []struct{ Text string } `json:"content"`
			IsError bool                    `json:"isError"`
		} `json:"result"`
	}
	if got.status != http.StatusOK || json.Unmarshal([]byte(data), &answer) != nil || answer.Result == nil || len(answer.Result.Content) == 0 {
		t.Fatalf("%s as %s = %d %s", tool, who, got.status, got.body)
	}
	return answer.Result.Content[0].Text, answer.Result.IsError
}

// toolCall is the headers and body of a tool call of a person.
func (e *inboxE2E) toolCall(t *testing.T, who, tool string, args map[string]any) (http.Header, string) {
	t.Helper()
	call, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": tool, "arguments": args}})
	if err != nil {
		t.Fatal(err)
	}
	return http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json, text/event-stream"},
		"Authorization": {"Bearer " + e.token(who)}}, string(call)
}

// ok calls a tool that must succeed, decodes its answer into out and returns it
// as sent.
func (e *inboxE2E) ok(t *testing.T, who, tool string, args map[string]any, out any) string {
	t.Helper()
	text, isError := e.tool(t, who, tool, args)
	if isError {
		t.Fatalf("%s as %s refused: %s", tool, who, text)
	}
	if out != nil {
		if err := json.Unmarshal([]byte(text), out); err != nil {
			t.Fatalf("%s as %s: %v in %s", tool, who, err, text)
		}
	}
	return text
}

// refused calls a tool that must be refused with code, repeating nothing of a
// project.
func (e *inboxE2E) refused(t *testing.T, who, tool string, args map[string]any, code string) string {
	t.Helper()
	text, isError := e.tool(t, who, tool, args)
	if !isError || !strings.HasPrefix(text, code+":") {
		t.Fatalf("%s as %s = error %v %q, want a refusal with %s", tool, who, isError, text, code)
	}
	if strings.Contains(strings.ToLower(text), inboxE2EMarker) {
		t.Errorf("%s as %s: the refusal repeats the project: %q", tool, who, text)
	}
	return text
}

type inboxE2EPage struct {
	status                  int
	body                    string
	cookie, challenge, csrf string
}

var (
	inboxE2EChallengeRe = regexp.MustCompile(`name="challenge" value="([^"]+)"`)
	inboxE2ECSRFRe      = regexp.MustCompile(`name="csrf" value="([^"]+)"`)
	inboxE2ETagRe       = regexp.MustCompile(`<[^>]*>`)
)

func (p inboxE2EPage) text() string {
	return html.UnescapeString(inboxE2ETagRe.ReplaceAllString(p.body, ""))
}

// open follows a decide_url as a person: the link page, the sign-in at the
// provider and the callback.
func (e *inboxE2E) open(t *testing.T, who, decideURL string) inboxE2EPage {
	t.Helper()
	path, ok := strings.CutPrefix(decideURL, auth.ConnectBaseURL)
	parts := strings.Split(strings.TrimPrefix(path, "/collab/"), "/")
	if !ok || len(parts) != 2 {
		t.Fatalf("decide_url = %q", decideURL)
	}
	kind, id := parts[0], parts[1]
	if kind == "replies" {
		kind = "reply"
	} else {
		kind = strings.TrimSuffix(kind, "s")
	}
	if got := e.send(t, http.MethodGet, path, nil, ""); got.status != http.StatusOK {
		t.Fatalf("link page %s = %d %s", path, got.status, got.body)
	}
	got := e.send(t, http.MethodPost, "/collab/start", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
		url.Values{"kind": {kind}, "id": {id}}.Encode())
	if got.status != http.StatusSeeOther || len(got.cookies) != 1 {
		t.Fatalf("start %s = %d %s", path, got.status, got.body)
	}
	cookie := got.cookies[0].Name + "=" + got.cookies[0].Value
	state, code := e.idp.signIn(t, got.location, who)
	got = e.send(t, http.MethodGet, "/collab/callback?"+url.Values{"state": {state}, "code": {code}}.Encode(),
		http.Header{"Cookie": {cookie}}, "")
	p := inboxE2EPage{status: got.status, body: got.body, cookie: cookie}
	if m := inboxE2EChallengeRe.FindStringSubmatch(got.body); m != nil {
		p.challenge = m[1]
	}
	if m := inboxE2ECSRFRe.FindStringSubmatch(got.body); m != nil {
		p.csrf = m[1]
	}
	return p
}

// press presses a button of an open page.
func (e *inboxE2E) press(t *testing.T, p inboxE2EPage, decision string) inboxE2EAnswered {
	t.Helper()
	return e.send(t, http.MethodPost, "/collab/confirm",
		http.Header{"Content-Type": {"application/x-www-form-urlencoded"}, "Cookie": {p.cookie}},
		url.Values{"challenge": {p.challenge}, "csrf": {p.csrf}, "decision": {decision}}.Encode())
}

// offered opens a page that must offer a decision.
func (e *inboxE2E) offered(t *testing.T, who, decideURL string) inboxE2EPage {
	t.Helper()
	p := e.open(t, who, decideURL)
	if p.status != http.StatusOK || p.challenge == "" || p.csrf == "" {
		t.Fatalf("page of %s for %s = %d %s", decideURL, who, p.status, p.body)
	}
	return p
}

func (e *inboxE2E) done(t *testing.T, p inboxE2EPage, decision string) {
	t.Helper()
	if got := e.press(t, p, decision); got.status != http.StatusOK || !strings.Contains(got.body, "Done: "+decision) {
		t.Fatalf("%s = %d %s", decision, got.status, got.body)
	}
}

func (e *inboxE2E) decide(t *testing.T, who, decideURL, decision string) {
	t.Helper()
	e.done(t, e.offered(t, who, decideURL), decision)
}

type inboxE2ERecord struct {
	ID        string `json:"id"`
	DecideURL string `json:"decide_url"`
}

func inboxE2ELater() string { return time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339) }

// project creates a project of owner and brings the members in by invitation,
// confirmed and accepted on the pages.
func (e *inboxE2E) project(t *testing.T, owner string, members ...string) string {
	t.Helper()
	var p inboxE2ERecord
	e.ok(t, owner, "mctl_create_collab_project", map[string]any{"tenant": "ta", "title": "Heron fixture of " + owner}, &p)
	for _, m := range members {
		var inv inboxE2ERecord
		e.ok(t, owner, "mctl_request_collab_invitation", map[string]any{"project_id": p.ID,
			"recipient_principal": e.prn(m), "expires_at": inboxE2ELater(), "idempotency_key": e.key()}, &inv)
		e.decide(t, owner, inv.DecideURL, "confirm")
		e.decide(t, m, inv.DecideURL, "accept")
	}
	return p.ID
}

func (e *inboxE2E) grant(t *testing.T, owner, projectID, member, op string) string {
	t.Helper()
	var g inboxE2ERecord
	e.ok(t, owner, "mctl_request_collab_grant", map[string]any{"project_id": projectID, "grantee_principal": e.prn(member),
		"operation": op, "expires_at": inboxE2ELater(), "idempotency_key": e.key()}, &g)
	e.decide(t, owner, g.DecideURL, "confirm")
	return g.ID
}

type inboxE2ESnapshot struct {
	SnapshotID     string `json:"snapshot_id"`
	Version        int64  `json:"version"`
	ManifestDigest string `json:"manifest_digest"`
	DecideURL      string `json:"decide_url"`
}

// publish stages the documents for the reader and publishes them on the page.
func (e *inboxE2E) publish(t *testing.T, owner, projectID, reader string, version int64, docs ...collab.SourceInput) inboxE2ESnapshot {
	t.Helper()
	s := e.stage(t, owner, projectID, reader, docs...)
	e.decide(t, owner, s.DecideURL, "publish")
	s.Version = version
	return s
}

// stage stages the documents for the reader and publishes nothing.
func (e *inboxE2E) stage(t *testing.T, owner, projectID, reader string, docs ...collab.SourceInput) inboxE2ESnapshot {
	t.Helper()
	list := make([]any, 0, len(docs))
	for _, d := range docs {
		list = append(list, map[string]any{"path": d.Path, "section": d.Section, "revision": d.Revision,
			"kind": d.Kind, "classification": d.Classification, "content": d.Content})
	}
	var s inboxE2ESnapshot
	e.ok(t, owner, "mctl_stage_collab_snapshot", map[string]any{"project_id": projectID, "audience": []string{e.prn(reader)},
		"documents": list, "retain_days": 7, "idempotency_key": e.key()}, &s)
	return s
}

type inboxE2ERequest struct {
	ID               string `json:"id"`
	ProjectID        string `json:"project_id"`
	SenderPrincipal  string `json:"sender_principal"`
	Recipient        string `json:"recipient_principal"`
	State            string `json:"state"`
	ClaimFence       int64  `json:"claim_fence"`
	Hop              int    `json:"hop"`
	RecipientListing string `json:"recipient_listing"`
	Question         string `json:"question"`
	ReplyDigest      string `json:"reply_digest"`
	DecideURL        string `json:"decide_url"`
	Snapshot         struct {
		SnapshotID     string `json:"snapshot_id"`
		Version        int64  `json:"version"`
		ManifestDigest string `json:"manifest_digest"`
	} `json:"snapshot"`
	Reply *struct {
		Outcome     string `json:"outcome"`
		Text        string `json:"text"`
		Attestation string `json:"attestation"`
		Untrusted   bool   `json:"content_is_untrusted_data"`
		Citations   []struct {
			SourceID      string `json:"source_id"`
			ContentSHA256 string `json:"content_sha256"`
			StartLine     int    `json:"start_line"`
			EndLine       int    `json:"end_line"`
		} `json:"citations"`
	} `json:"reply"`
}

func (e *inboxE2E) ask(t *testing.T, who, projectID, question string, extra ...any) inboxE2ERequest {
	t.Helper()
	args := map[string]any{"project_id": projectID, "question": question, "idempotency_key": e.key()}
	for i := 0; i+1 < len(extra); i += 2 {
		args[extra[i].(string)] = extra[i+1]
	}
	var r inboxE2ERequest
	e.ok(t, who, "mctl_ask_collab_question", args, &r)
	return r
}

func (e *inboxE2E) status(t *testing.T, who, requestID string) (inboxE2ERequest, string) {
	t.Helper()
	var r inboxE2ERequest
	text := e.ok(t, who, "mctl_get_collab_request", map[string]any{"request_id": requestID}, &r)
	return r, text
}

// take claims and starts a request as its recipient.
func (e *inboxE2E) take(t *testing.T, who, requestID string) inboxE2ERequest {
	t.Helper()
	var claimed, started inboxE2ERequest
	e.ok(t, who, "mctl_claim_collab_request", map[string]any{"request_id": requestID, "idempotency_key": e.key()}, &claimed)
	if claimed.State != collab.RequestStateClaimed || claimed.ClaimFence < 1 || claimed.Question == "" {
		t.Fatalf("claim = %+v", claimed)
	}
	e.ok(t, who, "mctl_start_collab_request", map[string]any{"request_id": requestID, "claim_fence": claimed.ClaimFence}, &started)
	if started.State != collab.RequestStateRunning {
		t.Fatalf("start = %+v", started)
	}
	return started
}

func inboxE2ECite(projectID string, d collab.SourceInput, start, end int) map[string]any {
	sum := sha256.Sum256([]byte(d.Content))
	return map[string]any{"source_id": collab.SourceID(projectID, d.Path, d.Section),
		"content_sha256": fmt.Sprintf("sha256:%x", sum), "start_line": start, "end_line": end}
}

func inboxE2EReplyArgs(r inboxE2ERequest, outcome, text string, cites ...map[string]any) map[string]any {
	list := []any{}
	for _, c := range cites {
		list = append(list, c)
	}
	return map[string]any{"request_id": r.ID, "claim_fence": r.ClaimFence, "outcome": outcome, "text": text, "citations": list}
}

func (e *inboxE2E) draft(t *testing.T, who string, r inboxE2ERequest, outcome, text string, cites ...map[string]any) inboxE2ERequest {
	t.Helper()
	var staged inboxE2ERequest
	e.ok(t, who, "mctl_stage_collab_reply", inboxE2EReplyArgs(r, outcome, text, cites...), &staged)
	if staged.State != collab.RequestStateAwaitingApproval || staged.DecideURL != auth.ConnectBaseURL+"/collab/replies/"+r.ID ||
		staged.ReplyDigest == "" {
		t.Fatalf("stage = %+v", staged)
	}
	return staged
}

// inboxE2ERowText is the text of a whole row x of table, the bytes of a document
// included.
func inboxE2ERowText(table string) string {
	if table == "collab_snapshot_documents" {
		return `convert_from(x.content, 'UTF8') || to_jsonb(x)::text`
	}
	return `to_jsonb(x)::text`
}

func (e *inboxE2E) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := e.db.admin.QueryRow(context.Background(), strings.ReplaceAll(sql, "$S", e.db.name), args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// contentColumns counts what is stored of the content of a request.
func (e *inboxE2E) contentColumns(t *testing.T, requestID string) int {
	t.Helper()
	return e.count(t, `SELECT num_nonnulls(question, reply_outcome, reply_text, reply_citations, reply_digest)
		FROM $S.collab_requests WHERE id = $1`, requestID)
}

// fenced checks what is left of a request whose authority went while its
// recipient worked on it: no release to either party, no step, and no content.
func (e *inboxE2E) fenced(t *testing.T, sender, recipient string, r inboxE2ERequest, cite map[string]any) {
	t.Helper()
	got, text := e.status(t, sender, r.ID)
	if got.State != collab.RequestStateAuthorityLost || got.Question != "" || got.Reply != nil || got.ReplyDigest != "" ||
		strings.Contains(strings.ToLower(text), inboxE2EMarker) {
		t.Fatalf("status of the sender = %s", text)
	}
	if got, text := e.status(t, recipient, r.ID); got.State != collab.RequestStateAuthorityLost ||
		strings.Contains(strings.ToLower(text), inboxE2EMarker) {
		t.Fatalf("status of the recipient = %s", text)
	}
	if n := e.contentColumns(t, r.ID); n != 0 {
		t.Errorf("the request keeps %d content columns", n)
	}
	e.refused(t, recipient, "mctl_stage_collab_reply",
		inboxE2EReplyArgs(r, collab.OutcomeAnswered, "heron: late reply", cite), "collab_request_closed")
	e.refused(t, recipient, "mctl_claim_collab_request",
		map[string]any{"request_id": r.ID, "idempotency_key": e.key()}, "collab_request_closed")
	p := e.open(t, recipient, auth.ConnectBaseURL+"/collab/replies/"+r.ID)
	if p.challenge != "" || strings.Contains(strings.ToLower(p.body), inboxE2EMarker) {
		t.Errorf("reply page = %d %s", p.status, p.body)
	}
}

// redacted checks that no text of the fixture reached the audit log, the
// collaboration events or the process log. Each must name the request, so that
// an empty capture does not pass.
func (e *inboxE2E) redacted(t *testing.T, requestID string) {
	t.Helper()
	entries, err := json.Marshal(e.audit.List(10000))
	if err != nil {
		t.Fatal(err)
	}
	var events string
	if err := e.db.admin.QueryRow(context.Background(), `SELECT coalesce(string_agg(to_jsonb(ev)::text, E'\n'), '')
		FROM `+e.db.name+`.collab_events ev`).Scan(&events); err != nil {
		t.Fatal(err)
	}
	e.log.mu.Lock()
	logged := e.log.buf.String()
	e.log.mu.Unlock()
	for name, text := range map[string]string{"audit log": string(entries), "collab_events": events, "process log": logged} {
		if name != "process log" && !strings.Contains(text, requestID) {
			t.Errorf("the %s does not name the request %s: nothing was checked", name, requestID)
		}
		if text == "" {
			t.Errorf("the %s is empty: nothing was checked", name)
		}
		lower := strings.ToLower(text)
		if i := strings.Index(lower, inboxE2EMarker); i >= 0 {
			t.Errorf("the %s holds text of the fixture: ...%s...", name, text[max(0, i-200):min(len(text), i+100)])
		}
	}
}

// The synthetic story of mctl-api#1232: two people ask each other across two
// projects, others are kept out, and every loss of authority during work stops
// the release and removes the content.
func TestCollabE2EInbox(t *testing.T) {
	e := newInboxE2E(t)
	step := func(name string, f func(t *testing.T)) {
		t.Helper()
		if !t.Run(name, f) {
			t.FailNow()
		}
	}
	var annas, brunos string // the projects, by owner
	var annaSnap, brunoSnap inboxE2ESnapshot
	var private string // anna's project whose publication leaves bruno out
	var unpublished, privateSnap inboxE2ESnapshot
	var askGrant string
	var first, reverse inboxE2ERequest
	const question, answer = "Heron question: which database holds the state?", "Heron answer: PostgreSQL, backed up nightly."

	step("two projects, shared on the pages", func(t *testing.T) {
		annas = e.project(t, inboxE2EAnna, inboxE2EBruno, inboxE2ECarol)
		askGrant = e.grant(t, inboxE2EAnna, annas, inboxE2EBruno, collab.OperationAsk)
		e.grant(t, inboxE2EAnna, annas, inboxE2EBruno, collab.OperationQuery)
		e.grant(t, inboxE2EAnna, annas, inboxE2ECarol, collab.OperationQuery)
		// Only the selected document is published to bruno. The other one is on
		// the server all the same: staged here and never published, and
		// published to carol in a project bruno belongs to and may query.
		annaSnap = e.publish(t, inboxE2EAnna, annas, inboxE2EBruno, 1, inboxE2EShared)
		unpublished = e.stage(t, inboxE2EAnna, annas, inboxE2EBruno, inboxE2EShared, inboxE2EUnselected)
		private = e.project(t, inboxE2EAnna, inboxE2EBruno, inboxE2ECarol)
		e.grant(t, inboxE2EAnna, private, inboxE2EBruno, collab.OperationQuery)
		e.grant(t, inboxE2EAnna, private, inboxE2EBruno, collab.OperationAsk)
		e.grant(t, inboxE2EAnna, private, inboxE2ECarol, collab.OperationQuery)
		privateSnap = e.publish(t, inboxE2EAnna, private, inboxE2ECarol, 1, inboxE2EUnselected)
		brunos = e.project(t, inboxE2EBruno, inboxE2EAnna)
		e.grant(t, inboxE2EBruno, brunos, inboxE2EAnna, collab.OperationQuery)
		e.grant(t, inboxE2EBruno, brunos, inboxE2EAnna, collab.OperationAsk)
		brunoSnap = e.publish(t, inboxE2EBruno, brunos, inboxE2EAnna, 1, inboxE2EOther)
	})

	// From here to the end of the search for the withheld fact, every answer of
	// the server is kept whole. Nothing is published meanwhile, so no page of
	// the owner shows the document that holds it.
	heard := &strings.Builder{}
	e.heard = heard

	step("a third person is refused before anything is delivered", func(t *testing.T) {
		args := map[string]any{"project_id": annas, "question": question, "idempotency_key": e.key()}
		e.refused(t, inboxE2ECarol, "mctl_ask_collab_question", args, "collab_access_denied")
		e.refused(t, inboxE2EStranger, "mctl_ask_collab_question", args, "collab_project_not_found")
		// Bruno may ask Anna in her project only.
		e.refused(t, inboxE2ECarol, "mctl_ask_collab_question", map[string]any{"project_id": brunos, "question": question,
			"idempotency_key": e.key()}, "collab_project_not_found")
		if n := e.count(t, `SELECT count(*) FROM $S.collab_requests`); n != 0 {
			t.Fatalf("refused asks stored %d requests", n)
		}
	})

	step("bruno asks, anna lists, nobody else learns of it", func(t *testing.T) {
		first = e.ask(t, inboxE2EBruno, annas, question)
		if first.State != collab.RequestStatePending || first.Recipient != e.prn(inboxE2EAnna) || first.Hop != 1 ||
			first.SenderPrincipal != e.prn(inboxE2EBruno) || first.Snapshot.SnapshotID != annaSnap.SnapshotID ||
			first.Snapshot.ManifestDigest != annaSnap.ManifestDigest || first.Snapshot.Version != 1 {
			t.Fatalf("ask = %+v", first)
		}
		got, text := e.status(t, inboxE2EBruno, first.ID)
		if got.RecipientListing != "not_observed" || got.Question != question {
			t.Errorf("status before a listing = %s", text)
		}
		inbox := e.ok(t, inboxE2EAnna, "mctl_list_collab_inbox", map[string]any{}, nil)
		if !strings.Contains(inbox, first.ID) || strings.Contains(strings.ToLower(inbox), inboxE2EMarker) {
			t.Fatalf("inbox of anna = %s, want the request without its text", inbox)
		}
		if got, text := e.status(t, inboxE2EBruno, first.ID); got.RecipientListing != "observed" {
			t.Errorf("status after the listing = %s", text)
		}
		for _, who := range []string{inboxE2ECarol, inboxE2EStranger} {
			if out := e.ok(t, who, "mctl_list_collab_inbox", map[string]any{}, nil); strings.Contains(out, first.ID) {
				t.Errorf("inbox of %s = %s", who, out)
			}
			unknown := "creq_00000000000000000000000000"
			for tool, args := range map[string]map[string]any{
				"mctl_get_collab_request":    {},
				"mctl_claim_collab_request":  {"idempotency_key": e.key()},
				"mctl_cancel_collab_request": {},
			} {
				args["request_id"] = first.ID
				theirs := e.refused(t, who, tool, args, "collab_request_not_found")
				args["request_id"] = unknown
				if none := e.refused(t, who, tool, args, "collab_request_not_found"); none != theirs {
					t.Errorf("%s as %s tells a stored request from none: %q, %q", tool, who, theirs, none)
				}
			}
			if p := e.open(t, who, auth.ConnectBaseURL+"/collab/replies/"+first.ID); p.challenge != "" ||
				strings.Contains(strings.ToLower(p.body), inboxE2EMarker) {
				t.Errorf("reply page for %s = %d %s", who, p.status, p.body)
			}
		}
	})

	step("anna claims, reads her snapshot and drafts within it", func(t *testing.T) {
		first = e.take(t, inboxE2EAnna, first.ID)
		source := collab.SourceID(annas, inboxE2EShared.Path, inboxE2EShared.Section)
		var read struct {
			Content string `json:"content"`
		}
		e.ok(t, inboxE2EAnna, "mctl_read_collab_source", map[string]any{"project_id": annas,
			"snapshot_id": first.Snapshot.SnapshotID, "source_id": source}, &read)
		if read.Content != inboxE2EShared.Content {
			t.Fatalf("read = %q", read.Content)
		}
		for _, cite := range []map[string]any{
			inboxE2ECite(brunos, inboxE2EOther, 1, 1),     // a source of another project
			inboxE2ECite(annas, inboxE2EUnselected, 1, 1), // the document not selected
			inboxE2ECite(annas, inboxE2EShared, 1, 9),     // lines the source lacks
			inboxE2ECite(annas, inboxE2ESharedV2, 1, 1),   // other content
		} {
			e.refused(t, inboxE2EAnna, "mctl_stage_collab_reply",
				inboxE2EReplyArgs(first, collab.OutcomeAnswered, answer, cite), "collab_citation_invalid")
		}
		if got, text := e.status(t, inboxE2EAnna, first.ID); got.State != collab.RequestStateRunning {
			t.Fatalf("after refused citations = %s", text)
		}
	})

	step("nothing reaches bruno before anna approves on the page", func(t *testing.T) {
		staged := e.draft(t, inboxE2EAnna, first, collab.OutcomeAnswered, answer, inboxE2ECite(annas, inboxE2EShared, 2, 3))
		got, text := e.status(t, inboxE2EBruno, first.ID)
		if got.State != collab.RequestStateAwaitingApproval || got.Reply != nil || got.ReplyDigest != "" || strings.Contains(text, answer) {
			t.Fatalf("status before approval = %s", text)
		}
		if p := e.open(t, inboxE2EBruno, staged.DecideURL); p.challenge != "" || strings.Contains(p.text(), answer) {
			t.Fatalf("the sender opened the reply page: %d %s", p.status, p.body)
		}
		p := e.offered(t, inboxE2EAnna, staged.DecideURL)
		for _, want := range []string{"Approve or reject this reply", question, answer, inboxE2EShared.Path,
			staged.ReplyDigest, annaSnap.ManifestDigest, e.prn(inboxE2EBruno), "cannot be recalled", "cited lines: 2 to 3"} {
			if !strings.Contains(p.text(), want) {
				t.Errorf("reply page lacks %q: %s", want, p.text())
			}
		}
		e.done(t, p, "approve")
	})

	step("bruno reads the cited reply and checks it against the snapshot", func(t *testing.T) {
		got, text := e.status(t, inboxE2EBruno, first.ID)
		if got.State != collab.RequestStateCompleted || got.Question != question || got.Reply == nil ||
			got.Reply.Text != answer || got.Reply.Outcome != collab.OutcomeAnswered || len(got.Reply.Citations) != 1 ||
			got.Reply.Attestation != collab.RequestAttestationOwnerAnswer || !got.Reply.Untrusted {
			t.Fatalf("status = %s", text)
		}
		c := got.Reply.Citations[0]
		var read struct {
			Content string `json:"content"`
			Source  struct {
				Path          string `json:"path"`
				ContentSHA256 string `json:"content_sha256"`
			} `json:"source"`
		}
		e.ok(t, inboxE2EBruno, "mctl_read_collab_source", map[string]any{"project_id": annas, "snapshot_id": got.Snapshot.SnapshotID,
			"source_id": c.SourceID, "start_line": c.StartLine, "end_line": c.EndLine}, &read)
		if read.Source.Path != inboxE2EShared.Path || read.Source.ContentSHA256 != c.ContentSHA256 ||
			read.Content != strings.Join(strings.SplitAfter(inboxE2EShared.Content, "\n")[1:3], "") {
			t.Errorf("cited lines = %+v", read)
		}
		if _, text := e.status(t, inboxE2EAnna, first.ID); strings.Contains(text, `"reply":`) {
			t.Errorf("the recipient's status carries the reply object: %s", text)
		}
	})

	step("the reverse direction in the second project", func(t *testing.T) {
		const q, a = "Heron question: how often does the consumer retry?", "Heron answer: three times."
		reverse = e.ask(t, inboxE2EAnna, brunos, q)
		if reverse.ID == first.ID || reverse.Recipient != e.prn(inboxE2EBruno) || reverse.Snapshot.SnapshotID != brunoSnap.SnapshotID {
			t.Fatalf("reverse ask = %+v", reverse)
		}
		reverse = e.take(t, inboxE2EBruno, reverse.ID)
		if reverse.Question != q {
			t.Fatalf("claimed = %+v", reverse)
		}
		e.refused(t, inboxE2EBruno, "mctl_stage_collab_reply",
			inboxE2EReplyArgs(reverse, collab.OutcomeAnswered, a, inboxE2ECite(annas, inboxE2EShared, 1, 1)), "collab_citation_invalid")
		staged := e.draft(t, inboxE2EBruno, reverse, collab.OutcomeAnswered, a, inboxE2ECite(brunos, inboxE2EOther, 0, 0))
		e.decide(t, inboxE2EBruno, staged.DecideURL, "approve")
		got, text := e.status(t, inboxE2EAnna, reverse.ID)
		if got.Reply == nil || got.Reply.Text != a || len(got.Reply.Citations) != 1 ||
			got.Reply.Citations[0].SourceID != collab.SourceID(brunos, inboxE2EOther.Path, inboxE2EOther.Section) {
			t.Fatalf("reverse status = %s", text)
		}
		// Each question has its own reply.
		if got, text := e.status(t, inboxE2EBruno, first.ID); got.Reply == nil || got.Reply.Text != answer {
			t.Errorf("the first reply changed: %s", text)
		}
	})

	step("the withheld fact is on no path", func(t *testing.T) {
		const q, window = "Heron question: when is the key rotation window?", "heron key rotation window"
		source := func(projectID string) string {
			return collab.SourceID(projectID, inboxE2EUnselected.Path, inboxE2EUnselected.Section)
		}
		// The fact is there to be had: carol, whom its publication names, finds
		// it. Her answer is the one that is not kept.
		e.heard = nil
		if out := e.ok(t, inboxE2ECarol, "mctl_search_collab_snapshot",
			map[string]any{"project_id": private, "query": window}, nil); !strings.Contains(strings.ToLower(out), inboxE2ESecret) {
			t.Fatalf("search of carol = %s: there is nothing to withhold", out)
		}
		e.heard = heard
		r := e.ask(t, inboxE2EBruno, annas, q)
		r = e.take(t, inboxE2EAnna, r.ID)
		// Neither side of the request finds it in the project that was asked.
		for _, who := range []string{inboxE2EBruno, inboxE2EAnna} {
			search := e.ok(t, who, "mctl_search_collab_snapshot", map[string]any{"project_id": annas, "query": window}, nil)
			if !strings.Contains(search, `"insufficient_evidence":true`) {
				t.Errorf("search of %s = %s", who, search)
			}
		}
		// Nothing the sender can call gives it to them.
		e.ok(t, inboxE2EBruno, "mctl_get_collab_snapshot", map[string]any{"project_id": annas}, nil)
		list := e.ok(t, inboxE2EBruno, "mctl_list_collab_snapshots", map[string]any{}, nil)
		if !strings.Contains(list, annaSnap.SnapshotID) || strings.Contains(list, privateSnap.SnapshotID) ||
			strings.Contains(list, unpublished.SnapshotID) {
			t.Errorf("list of the sender = %s", list)
		}
		read := func(projectID, snapshotID string) map[string]any {
			return map[string]any{"project_id": projectID, "snapshot_id": snapshotID, "source_id": source(projectID)}
		}
		for _, c := range []struct {
			tool, code string
			args       map[string]any
		}{
			{"mctl_read_collab_source", "collab_snapshot_not_found", read(annas, annaSnap.SnapshotID)},
			{"mctl_read_collab_source", "collab_snapshot_superseded", read(annas, unpublished.SnapshotID)},
			{"mctl_read_collab_source", "collab_snapshot_not_found", read(private, privateSnap.SnapshotID)},
			{"mctl_get_collab_snapshot", "collab_snapshot_not_found", map[string]any{"project_id": private}},
			{"mctl_search_collab_snapshot", "collab_snapshot_not_found", map[string]any{"project_id": private, "query": window}},
			{"mctl_ask_collab_question", "collab_snapshot_not_found",
				map[string]any{"project_id": private, "question": q, "idempotency_key": e.key()}},
		} {
			e.refused(t, inboxE2EBruno, c.tool, c.args, c.code)
		}
		// Nor can the reply cite it, from the stage or from the other project.
		for _, cited := range []string{annas, private} {
			e.refused(t, inboxE2EAnna, "mctl_stage_collab_reply", inboxE2EReplyArgs(r, collab.OutcomeAnswered,
				"Heron answer: see the operations notes.", inboxE2ECite(cited, inboxE2EUnselected, 0, 0)), "collab_citation_invalid")
		}
		staged := e.draft(t, inboxE2EAnna, r, collab.OutcomeInsufficientEvidence, "Heron answer: the shared snapshot does not say.")
		p := e.offered(t, inboxE2EAnna, staged.DecideURL)
		e.done(t, p, "approve")
		got, text := e.status(t, inboxE2EBruno, r.ID)
		if got.Reply == nil || got.Reply.Outcome != collab.OutcomeInsufficientEvidence || len(got.Reply.Citations) != 0 {
			t.Fatalf("status = %s", text)
		}
		e.heard = nil
		if !strings.Contains(heard.String(), answer) || !strings.Contains(heard.String(), "Approve or reject this reply") {
			t.Fatal("nothing was captured: nothing was checked")
		}
		if lower := strings.ToLower(heard.String()); strings.Contains(lower, inboxE2ESecret) {
			i := strings.Index(lower, inboxE2ESecret)
			t.Errorf("an answer on the question, reply, citation and status path holds the withheld fact: ...%s...",
				lower[max(0, i-200):min(len(lower), i+100)])
		}
		// In the database it is in those two snapshots and in no request or
		// event.
		holding := func(table, column string) string {
			var out string
			if err := e.db.admin.QueryRow(context.Background(), `SELECT coalesce(string_agg(DISTINCT `+column+`, ',' ORDER BY `+column+`), '')
				FROM `+e.db.name+`.`+table+` x WHERE position($1 in lower(`+inboxE2ERowText(table)+`)) > 0`,
				inboxE2ESecret).Scan(&out); err != nil {
				t.Fatal(err)
			}
			return out
		}
		want := []string{unpublished.SnapshotID, privateSnap.SnapshotID}
		slices.Sort(want)
		if got := holding("collab_snapshot_documents", "snapshot_id"); got != strings.Join(want, ",") {
			t.Errorf("snapshots holding the withheld fact = %q, want %v", got, want)
		}
		for table, column := range map[string]string{"collab_requests": "id", "collab_events": "kind"} {
			if got := holding(table, column); got != "" {
				t.Errorf("%s holds the withheld fact: %s", table, got)
			}
		}
	})

	step("a new publication during work fences the release", func(t *testing.T) {
		r := e.ask(t, inboxE2EBruno, annas, "Heron question: is the state still in PostgreSQL?")
		r = e.take(t, inboxE2EAnna, r.ID)
		staged := e.draft(t, inboxE2EAnna, r, collab.OutcomeAnswered, "Heron answer: yes.", inboxE2ECite(annas, inboxE2EShared, 2, 2))
		p := e.offered(t, inboxE2EAnna, staged.DecideURL)
		annaSnap = e.publish(t, inboxE2EAnna, annas, inboxE2EBruno, 2, inboxE2ESharedV2)
		// The publication itself removed the content.
		if n := e.contentColumns(t, r.ID); n != 0 {
			t.Errorf("the publication left %d content columns", n)
		}
		if got := e.press(t, p, "approve"); got.status != http.StatusConflict || !strings.Contains(got.body, "What you were shown changed") {
			t.Fatalf("approve after the publication = %d %s", got.status, got.body)
		}
		e.fenced(t, inboxE2EBruno, inboxE2EAnna, r, inboxE2ECite(annas, inboxE2ESharedV2, 1, 1))
		// The delivered reply of the old publication stops too.
		if got, text := e.status(t, inboxE2EBruno, first.ID); got.State != collab.RequestStateAuthorityLost || got.Reply != nil {
			t.Errorf("delivered reply of the replaced publication = %s", text)
		}
		if n := e.contentColumns(t, first.ID); n != 0 {
			t.Errorf("the replaced publication left %d content columns of a delivered reply", n)
		}
	})

	step("unsharing during work fences the release", func(t *testing.T) {
		r := e.ask(t, inboxE2EBruno, annas, "Heron question: and the backups?")
		if r.Snapshot.SnapshotID != annaSnap.SnapshotID || r.Snapshot.Version != 2 {
			t.Fatalf("ask after the publication = %+v", r)
		}
		r = e.take(t, inboxE2EAnna, r.ID)
		e.ok(t, inboxE2EAnna, "mctl_unshare_collab_snapshot", map[string]any{"project_id": annas}, nil)
		if n := e.contentColumns(t, r.ID); n != 0 {
			t.Errorf("unsharing left %d content columns", n)
		}
		e.fenced(t, inboxE2EBruno, inboxE2EAnna, r, inboxE2ECite(annas, inboxE2ESharedV2, 1, 1))
		e.refused(t, inboxE2EBruno, "mctl_ask_collab_question", map[string]any{"project_id": annas,
			"question": "Heron question: anything?", "idempotency_key": e.key()}, "collab_snapshot_not_found")
		annaSnap = e.publish(t, inboxE2EAnna, annas, inboxE2EBruno, 3, inboxE2EShared)
	})

	step("revoking during work fences the release", func(t *testing.T) {
		r := e.ask(t, inboxE2EBruno, annas, "Heron question: where is the state?")
		r = e.take(t, inboxE2EAnna, r.ID)
		staged := e.draft(t, inboxE2EAnna, r, collab.OutcomeAnswered, "Heron answer: in PostgreSQL.", inboxE2ECite(annas, inboxE2EShared, 2, 2))
		p := e.offered(t, inboxE2EAnna, staged.DecideURL)
		e.ok(t, inboxE2EAnna, "mctl_revoke_collab_grant", map[string]any{"grant_id": askGrant}, nil)
		if got := e.press(t, p, "approve"); got.status != http.StatusConflict || !strings.Contains(got.body, "What you were shown changed") {
			t.Fatalf("approve after the revocation = %d %s", got.status, got.body)
		}
		e.fenced(t, inboxE2EBruno, inboxE2EAnna, r, inboxE2ECite(annas, inboxE2EShared, 2, 2))
		e.refused(t, inboxE2EBruno, "mctl_ask_collab_question", map[string]any{"project_id": annas,
			"question": "Heron question: anything?", "idempotency_key": e.key()}, "collab_access_denied")
		askGrant = e.grant(t, inboxE2EAnna, annas, inboxE2EBruno, collab.OperationAsk)
	})

	step("an unclaimed deadline is unavailable and a new request succeeds", func(t *testing.T) {
		r := e.ask(t, inboxE2EBruno, annas, "Heron question: still there?", "deadline_seconds", 300)
		// The shortest deadline is five minutes: move this one into the past.
		tag, err := e.db.admin.Exec(context.Background(), `UPDATE `+e.db.name+`.collab_requests
			SET deadline = now() - interval '1 second' WHERE id = $1`, r.ID)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("moving the deadline: %v %v", tag, err)
		}
		got, text := e.status(t, inboxE2EBruno, r.ID)
		if got.State != collab.RequestStateUnavailable || got.ClaimFence != 0 || got.Reply != nil {
			t.Fatalf("status past the deadline = %s", text)
		}
		e.refused(t, inboxE2EAnna, "mctl_claim_collab_request",
			map[string]any{"request_id": r.ID, "idempotency_key": e.key()}, "collab_request_closed")
		next := e.ask(t, inboxE2EBruno, annas, "Heron question: still there, asked again?")
		if next.ID == r.ID || next.State != collab.RequestStatePending {
			t.Fatalf("new ask = %+v", next)
		}
		next = e.take(t, inboxE2EAnna, next.ID)
		staged := e.draft(t, inboxE2EAnna, next, collab.OutcomeAnswered, "Heron answer: yes.", inboxE2ECite(annas, inboxE2EShared, 1, 1))
		e.decide(t, inboxE2EAnna, staged.DecideURL, "approve")
		if got, text := e.status(t, inboxE2EBruno, next.ID); got.State != collab.RequestStateCompleted || got.Reply == nil {
			t.Fatalf("status of the new request = %s", text)
		}
	})

	step("nothing of the fixture reached audit, events or logs", func(t *testing.T) {
		e.redacted(t, reverse.ID)
		ops := map[string]bool{}
		for _, entry := range e.audit.List(10000) {
			ops[entry.Operation] = true
		}
		var missing []string
		for _, op := range []string{"request.ask", "request.inbox", "request.status", "request.claim", "request.start",
			"reply.stage", "request.cancel", "page.reply.approve"} {
			if !ops["collab."+op] {
				missing = append(missing, op)
			}
		}
		if len(missing) != 0 {
			t.Errorf("no audit row of %v in %v", missing, slices.Sorted(func(yield func(string) bool) {
				for op := range ops {
					if !yield(op) {
						return
					}
				}
			}))
		}
	})
}
