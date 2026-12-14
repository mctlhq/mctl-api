package api_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	mctlapi "github.com/mctlhq/mctl-api/internal/api"
	"github.com/mctlhq/mctl-api/internal/argocd"
	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/gitops"
	mctlmcp "github.com/mctlhq/mctl-api/internal/mcp"
	"github.com/mctlhq/mctl-api/internal/operations"
)

const dialogsE2EToken = "dialogs-status-e2e-token-0123456789abcdef" //nolint:gosec // test fixture, not a credential

// dialogsStatusBackend serves the real router, behind the real auth
// middleware, with the real in-process MCP server calling back into it over
// loopback, as production does. Only the dialogs-status token is configured
// besides the admin service token.
func dialogsStatusBackend(t *testing.T) (*httptest.Server, *audit.Logger) {
	t.Helper()
	t.Setenv("AUTH_REQUIRED", "true")
	t.Setenv("MCTL_AGENT_SERVICE_TOKEN", "svc-token-dialogs-e2e")
	t.Setenv("MCTL_DIALOGS_STATUS_TOKEN", dialogsE2EToken)
	t.Setenv("MCTL_DIALOGS_STATUS_TEAMS", "labs")
	log := audit.NewLogger()
	backend := httptest.NewUnstartedServer(nil)
	srv := mctlmcp.NewServer("http://"+backend.Listener.Addr().String(), "")
	app := func(team string) *argocd.AppStatus {
		return &argocd.AppStatus{Name: team + "-web", Project: "apps", DestNamespace: team, Health: "Healthy", SyncStatus: "Synced", Revision: team + "-rev"}
	}
	backend.Config.Handler = mctlapi.NewRouter(mctlapi.Options{
		AuthMiddleware: auth.Middleware(nil, nil, nil, nil),
		MCPServer:      srv,
		Registry:       operations.NewRegistry(),
		GitReader: &fakeGitReader{
			tenants: []gitops.Tenant{{Name: "labs"}, {Name: "other"}},
			services: []gitops.Service{
				{Team: "labs", Name: "web", ComponentType: "base-service"},
				{Team: "other", Name: "web", ComponentType: "base-service"},
			},
		},
		ArgoCD:   &fakeArgoCD{apps: map[string]*argocd.AppStatus{"labs-web": app("labs"), "other-web": app("other")}},
		AuditLog: log,
		Executor: &fakeExecutor{},
	})
	backend.Start()
	t.Cleanup(backend.Close)
	return backend, log
}

// dialogsHTTPClient never follows a redirect: the test judges the first
// response, not wherever it points.
var dialogsHTTPClient = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func dialogsMCP(t *testing.T, base string, msg map[string]any) (int, string) {
	t.Helper()
	status, _, body := dialogsMCPFull(t, base, msg)
	return status, body
}

// dialogsMCPFull is dialogsMCP that also returns the Content-Type.
func dialogsMCPFull(t *testing.T, base string, msg map[string]any) (int, string, string) {
	t.Helper()
	b, _ := json.Marshal(msg)
	req, _ := http.NewRequest(http.MethodPost, base+"/mcp", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+dialogsE2EToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := dialogsHTTPClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp.StatusCode, resp.Header.Get("Content-Type"), string(body)
}

// dialogsCall makes a tools/call and returns its complete, decoded reply
// (dialogsPayload, decodeDialogsRPC) with the raw body for messages.
func dialogsCall(t *testing.T, base, tool string, args map[string]any) (dialogsRPCReply, string) {
	t.Helper()
	status, contentType, body := dialogsMCPFull(t, base, map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{"name": tool, "arguments": args},
	})
	if status != http.StatusOK {
		t.Fatalf("tools/call %s: HTTP %d %s", tool, status, body)
	}
	payload, err := dialogsPayload(contentType, body)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := decodeDialogsRPC(payload, body, 3)
	if err != nil {
		t.Fatal(err)
	}
	return reply, body
}

// dialogsCallResult is dialogsCall for a reply that must be a tool result.
func dialogsCallResult(t *testing.T, base, tool string, args map[string]any) (isError bool, text, canonical, body string) {
	t.Helper()
	status, contentType, body := dialogsMCPFull(t, base, map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{"name": tool, "arguments": args},
	})
	if status != http.StatusOK {
		t.Fatalf("tools/call %s: HTTP %d %s", tool, status, body)
	}
	isError, text, canonical = dialogsToolResult(t, contentType, body, 3)
	return isError, text, canonical, body
}

// dialogsReply decodes a whole JSON-RPC reply and fails the test unless it
// is complete: either one JSON document, or (text/event-stream) exactly one
// SSE event terminated by its blank line, parsed by the spec: a line is
// "field: value" with one optional space after the colon, a line starting
// with ':' is a comment, and a field other than event, id, retry or data
// (" data" with a leading space included) fails. The reply must be JSON-RPC
// 2.0 for id with a result, which is returned raw.
func parseDialogsReply(contentType, body string, id int) (json.RawMessage, error) {
	payload, err := dialogsPayload(contentType, body)
	if err != nil {
		return nil, err
	}
	reply, err := decodeDialogsRPC(payload, body, id)
	if err != nil {
		return nil, err
	}
	if reply.Error != nil || len(reply.Result) == 0 || string(reply.Result) == "null" {
		return nil, fmt.Errorf("reply is not a JSON-RPC result for id %d: %q", id, body)
	}
	return reply.Result, nil
}

// dialogsPayload returns the JSON of a complete reply: the body itself, or
// the data of its one terminated SSE event.
func dialogsPayload(contentType, body string) (string, error) {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil || (mediaType != "application/json" && mediaType != "text/event-stream") {
		return "", fmt.Errorf("reply Content-Type %q is neither application/json nor text/event-stream: %q", contentType, body)
	}
	payload := body
	if mediaType == "text/event-stream" {
		// SSE ends a line at CRLF, LF or a bare CR.
		normalized := strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\r", "\n")
		if !strings.HasSuffix(normalized, "\n\n") || strings.Contains(strings.TrimSuffix(normalized, "\n\n"), "\n\n") {
			return "", fmt.Errorf("SSE reply is not exactly one terminated event: %q", body)
		}
		var data []string
		for _, line := range strings.Split(strings.TrimSuffix(normalized, "\n\n"), "\n") {
			if strings.HasPrefix(line, ":") {
				continue
			}
			field, value, _ := strings.Cut(line, ":")
			value = strings.TrimPrefix(value, " ")
			switch field {
			case "data":
				data = append(data, value)
			case "event", "id", "retry":
			default:
				return "", fmt.Errorf("SSE reply has an unexpected line %q: %q", line, body)
			}
		}
		if len(data) == 0 {
			return "", fmt.Errorf("SSE reply has no data: %q", body)
		}
		payload = strings.Join(data, "\n")
	}
	return payload, nil
}

type dialogsRPCReply struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *int            `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	} `json:"error"`
}

// decodeDialogsRPC decodes exactly one JSON-RPC 2.0 document for id.
func decodeDialogsRPC(payload, body string, id int) (dialogsRPCReply, error) {
	var reply dialogsRPCReply
	dec := json.NewDecoder(strings.NewReader(payload))
	if err := dec.Decode(&reply); err != nil {
		return reply, fmt.Errorf("reply is not complete JSON: %v: %q", err, body)
	}
	if _, err := dec.Token(); err != io.EOF {
		return reply, fmt.Errorf("reply has trailing data: %q", body)
	}
	if reply.JSONRPC != "2.0" || reply.ID == nil || *reply.ID != id {
		return reply, fmt.Errorf("reply is not JSON-RPC 2.0 for id %d: %q", id, body)
	}
	if err := dialogsNoDuplicateKeys(payload); err != nil {
		return reply, fmt.Errorf("reply: %v: %q", err, body)
	}
	// Exactly jsonrpc, id and one of result or error, none of them null.
	var members map[string]json.RawMessage
	if err := json.Unmarshal([]byte(payload), &members); err != nil {
		return reply, fmt.Errorf("reply is not a JSON object: %q", body)
	}
	_, hasResult := members["result"]
	_, hasError := members["error"]
	if len(members) != 3 || hasResult == hasError {
		return reply, fmt.Errorf("reply must hold jsonrpc, id and exactly one of result or error: %q", body)
	}
	for k, v := range members {
		if string(v) == "null" {
			return reply, fmt.Errorf("reply member %q is null: %q", k, body)
		}
	}
	return reply, nil
}

// dialogsReply is parseDialogsReply that fails the test on an error.
func dialogsReply(t *testing.T, contentType, body string, id int) json.RawMessage {
	t.Helper()
	result, err := parseDialogsReply(contentType, body, id)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// dialogsToolResult decodes a complete tools/call reply for id. canonical
// is the whole result re-encoded with sorted keys, for exact comparison.
func dialogsToolResult(t *testing.T, contentType, body string, id int) (isError bool, text, canonical string) {
	t.Helper()
	raw := dialogsReply(t, contentType, body, id)
	var result struct {
		IsError *bool `json:"isError"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(raw, &result); err != nil || len(result.Content) == 0 {
		t.Fatalf("tools/call result without content (%v): %q", err, body)
	}
	for _, c := range result.Content {
		text += c.Text
	}
	return result.IsError != nil && *result.IsError, text, dialogsCanonical(t, raw)
}

// dialogsCanonical re-encodes JSON with sorted keys.
func dialogsCanonical(t *testing.T, raw []byte) string {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("canonical: %v", err)
	}
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("canonical: %v", err)
	}
	return string(out)
}

// dialogsRefusalResult is the canonical tool result of a refusal: one text
// block, isError, and nothing else.
func dialogsRefusalResult(t *testing.T, text string) string {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}, "isError": true})
	return dialogsCanonical(t, raw)
}

// dialogsNoDuplicateKeys fails on an object that names a member twice,
// at any depth: encoding/json would silently keep the last one.
func dialogsNoDuplicateKeys(payload string) error {
	dec := json.NewDecoder(strings.NewReader(payload))
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return err
				}
				// Case-folded: encoding/json matches struct fields without
				// regard to case, so "Message" would overwrite "message".
				// Keys must be ASCII: encoding/json also folds Unicode
				// look-alikes such as U+017F onto ASCII field names.
				key, _ := k.(string)
				for i := 0; i < len(key); i++ {
					if key[i] >= 0x80 {
						return fmt.Errorf("member name %q is not ASCII", key)
					}
				}
				key = strings.ToLower(key)
				if seen[key] {
					return fmt.Errorf("member %q appears twice", key)
				}
				seen[key] = true
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		case json.Delim('['):
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		}
		return nil
	}
	return walk()
}

// The voice integration's whole path: initialize, tools/list, and
// mctl_get_service_status for its own tenant, through the real auth
// middleware, the API gate, the MCP filter and middleware, and the loopback
// REST read. Everything else is refused, server-side.
func TestDialogsStatus_EndToEndThroughMCP(t *testing.T) {
	backend, _ := dialogsStatusBackend(t)

	status, contentType, body := dialogsMCPFull(t, backend.URL, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{"protocolVersion": "2025-03-26", "capabilities": map[string]any{},
			"clientInfo": map[string]any{"name": "dialogs", "version": "0"}},
	})
	if status != http.StatusOK {
		t.Fatalf("initialize: %d %s", status, body)
	}
	var initialized struct {
		ServerInfo *struct {
			Name string `json:"name"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(dialogsReply(t, contentType, body, 1), &initialized); err != nil || initialized.ServerInfo == nil {
		t.Fatalf("initialize result without serverInfo (%v): %q", err, body)
	}
	if status, body := dialogsMCP(t, backend.URL, map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); status >= 300 {
		t.Fatalf("notifications/initialized: %d %s", status, body)
	}

	status, contentType, body = dialogsMCPFull(t, backend.URL, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	if status != http.StatusOK {
		t.Fatalf("tools/list: HTTP %d %s", status, body)
	}
	var list struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
		NextCursor json.RawMessage `json:"nextCursor"`
	}
	if err := json.Unmarshal(dialogsReply(t, contentType, body, 2), &list); err != nil {
		t.Fatalf("tools/list result: %v: %q", err, body)
	}
	if list.NextCursor != nil {
		t.Fatalf("tools/list is paged; the first page alone proves nothing: %q", body)
	}
	var names []string
	for _, tool := range list.Tools {
		names = append(names, tool.Name)
	}
	if len(names) != 1 || names[0] != auth.DialogsStatusTool {
		t.Fatalf("tools/list = %v, want only %s", names, auth.DialogsStatusTool)
	}

	t.Run("allowed: own tenant", func(t *testing.T) {
		isError, text, _, body := dialogsCallResult(t, backend.URL, auth.DialogsStatusTool, map[string]any{"team": "labs", "service": "web"})
		if isError || !strings.Contains(text, "labs-rev") || !strings.Contains(text, "Healthy") {
			t.Fatalf("allowed call: %s", body)
		}
	})
	t.Run("refused: another tenant", func(t *testing.T) {
		_, _, canonical, body := dialogsCallResult(t, backend.URL, auth.DialogsStatusTool, map[string]any{"team": "other", "service": "web"})
		// Exactly the middleware's refusal, nothing else in the result.
		if canonical != dialogsRefusalResult(t, mctlmcp.DialogsStatusCodeDenied+": the team is not one the dialogs-status principal may read") {
			t.Fatalf("other tenant: %s", body)
		}
	})
	t.Run("refused: another tenant through a qualified service name", func(t *testing.T) {
		// A complete tool error, not merely a body without other-rev: an
		// empty or cut-off answer must not pass.
		_, _, canonical, body := dialogsCallResult(t, backend.URL, auth.DialogsStatusTool, map[string]any{"team": "labs", "service": "../../status/other/web"})
		// The middleware refuses a service that is not a service name,
		// without echoing it.
		want := mctlmcp.DialogsStatusCodeDenied + ": the service is not a service name"
		if canonical != dialogsRefusalResult(t, want) {
			t.Fatalf("path tricks: want a tool error without another tenant's data, got %s", body)
		}
	})
	for _, c := range []struct {
		tool string
		args map[string]any
	}{
		{"mctl_list_services", map[string]any{"team": "labs"}},
		{"mctl_get_service_logs", map[string]any{"team": "labs", "service": "web"}},
		{"mctl_whoami", map[string]any{}},
		{"mctl_deploy_service", map[string]any{"team_name": "labs", "component_name": "web", "action": "deploy"}},
		{"mctl_scale_service", map[string]any{"team": "labs", "service": "web", "replicas": 0}},
	} {
		t.Run("refused: "+c.tool, func(t *testing.T) {
			reply, body := dialogsCall(t, backend.URL, c.tool, c.args)
			// Hidden by the filter, so mcp-go answers "not found" as a
			// JSON-RPC error: the handler never runs.
			// Exactly mcp-go's "not found" error, nothing else in it.
			want := "tool '" + c.tool + "' not found: tool not found"
			if reply.Error == nil || len(reply.Result) != 0 || reply.Error.Code != -32602 || reply.Error.Message != want || reply.Error.Data != nil ||
				strings.Contains(body, "labs-rev") || strings.Contains(body, "other-rev") {
				t.Fatalf("%s was not refused: %s", c.tool, body)
			}
		})
	}
}

// The same token straight at REST: the status read of its own tenant, and
// nothing else. Refusals are audited.
func TestDialogsStatus_RESTIsConfined(t *testing.T) {
	backend, log := dialogsStatusBackend(t)
	do := func(method, path string) (int, string) {
		req, _ := http.NewRequest(method, backend.URL+path, strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer "+dialogsE2EToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := dialogsHTTPClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		return resp.StatusCode, string(b)
	}
	if code, body := do(http.MethodGet, "/api/v1/status/labs/web"); code != http.StatusOK || !json.Valid([]byte(body)) || !strings.Contains(body, "labs-rev") {
		t.Fatalf("own tenant status: want complete JSON with the labs revision, got %d %s", code, body)
	}
	refused := []struct{ method, path string }{
		{http.MethodGet, "/api/v1/status/other/web"},
		{http.MethodGet, "/api/v1/status/admins/web"},
		{http.MethodGet, "/api/v1/status/labs/web/extra"},
		{http.MethodGet, "/api/v1/status/lab%73/web"},
		{http.MethodGet, "/api/v1/status/labs"},
		{http.MethodPost, "/api/v1/status/labs/web"},
		{http.MethodGet, "/api/v1/whoami"},
		{http.MethodGet, "/api/v1/services"},
		{http.MethodGet, "/api/v1/services?team=labs"},
		{http.MethodGet, "/api/v1/tenants"},
		{http.MethodGet, "/api/v1/logs/labs/web"},
		{http.MethodGet, "/api/v1/incidents"},
		{http.MethodPost, "/api/v1/incidents"},
		{http.MethodPost, "/api/v1/operations/deploy/execute"},
		{http.MethodPost, "/api/v1/usage/records"},
		// A client that put its secret in the path: refused, and the
		// secret is not recorded (checked on the audit rows below).
		{http.MethodGet, "/api/v1/logs/" + dialogsE2EToken},
	}
	wantRefusal := `{"code":"dialogs_status_route_not_allowed","error":"the dialogs-status principal may only call the MCP endpoint and read the status of its own tenants' services"}`
	for _, c := range refused {
		code, body := do(c.method, c.path)
		// The exact bytes of the refusal: nothing more can ride along.
		if code != http.StatusForbidden || strings.TrimSuffix(body, "\n") != wantRefusal {
			t.Errorf("%s %s: %d %s, want 403 dialogs_status_route_not_allowed", c.method, c.path, code, body)
		}
	}
	// A method /mcp is not routed for never reaches a gate at all.
	if code, body := do(http.MethodPut, "/mcp"); code < 400 {
		t.Errorf("PUT /mcp: %d %s", code, body)
	}
	denied := 0
	for _, e := range log.List(1000) {
		if e.Operation == "dialogs_status.denied" && e.Status == "denied" && e.UserID == auth.DialogsStatusUserID {
			denied++
			if strings.Contains(fmt.Sprint(e.Parameters), dialogsE2EToken) || strings.Contains(e.Message, dialogsE2EToken) {
				t.Fatalf("audit row carries the token: %+v", e)
			}
		}
	}
	if denied != len(refused) {
		t.Errorf("denied audit rows = %d, want %d", denied, len(refused))
	}
}

// The reply parser refuses every incomplete or malformed reply, so a test
// built on it cannot pass on a partial answer.
func TestParseDialogsReply(t *testing.T) {
	const sse = "text/event-stream"
	const ok = `{"jsonrpc":"2.0","id":3,"result":{"isError":true,"content":[{"type":"text","text":"x"}]}}`
	good := []struct{ ct, body string }{
		{"application/json", ok},
		{sse, "event: message\ndata: " + ok + "\n\n"},
		{sse, "data:" + ok + "\r\n\r\n"},
		{sse, ": comment\nid: 1\ndata: " + ok + "\n\n"},
	}
	for _, c := range good {
		if _, err := parseDialogsReply(c.ct, c.body, 3); err != nil {
			t.Errorf("parse(%q) = %v, want ok", c.body, err)
		}
	}
	bad := map[string]struct{ ct, body string }{
		"empty":             {"application/json", ""},
		"cut JSON":          {"application/json", ok[:len(ok)-5]},
		"trailing data":     {"application/json", ok + ok},
		"wrong id":          {"application/json", strings.Replace(ok, `"id":3`, `"id":4`, 1)},
		"no result":         {"application/json", `{"jsonrpc":"2.0","id":3}`},
		"null result":       {"application/json", `{"jsonrpc":"2.0","id":3,"result":null}`},
		"not 2.0":           {"application/json", strings.Replace(ok, `"2.0"`, `"1.0"`, 1)},
		"SSE unterminated":  {sse, "data: " + ok + "\n"},
		"SSE two events":    {sse, "data: " + ok + "\n\ndata: " + ok + "\n\n"},
		"SSE leading space": {sse, " data: " + ok + "\n\n"},
		"SSE no data":       {sse, "event: message\n\n"},
		"SSE cut JSON":      {sse, "data: " + ok[:20] + "\n\n"},
		"SSE unknown field": {sse, "data: " + ok + "\nfoo: bar\n\n"},
	}
	for name, c := range bad {
		if _, err := parseDialogsReply(c.ct, c.body, 3); err == nil {
			t.Errorf("%s: parse(%q) accepted", name, c.body)
		}
	}
}
