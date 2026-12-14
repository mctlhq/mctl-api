package api_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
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

// dialogsMCPExact posts msg to /mcp with the dialogs-status token and fails
// unless the status, the Content-Type and the body are exactly the ones
// given, byte for byte. Every response here is deterministic (fakes behind
// the real router), so nothing is parsed: no extra member, field, frame or
// trailing byte can pass.
func dialogsMCPExact(t *testing.T, base string, msg map[string]any, wantStatus int, wantContentType, wantBody string) {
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
	if resp.StatusCode != wantStatus || resp.Header.Get("Content-Type") != wantContentType || string(body) != wantBody {
		t.Fatalf("%v:\n got %d %q %q\nwant %d %q %q", msg["method"], resp.StatusCode, resp.Header.Get("Content-Type"), body,
			wantStatus, wantContentType, wantBody)
	}
}

// dialogsToolCall is a tools/call request with id 3.
func dialogsToolCall(tool string, args map[string]any) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args}}
}

// dialogsRefusal is the exact reply to a tools/call the middleware refuses.
func dialogsRefusal(text string) string {
	return `{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"` + text + `"}],"isError":true}}` + "\n"
}

// dialogsLabsStatus is the exact status document of labs/web from the fakes.
const dialogsLabsStatus = `{"argocd":{"name":"labs-web","health":"Healthy","syncStatus":"Synced","revision":"labs-rev","updatedAt":"0001-01-01T00:00:00Z","namespace":"","project":"apps","destNamespace":"labs"},"service":{"team":"labs","name":"web","componentType":"base-service","hasDatabase":false}}`

// The voice integration's whole path: initialize, tools/list, and
// mctl_get_service_status for its own tenant, through the real auth
// middleware, the API gate, the MCP filter and middleware, and the loopback
// REST read. Everything else is refused, server-side. Each reply is compared
// with its exact expected bytes.
func TestDialogsStatus_EndToEndThroughMCP(t *testing.T) {
	backend, _ := dialogsStatusBackend(t)
	const js = "application/json"

	dialogsMCPExact(t, backend.URL, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{"protocolVersion": "2025-03-26", "capabilities": map[string]any{},
			"clientInfo": map[string]any{"name": "dialogs", "version": "0"}},
	}, http.StatusOK, js,
		`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{"prompts":{"listChanged":true},"resources":{},"tools":{"listChanged":true}},"serverInfo":{"name":"mctl","version":"0.1.0"}}}`+"\n")
	// A notification is accepted with an empty body: no JSON-RPC error.
	dialogsMCPExact(t, backend.URL, map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}, http.StatusAccepted, "", "")
	// Exactly one tool, unpaged.
	dialogsMCPExact(t, backend.URL, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, http.StatusOK, js,
		`{"jsonrpc":"2.0","id":2,"result":{"tools":[{"annotations":{"title":"Get Service Status","readOnlyHint":true,"destructiveHint":false,"idempotentHint":false,"openWorldHint":true},"description":"Get detailed status of a service including ArgoCD sync state, health status, and service configuration. Use this to check if a service is healthy and up-to-date.","inputSchema":{"properties":{"service":{"description":"Service name","type":"string"},"team":{"description":"Team name that owns the service","type":"string"}},"required":["team","service"],"type":"object"},"name":"`+auth.DialogsStatusTool+`"}]}}`+"\n")

	t.Run("allowed: own tenant", func(t *testing.T) {
		text, _ := json.Marshal(dialogsLabsStatus + "\n")
		dialogsMCPExact(t, backend.URL, dialogsToolCall(auth.DialogsStatusTool, map[string]any{"team": "labs", "service": "web"}), http.StatusOK, js,
			`{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":`+string(text)+`}]}}`+"\n")
	})
	t.Run("refused: another tenant", func(t *testing.T) {
		dialogsMCPExact(t, backend.URL, dialogsToolCall(auth.DialogsStatusTool, map[string]any{"team": "other", "service": "web"}), http.StatusOK, js,
			dialogsRefusal(mctlmcp.DialogsStatusCodeDenied+": the team is not one the dialogs-status principal may read"))
	})
	t.Run("refused: another tenant through a qualified service name", func(t *testing.T) {
		// Refused without echoing the service.
		dialogsMCPExact(t, backend.URL, dialogsToolCall(auth.DialogsStatusTool, map[string]any{"team": "labs", "service": "../../status/other/web"}), http.StatusOK, js,
			dialogsRefusal(mctlmcp.DialogsStatusCodeDenied+": the service is not a service name"))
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
			// Hidden by the filter, so mcp-go answers exactly its "not
			// found" JSON-RPC error: the handler never runs.
			dialogsMCPExact(t, backend.URL, dialogsToolCall(c.tool, c.args), http.StatusOK, js,
				`{"jsonrpc":"2.0","id":3,"error":{"code":-32602,"message":"tool '`+c.tool+`' not found: tool not found"}}`+"\n")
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
	if code, body := do(http.MethodGet, "/api/v1/status/labs/web"); code != http.StatusOK || body != dialogsLabsStatus+"\n" {
		t.Fatalf("own tenant status: want exactly the labs status document, got %d %q", code, body)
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
		if code != http.StatusForbidden || body != wantRefusal+"\n" {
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
