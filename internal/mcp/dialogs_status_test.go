package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	mcplib "github.com/mark3labs/mcp-go/mcp"

	"github.com/mctlhq/mctl-api/internal/auth"
)

// The middleware alone, without the filter in front of it: a dialogs-status
// call is admitted only for mctl_get_service_status with a team it is bound
// to, and every other caller passes through untouched.
func TestDialogsStatusMiddleware(t *testing.T) {
	// A configured token that is also a DNS label.
	t.Setenv("MCTL_DIALOGS_STATUS_TOKEN", "secret-bearer-value-0123456789abcdef")
	dialogs := auth.WithUser(context.Background(), auth.NewDialogsStatusUser([]string{"labs"}))
	member := auth.WithUser(context.Background(), auth.NewGitHubUser("dan", []string{"other"}))
	cases := []struct {
		name string
		ctx  context.Context
		tool string
		args map[string]any
		want bool
	}{
		{"own tenant", dialogs, "mctl_get_service_status", map[string]any{"team": "labs", "service": "web"}, true},
		{"other tenant", dialogs, "mctl_get_service_status", map[string]any{"team": "other", "service": "web"}, false},
		{"no team", dialogs, "mctl_get_service_status", map[string]any{"service": "web"}, false},
		{"empty team", dialogs, "mctl_get_service_status", map[string]any{"team": "", "service": "web"}, false},
		{"service path trick", dialogs, "mctl_get_service_status", map[string]any{"team": "labs", "service": "../../status/other/web"}, false},
		{"no service", dialogs, "mctl_get_service_status", map[string]any{"team": "labs"}, false},
		{"secret as service", dialogs, "mctl_get_service_status", map[string]any{"team": "labs", "service": "secret-bearer-value-0123456789abcdef!"}, false},
		{"token shaped like a service name", dialogs, "mctl_get_service_status", map[string]any{"team": "labs", "service": "secret-bearer-value-0123456789abcdef"}, false},
		{"secret as team", dialogs, "mctl_get_service_status", map[string]any{"team": "secret-bearer-value-0123456789abcdef", "service": "web"}, false},
		{"team not a string", dialogs, "mctl_get_service_status", map[string]any{"team": []any{"labs"}, "service": "web"}, false},
		{"another read tool", dialogs, "mctl_list_services", map[string]any{"team": "labs"}, false},
		{"logs", dialogs, "mctl_get_service_logs", map[string]any{"team": "labs", "service": "web"}, false},
		{"whoami", dialogs, "mctl_whoami", nil, false},
		{"a write tool", dialogs, "mctl_deploy_service", map[string]any{"team_name": "labs"}, false},
		{"rollback", dialogs, "mctl_rollback_service", map[string]any{"team": "labs", "service": "web"}, false},
		{"other caller, other tool", member, "mctl_list_services", map[string]any{"team": "other"}, true},
		{"other caller, any team", member, "mctl_get_service_status", map[string]any{"team": "other"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := mcplib.CallToolRequest{}
			req.Params.Name = c.tool
			req.Params.Arguments = c.args
			ran := false
			res, err := (&Server{}).dialogsStatusMiddleware(func(context.Context, mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
				ran = true
				return mcplib.NewToolResultText("ok"), nil
			})(c.ctx, req)
			if err != nil {
				t.Fatalf("middleware error: %v", err)
			}
			if ran != c.want {
				t.Fatalf("ran = %v, want %v (result %+v)", ran, c.want, res)
			}
			if !c.want && (!res.IsError || !strings.Contains(res.Content[0].(mcplib.TextContent).Text, DialogsStatusCodeDenied)) {
				t.Fatalf("refusal = %+v, want %s", res, DialogsStatusCodeDenied)
			}
			if !c.want && strings.Contains(res.Content[0].(mcplib.TextContent).Text, "secret-bearer-value") {
				t.Fatalf("refusal echoes the team argument: %+v", res)
			}
		})
	}
}

// Through the real server: tools/list shows the dialogs-status principal one
// tool, a hidden tool is not callable, the allowed call reaches the status
// route of its own tenant, and a call for another tenant never leaves the
// MCP layer. Everyone else's list is unchanged.
func TestDialogsStatusThroughTheMCPServer(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"argocd":{"health":"Healthy"}}`))
	}))
	defer upstream.Close()
	s := NewServer(upstream.URL, "")
	dialogs := auth.WithToken(auth.WithUser(context.Background(), auth.NewDialogsStatusUser([]string{"labs"})), "tok")

	handle := func(ctx context.Context, msg string) string {
		b, _ := json.Marshal(s.NewMCPServer().HandleMessage(ctx, json.RawMessage(msg)))
		return string(b)
	}

	list := handle(dialogs, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
	if strings.Count(list, `"name":"mctl_`) != 1 || !strings.Contains(list, `"name":"mctl_get_service_status"`) {
		t.Fatalf("tools/list for dialogs-status: %.400s", list)
	}
	if names := listToolNames(t, s, auth.WithUser(context.Background(), auth.NewGitHubUser("dan", []string{"labs"}))); !names["mctl_list_services"] || !names["mctl_deploy_service"] {
		t.Fatal("another caller's tools/list lost tools")
	}

	ok := handle(dialogs, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"mctl_get_service_status","arguments":{"team":"labs","service":"web"}}}`)
	if strings.Contains(ok, `"isError":true`) || !strings.Contains(ok, "Healthy") {
		t.Fatalf("allowed call: %.400s", ok)
	}
	other := handle(dialogs, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"mctl_get_service_status","arguments":{"team":"other","service":"web"}}}`)
	if !strings.Contains(other, `"isError":true`) || !strings.Contains(other, DialogsStatusCodeDenied) {
		t.Fatalf("other tenant: %.400s", other)
	}
	for _, tool := range []string{"mctl_list_services", "mctl_deploy_service", "mctl_whoami"} {
		got := handle(dialogs, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"`+tool+`","arguments":{"team":"labs"}}}`)
		if !strings.Contains(got, `"error"`) || !strings.Contains(got, "not found") {
			t.Fatalf("%s: %.400s", tool, got)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(paths) != 1 || paths[0] != "GET /api/v1/status/labs/web" {
		t.Fatalf("upstream calls = %v, want exactly the own-tenant status read", paths)
	}
}
