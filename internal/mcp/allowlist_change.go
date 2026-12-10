package mcp

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	mcplib "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// mctl_propose_allowlist_change: one tool, two calls, the same shape as
// mctl_propose_release_window. The tool never decides. The owner decides on
// a page, and the second call only spends that decision once gitops main
// carries the allowlist the owner approved.
func (s *Server) toolProposeAllowlistChange() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_propose_allowlist_change",
		mcplib.WithTitleAnnotation("Propose Portal Allowlist Change"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Admin-only. Ask to enable or disable tools on the Cloudflare MCP portal allowlist (docs/portal-allowlist.json) in two calls.

Call 1 (enable, disable, reason): edits the current allowlist, opens a pull request for docs/portal-allowlist.json in mctl-api, and requests a cloudflare-apply grant. Returns decide_url, pull_request_url and grant_id. This does not change the portal. Read-only tools may be enabled. Enabling a tool that is not recorded read-only is refused: that still needs a normal pull request that adds a mutatingOnPortal entry. Disabling a tool named in mutatingOnPortal is refused for the same reason. default_disabled stays true. The reason replaces the reason on each tool whose enabled flag moves and must say what that tool exposes or changes (at least 40 characters of tool-specific text, one line).

The owner opens decide_url, signs in fresh with a second factor, and sees the exact tools being enabled and disabled. Approving records the decision. It dispatches mctl-gitops cloudflare-apply.yml (ref main, root infrastructure/cloudflare/portal, allow_destroy false) only when the vendored file on gitops main hashes to the approved bytes, sources.json there names the mctl-api commit they came from, and baseline.json accepts every tool they enable. Until the vendor pull request has merged, the grant stays approved and nothing is dispatched. The apply job still waits for the cloudflare-apply environment reviewer. The dispatch returns no run id; the response links to the workflow's run list.

Call 2 (approval_id, nothing else): spends an approved grant once those three checks hold. A dispatch GitHub did not accept leaves the grant approved, so the call can be repeated. cloudflare_apply_not_vendored means the decision stands and gitops does not have the bytes yet; cloudflare_apply_provenance and cloudflare_apply_baseline mean it has them but sources.json or baseline.json does not agree. The grant stays approved in all three cases.

Root and allow_destroy are not arguments. They are pinned server-side.`),
		mcplib.WithString("approval_id", mcplib.Description("Call 2: the grant id (aar_...) the owner approved. Give only this; enable, disable and reason are then not accepted.")),
		mcplib.WithArray("enable", mcplib.Description("Call 1: tool names to enable. Read-only tools only."), mcplib.WithStringItems()),
		mcplib.WithArray("disable", mcplib.Description("Call 1: tool names to disable."), mcplib.WithStringItems()),
		mcplib.WithString("reason", mcplib.Description("Call 1: why the changed tools may be exposed, or why they come off. One line, at least 40 characters about those tools.")),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		if id := stringArg(req, "approval_id"); id != "" {
			for _, k := range []string{"enable", "disable", "reason"} {
				if v, ok := args[k]; ok && v != nil && v != "" {
					return mcplib.NewToolResultError("approval_id is the second call: give it alone, without " + k), nil
				}
			}
			out, err := s.deployPlanRequest(ctx, http.MethodPost, "/api/v1/release/grants/"+url.PathEscape(id)+"/execute", map[string]any{})
			if err != nil {
				return mcplib.NewToolResultError(fmt.Sprintf("Failed to dispatch cloudflare-apply grant: %v", err)), nil
			}
			return mcplib.NewToolResultText(string(out)), nil
		}
		body := map[string]any{
			"kind":    "cloudflare-apply",
			"enable":  args["enable"],
			"disable": args["disable"],
			"reason":  stringArg(req, "reason"),
		}
		out, err := s.deployPlanRequest(ctx, http.MethodPost, "/api/v1/release/grants", body)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to propose allowlist change: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(out)), nil
	}
	return tool, handler
}

// ReadOnlyToolNames is the set of tools this server records as read-only.
// The allowlist grant uses it to refuse enabling anything else.
func ReadOnlyToolNames() map[string]struct{} {
	tools := NewServer("http://127.0.0.1", "").NewMCPServer().ListTools()
	out := make(map[string]struct{}, len(tools))
	for name, st := range tools {
		if st.Tool.Annotations.ReadOnlyHint != nil && *st.Tool.Annotations.ReadOnlyHint {
			out[name] = struct{}{}
		}
	}
	return out
}

// VouchedMutatingTools is the set named in mutatingOnPortal. Disabling one
// of them through the allowlist grant would fail the build until that Go
// entry is removed, which this flow does not do.
func VouchedMutatingTools() map[string]struct{} {
	out := make(map[string]struct{}, len(mutatingOnPortal))
	for name := range mutatingOnPortal {
		out[name] = struct{}{}
	}
	return out
}
