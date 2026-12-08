// Copyright 2025 MCTL Authors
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

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mcplib "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/domains"
	"github.com/mctlhq/mctl-api/internal/operations"
	"github.com/mctlhq/mctl-api/internal/temporalclient"
)

// Server is the MCP server that exposes platform operations as AI tools.
type Server struct {
	apiURL     string // upstream base for REST calls; loopback in-process, by design
	publicURL  string // caller-facing base URL shown to users; never loopback
	apiToken   string
	httpClient *http.Client
	// connectExtraTools is a test hook: tools the isolated Connect registry
	// registers besides its production set (none in M1b). Never set in
	// production.
	connectExtraTools func() []server.ServerTool
	// connectTimeout is the deadline of one Connect loopback call.
	connectTimeout time.Duration
	// The Connect feature switches. connectBuilt records that a Connect
	// registry was built, after which they can no longer change.
	connectMu        sync.Mutex
	connectBuilt     bool
	connectSnapshots bool
	connectInbox     bool
	mcpServer        *server.MCPServer

	// ownerChecker answers the tools/list filter for owner-only tools. Unset
	// (stdio) means no filtering; see ownerOnlyToolFilter.
	ownerChecker atomic.Pointer[TenantOwnerChecker]

	// receiptGate requires an action approval receipt on governed tool calls
	// from mctl-agent (mctl-api#723). Unset (stdio, or mode off) means no
	// gate; see agentReceiptMiddleware.
	receiptGate atomic.Pointer[agentReceiptGate]

	// scopedAuditor records every call made under an audited agent scope
	// (support, mctl-api#813). Unset means such calls are refused.
	scopedAuditor atomic.Pointer[scopedAuditorHolder]
	// supportMinter and supportAuditor mint and record the support-audience
	// token the support tools send; without both they fail closed.
	supportMinter  atomic.Pointer[SupportTokenMinter]
	supportAuditor atomic.Pointer[SupportTokenAuditor]
	// auditParents maps the id of an open audited tool call to the agent run
	// that made it, so its loopback REST calls fold into its one row.
	auditParents sync.Map

	// registeredTools is the tool count snapshotted at the end of
	// NewMCPServer. ownerOnlyToolFilter uses it to tell a tools/call (one
	// tool) from a tools/list without reading the live registry back through
	// mcpServer on every request. Zero until the snapshot is taken.
	registeredTools atomic.Int64

	// support configures the tenant support agent tools (mctl-api#814).
	// Unset means both tools answer "not configured".
	support atomic.Pointer[SupportConfig]
}

// NewServer creates a new MCP server. publicURL defaults to the trimmed
// apiURL, which is correct for the standalone stdio binary (cmd/mcp/main.go),
// where apiURL already is the caller-facing address (e.g. https://api.mctl.ai).
// The in-process server embedded by cmd/api should use NewInProcessServer
// instead, since there apiURL is a loopback address with a different meaning.
func NewServer(apiURL, apiToken string) *Server {
	trimmed := strings.TrimRight(apiURL, "/")
	return &Server{
		apiURL:         trimmed,
		publicURL:      trimmed,
		apiToken:       apiToken,
		connectTimeout: ConnectCallTimeout,
		httpClient: &http.Client{
			Timeout:   30 * time.Second,
			Transport: tracingTransport{base: http.DefaultTransport},
		},
	}
}

// NewInProcessServer builds the Server that cmd/api embeds: REST calls go back
// over loopback (avoids hairpin routing and public egress issues), while
// user-facing text names the deployment's public base URL — the OAuth issuer
// the caller authenticated against (auth.OAuthServer.BaseURL / SELF_URL).
func NewInProcessServer(port, publicURL string) *Server {
	s := NewServer("http://localhost:"+port, "")
	s.publicURL = strings.TrimRight(publicURL, "/")
	return s
}

// urlHost extracts the host from raw, with the port and any IPv6 brackets
// stripped. It accepts both a full URL ("http://[::1]:8080/mcp") and the
// scheme-less authority forms a misconfigured SELF_URL can take
// ("localhost:8080", "127.0.0.1:8080", "[::1]:8080"): url.Parse reads the
// first of those as scheme "localhost" with opaque "8080" and rejects the
// second outright, so neither yields a host on its own. Re-parsing with a
// leading "//" forces the authority interpretation. Returns "" when no host
// can be recovered.
func urlHost(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		if h := u.Hostname(); h != "" {
			return h
		}
	}
	if u, err := url.Parse("//" + raw); err == nil {
		return u.Hostname()
	}
	return ""
}

// isLoopbackURL reports whether raw parses to a loopback host: "localhost"
// (case-insensitive) or any IP for which net.ParseIP(host).IsLoopback() is
// true (127.0.0.0/8, ::1, and IPv4-mapped forms such as ::ffff:127.0.0.1).
// Unparseable input is treated as non-loopback.
func isLoopbackURL(raw string) bool {
	host := urlHost(raw)
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

// displayURL returns the caller-facing base URL to show to users, or "" when
// no trustworthy public URL is configured (empty or loopback).
func (s *Server) displayURL() string {
	if s.publicURL == "" || isLoopbackURL(s.publicURL) {
		return ""
	}
	return s.publicURL
}

// loopbackFragmentPattern matches a loopback host, with an optional port,
// that can surface in a transport error's text independently of the upstream
// URL string itself: Go's dialer sometimes reports the resolved address (e.g.
// "dial tcp [::1]:8080: ...") even when the URL said "localhost", so a plain
// substring replace of the configured upstream URL is not always enough to
// fully redact a loopback failure.
var loopbackFragmentPattern = regexp.MustCompile(`(?i)(\[::1\]|127(?:\.\d{1,3}){3}|\blocalhost\b)(:\d+)?`)

// urlUserinfoPattern matches the "user:password@" part of a URL authority.
// Upstream and transport errors quote the full request URL, so credentials
// embedded in it would otherwise reach the MCP client.
var urlUserinfoPattern = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^\s/@"']+@`)

// internalHostPattern matches cluster-internal DNS names (*.svc,
// *.cluster.local, *.internal) and RFC 1918 addresses, each with an optional
// port.
var internalHostPattern = regexp.MustCompile(
	`(?i)(\b[a-z0-9-]+(\.[a-z0-9-]+)*\.(svc|cluster\.local|internal)\b|` +
		`\b(10(\.\d{1,3}){3}|192\.168(\.\d{1,3}){2}|172\.(1[6-9]|2\d|3[01])(\.\d{1,3}){2})\b)(:\d+)?`)

// redactErrorText strips from an error message rendered to a caller: the
// internal upstream base URL, loopback address fragments (e.g. from a dial
// error), credentials embedded in URLs and cluster-internal hosts. The full
// error is still available to operators via server-side slog logging.
func (s *Server) redactErrorText(msg string) string {
	// Userinfo first: "http://user:pw@api-host:9000/x" does not contain the
	// configured apiURL until the credentials are gone, so stripping them
	// afterwards would leave the bare API address in the message.
	msg = urlUserinfoPattern.ReplaceAllString(msg, "${1}")
	if s.apiURL != "" {
		msg = strings.ReplaceAll(msg, s.apiURL, "the mctl API")
	}
	msg = loopbackFragmentPattern.ReplaceAllString(msg, "the mctl API")
	return internalHostPattern.ReplaceAllString(msg, "an internal host")
}

// redactUpstream renders err for a caller with redactErrorText applied.
func (s *Server) redactUpstream(err error) string {
	if err == nil {
		return ""
	}
	return s.redactErrorText(err.Error())
}

// redactToolErrors is the one shared error path: every tool error result
// (IsError) and every handler error passes through it, so no handler has to
// remember to redact an upstream error it formats into its message (~85 sites
// format "Failed to ...: %v" with the raw upstream error). Successful results
// are untouched. Innermost middleware, so tracing sees the redacted text too.
func (s *Server) redactToolErrors(next server.ToolHandlerFunc) server.ToolHandlerFunc {
	return func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		res, err := next(ctx, req)
		if err != nil {
			if msg := s.redactErrorText(err.Error()); msg != err.Error() {
				err = errors.New(msg)
			}
		}
		if res == nil || !res.IsError {
			return res, err
		}
		content := make([]mcplib.Content, len(res.Content))
		for i, c := range res.Content {
			switch t := c.(type) {
			case mcplib.TextContent:
				t.Text = s.redactErrorText(t.Text)
				content[i] = t
			case *mcplib.TextContent:
				cp := *t
				cp.Text = s.redactErrorText(cp.Text)
				content[i] = &cp // keep the pointer type consumers may assert on
			default:
				content[i] = c
			}
		}
		out := *res
		out.Content = content
		return &out, err
	}
}

// NewStreamableHTTPHandler returns an HTTP handler that serves the MCP Streamable HTTP transport.
// Mount at /mcp in the authenticated route group (single endpoint, all methods).
// Streamable HTTP is the primary transport in the current MCP spec: single POST/GET endpoint,
// auth headers on every request, works cleanly with reverse proxies.
// The context function forwards the auth context (user + raw token) to tool handlers.
func (s *Server) NewStreamableHTTPHandler() http.Handler {
	return server.NewStreamableHTTPServer(
		s.NewMCPServer(),
		// Stateless: no Mcp-Session-Id is minted or required. Behind the
		// aggregate portal this server is one of several fan-in targets and
		// must not depend on a request returning to the process that answered
		// the previous one (mctlhq/mctl-api#276).
		server.WithStateLess(true),
		server.WithHTTPContextFunc(func(ctx context.Context, r *http.Request) context.Context {
			// Forward the request context (contains auth user + raw token set by middleware).
			return r.Context()
		}),
	)
}

// recoverToolPanic is a backstop: a panicking handler becomes a JSON-RPC error
// instead of aborting the HTTP request with a bare 500 (mctl-api#608). It logs
// the panic with its stack, because the returned error is the only other
// trace of it and carries none. Handlers must still validate their own
// arguments (req.RequireString): a recovered panic does not tell the caller
// which argument was wrong.
func recoverToolPanic(next server.ToolHandlerFunc) server.ToolHandlerFunc {
	return func(ctx context.Context, req mcplib.CallToolRequest) (res *mcplib.CallToolResult, err error) {
		defer func() {
			if r := recover(); r != nil {
				slog.Error("mcp tool handler panic", "tool", req.Params.Name, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
				// The value stays in the log: a panic message can interpolate
				// anything (a URL with a token, a struct dump), so the caller
				// gets only the tool name.
				res, err = nil, fmt.Errorf("panic recovered in %s tool handler", req.Params.Name)
			}
		}()
		return next(ctx, req)
	}
}

// NewMCPServer creates the mcp-go Server with all tool definitions.
func (s *Server) NewMCPServer() *server.MCPServer {
	hooks := &server.Hooks{}
	hooks.AddAfterListResources(hideRetiredStatsApps)

	srv := server.NewMCPServer(
		"mctl",
		"0.1.0",
		server.WithToolCapabilities(true),
		server.WithPromptCapabilities(true),
		// No subscribe: under the stateless transport there is no session to
		// deliver notifications/resources/updated to, so the capability would
		// be advertised and undeliverable.
		server.WithResourceCapabilities(false, false),
		server.WithHooks(hooks),
		// mcp-go applies the filter to tools/list and again to tools/call, so
		// a hidden tool is also not callable (it answers "not found").
		server.WithToolFilter(s.ownerOnlyToolFilter),
		// Reports a failed role lookup on tools/call explicitly.
		server.WithToolHandlerMiddleware(s.ownerOnlyCallMiddleware),
		// mcp-go wraps middlewares in registration order: the first one
		// registered is the outermost. The tracing span therefore covers
		// every call that passes the owner-only check, continuing the
		// _meta/HTTP trace context.
		server.WithToolHandlerMiddleware(s.tracingMiddleware),
		// Inside the span, so a refused governed call is traced. It also
		// removes the reserved receipt arguments from every call, gate on or
		// off, so no handler ever sees them.
		server.WithToolHandlerMiddleware(s.agentReceiptMiddleware),
		// A scoped agent run reaches only the tools its scope names
		// (mctlhq/mctl-agents#737); a refused call is still traced.
		server.WithToolHandlerMiddleware(s.agentScopeMiddleware),
		// Innermost, so a recovered panic flows back out through the tracing
		// middleware as an error and the span is marked failed.
		server.WithToolHandlerMiddleware(recoverToolPanic),
		// Registered last, so innermost: redacts every tool error result
		// before anything else sees it.
		server.WithToolHandlerMiddleware(s.redactToolErrors),
	)
	s.mcpServer = srv

	// Register Prompts & Resources.
	s.registerPrompts()
	s.registerResources()

	// Auth tools.
	srv.AddTool(s.toolWhoami())
	srv.AddTool(s.toolListSignupRequests())
	srv.AddTool(s.toolDecideSignupRequest())
	srv.AddTool(s.toolSignupCapacity())
	srv.AddTool(s.toolStatsDashboard())

	// Read tools (safe, always available).
	srv.AddTool(s.toolListTenants())
	srv.AddTool(s.toolGetTenant())
	srv.AddTool(s.toolListServices())
	srv.AddTool(s.toolGetServiceStatus())
	srv.AddTool(s.toolGetServiceConfig())
	srv.AddTool(s.toolDeployAnalyze())
	srv.AddTool(s.toolGetRepoBinding())
	srv.AddTool(s.toolDeployPlan())
	srv.AddTool(s.toolPromoteDeployment())
	srv.AddTool(s.toolRollbackDeployment())
	srv.AddTool(s.toolGetDeployPlan())
	srv.AddTool(s.toolGetDeployment())
	srv.AddTool(s.toolRequestDeployApproval())
	srv.AddTool(s.toolDeployApply())
	srv.AddTool(s.toolListWorkflows())
	srv.AddTool(s.toolGetWorkflowStatus())
	srv.AddTool(s.toolGetResourceUsage())
	srv.AddTool(s.toolGetServicePods())
	srv.AddTool(s.toolListNamespaceEvents())
	srv.AddTool(s.toolListRecentOperations())
	srv.AddTool(s.toolListOperations())
	srv.AddTool(s.toolGetOperation())
	srv.AddTool(s.toolListRepos())
	srv.AddTool(s.toolGrantRepoAccess())
	srv.AddTool(s.toolGetServiceLogs())
	srv.AddTool(s.toolGetWorkflowLogs())
	srv.AddTool(s.toolListPreviews())

	// Write tools (trigger workflows).
	srv.AddTool(s.toolScaleService())
	srv.AddTool(s.toolDeployService())
	srv.AddTool(s.toolListPlatformSkills())
	srv.AddTool(s.toolReadPlatformSkill())
	srv.AddTool(s.toolListTenantSkillBindings())
	srv.AddTool(s.toolEnableTenantSkill())
	srv.AddTool(s.toolDisableTenantSkill())
	srv.AddTool(s.toolPublishPlatformSkill())
	srv.AddTool(s.toolDeprecatePlatformSkill())
	srv.AddTool(s.toolCreateTenant())
	srv.AddTool(s.toolProvisionDatabase())
	srv.AddTool(s.toolRetireService())
	srv.AddTool(s.toolDeleteTenant())
	srv.AddTool(s.toolCancelCustomerDeletion())
	srv.AddTool(s.toolSyncRepos())
	srv.AddTool(s.toolRollbackService())
	srv.AddTool(s.toolRollbackRevision())
	srv.AddTool(s.toolCreatePreview())
	srv.AddTool(s.toolDeletePreview())
	srv.AddTool(s.toolAddCustomDomain())
	srv.AddTool(s.toolRemoveCustomDomain())
	srv.AddTool(s.toolListDomains())
	srv.AddTool(s.toolVerifyDomain())
	srv.AddTool(s.toolErpactListSites())
	srv.AddTool(s.toolErpactCreateSite())
	srv.AddTool(s.toolErpactSiteStatus())

	// Incident tools.
	srv.AddTool(s.toolListIncidents())
	srv.AddTool(s.toolGetIncident())
	srv.AddTool(s.toolIncidentSummary())
	srv.AddTool(s.toolAcknowledgeIncident())
	srv.AddTool(s.toolResolveIncident())

	// mctl-agents triggers (admin-only platform-scoped pipeline).
	srv.AddTool(s.toolTriggerAgentsRun())
	srv.AddTool(s.toolTriggerMentorOnly())
	srv.AddTool(s.toolTriggerSingleService())
	srv.AddTool(s.toolTriggerIncidentResponder())
	srv.AddTool(s.toolTriggerImplementer())
	srv.AddTool(s.toolTriggerShepherd())
	srv.AddTool(s.toolTriggerReconcile())
	srv.AddTool(s.toolTriggerApprove())
	srv.AddTool(s.toolTriggerIssue())
	srv.AddTool(s.toolApproveDevLoop())
	srv.AddTool(s.toolAbandonDevLoop())
	srv.AddTool(s.toolGetDevLoop())
	srv.AddTool(s.toolGetDevLoopApproval())
	srv.AddTool(s.toolGetLifecycleOwnership())
	srv.AddTool(s.toolInspectLifecycleConflict())
	srv.AddTool(s.toolRequestLifecycleReconcile())
	srv.AddTool(s.toolFenceLifecycleClaim())
	srv.AddTool(s.toolRequestLifecycleHandoff())
	srv.AddTool(s.toolRetryLifecycleHandoff())
	srv.AddTool(s.toolListRecentAgentRuns())

	// Roadmap read model (mctl-api#333).
	srv.AddTool(s.toolGetEpicStatus())
	srv.AddTool(s.toolGetReadyWorkItems())
	srv.AddTool(s.toolPlanEpicWave())
	srv.AddTool(s.toolStartEpicWave())

	// Canonical WorkItems: MCP as a second surface (mctl-api#341).
	srv.AddTool(s.toolGetWorkItem())
	srv.AddTool(s.toolListWorkItemExecutions())
	srv.AddTool(s.toolListWorkItemSnapshots())
	srv.AddTool(s.toolListWorkItemExecutionRequests())
	srv.AddTool(s.toolRequestWorkItemExecution())
	srv.AddTool(s.toolCreateWorkItem())
	srv.AddTool(s.toolAppendWorkItemIntent())
	srv.AddTool(s.toolListWorkItemIntents())

	// Tenant-scoped commerce reads (mctl-api#569).
	srv.AddTool(s.toolGetCommerceBudget())
	srv.AddTool(s.toolListCommerceInvocations())
	srv.AddTool(s.toolGetCommerceReceipt())

	// Tenant support agent over A2A (mctl-api#814).
	srv.AddTool(s.toolAskSupport())
	srv.AddTool(s.toolGetSupportTask())

	// Model-usage ledger reads (mctl-api#651, ADR-012).
	srv.AddTool(s.toolGetUsageSummary())
	srv.AddTool(s.toolSubmitReviewAssertion())
	srv.AddTool(s.toolGetReviewGate())

	// Cloudflare MCP portal (dispatch only — no Cloudflare credential here).
	srv.AddTool(s.toolTriggerPortalServerAuthApply())

	// Agent registry (mctl-agents AgentManifest versions/releases).
	srv.AddTool(s.toolCreateAgent())
	srv.AddTool(s.toolPublishAgentVersion())
	srv.AddTool(s.toolListAgentVersions())
	srv.AddTool(s.toolResolveAgent())
	srv.AddTool(s.toolListAgentAssets())
	srv.AddTool(s.toolGetSyncWindows())
	srv.AddTool(s.toolProposeReleaseWindow())
	srv.AddTool(s.toolProposeWindowRemoval())
	srv.AddTool(s.toolGetAgentPreflight())
	srv.AddTool(s.toolPromoteAgent())
	srv.AddTool(s.toolRollbackAgent())
	srv.AddTool(s.toolListAgentExecutions())

	// v1alpha2 agent-platform layer (ADR 007): immutable definition/profile
	// versions plus append-only ReleaseBinding revisions. See
	// docs/agent-platform-registry.md.
	srv.AddTool(s.toolPublishAgentDefinitionVersion())
	srv.AddTool(s.toolPublishAgentProfileVersion())
	srv.AddTool(s.toolSetAgentVersionLifecycle())
	srv.AddTool(s.toolBindAgentRelease())
	srv.AddTool(s.toolRollbackAgentBinding())
	srv.AddTool(s.toolListAgents())
	srv.AddTool(s.toolGetAgent())

	// Prompts (explicit skill invocation, e.g. /mctl:platform-skill in Claude Code).
	srv.AddPrompt(s.promptPlatformSkill())

	// Snapshot once, after the last AddTool: the filter reads only this.
	s.registeredTools.Store(int64(len(srv.ListTools())))

	return srv
}

// --- Auth Tools ---

func (s *Server) toolWhoami() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_whoami",
		mcplib.WithTitleAnnotation("Check Identity"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription(`Check your current authentication status on the mctl platform.

Returns your user ID, team memberships, admin status, accessible namespaces, and, for a tenant-bound agent token, its bound tenant. A tenant-bound token can act only on that tenant; pass it as team/tenant to other tools.
Authentication is handled automatically by the MCP connector's OAuth flow.
To switch accounts, disconnect and reconnect the mctl connector in your client settings.`),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		body, err := s.apiGet(ctx, "/api/v1/whoami")
		if err != nil {
			slog.Error("whoami upstream call failed", "error", err)
			return mcplib.NewToolResultError("Failed to get identity: " + s.redactUpstream(err)), nil
		}

		var identity struct {
			ID          string   `json:"id"`
			Groups      []string `json:"groups"`
			IsAdmin     bool     `json:"isAdmin"`
			Namespaces  []string `json:"namespaces"`
			BoundTenant string   `json:"boundTenant"`
		}
		if err := json.Unmarshal(body, &identity); err != nil {
			slog.Error("whoami response could not be decoded", "error", err)
			return mcplib.NewToolResultError("Failed to read identity: upstream whoami response could not be decoded"), nil
		}

		msg := fmt.Sprintf("User: %s\nAdmin: %v\nTeams: %v\nAccessible namespaces: %v",
			identity.ID, identity.IsAdmin, identity.Groups, identity.Namespaces)
		if identity.BoundTenant != "" {
			msg += "\nBound tenant: " + identity.BoundTenant
		}
		if u := s.displayURL(); u != "" {
			msg = "Authenticated to " + u + "\n\n" + msg
		}
		return mcplib.NewToolResultText(msg), nil
	}

	return tool, handler
}

// --- Read Tools ---

func (s *Server) toolListTenants() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_list_tenants",
		mcplib.WithTitleAnnotation("List Workspaces"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription("List all team workspaces on the platform with their resource quotas and member counts. Requires admin access."),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		body, err := s.apiGet(ctx, "/api/v1/tenants")
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to list tenants: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolListServices() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_list_services",
		mcplib.WithTitleAnnotation("List Services"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription(`List the services of a team: catalogue services and every ArgoCD application deployed into the team's namespace.

Each row has "managed":
- "catalogue": onboarded through mctl; deploy, rollback and scale apply.
- "external": deployed by the team's own ArgoCD project; read-only here.
- "platform": deployed by the platform into the team's namespace; read-only.

Rows carry sync status, health, the public hosts and the images in use. For a row whose "argoApp" equals "{team}-{name}", pass team and name to mctl_get_service_status and mctl_get_service_logs.

If "complete" is false, ArgoCD could not be read: only catalogue rows are listed and the result must not be reported as "no services". Optionally filter by team name.`),
		mcplib.WithString("team",
			mcplib.Description("Filter by team name (optional). If omitted, lists all services."),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		path := "/api/v1/services"
		if team, ok := args["team"].(string); ok && team != "" {
			path += "?team=" + url.QueryEscape(team)
		}
		body, err := s.apiGet(ctx, path)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to list services: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolGetServiceStatus() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_get_service_status",
		mcplib.WithTitleAnnotation("Get Service Status"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription("Get detailed status of a service including ArgoCD sync state, health status, and service configuration. Use this to check if a service is healthy and up-to-date."),
		mcplib.WithString("team",
			mcplib.Required(),
			mcplib.Description("Team name that owns the service"),
		),
		mcplib.WithString("service",
			mcplib.Required(),
			mcplib.Description("Service name"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		team, err := req.RequireString("team")
		if err != nil {
			return mcplib.NewToolResultError(err.Error()), nil
		}
		service, err := req.RequireString("service")
		if err != nil {
			return mcplib.NewToolResultError(err.Error()), nil
		}
		body, err := s.apiGet(ctx, fmt.Sprintf("/api/v1/status/%s/%s", url.PathEscape(team), url.PathEscape(service)))
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to get status for %s/%s: %v", team, service, err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolGetWorkflowStatus() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_get_workflow_status",
		mcplib.WithTitleAnnotation("Get Workflow Status"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription("Get status and logs of an Argo Workflow run. Use this after triggering an operation (deploy, create tenant, etc.) to check if it completed successfully. Also works for cron-driven runs (mctl-agents-issue-poll, -implement, -run, -shepherd, ...) that never appear in the audit log — admins get a live Kubernetes lookup as a fallback."),
		mcplib.WithString("workflow_name",
			mcplib.Required(),
			mcplib.Description("Workflow name (returned from operation calls like mctl_deploy_service)"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		name, err := req.RequireString("workflow_name")
		if err != nil {
			return mcplib.NewToolResultError(err.Error()), nil
		}
		body, err := s.apiGet(ctx, fmt.Sprintf("/api/v1/workflows/%s", url.PathEscape(name)))
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to get workflow %s: %v", name, err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolGetResourceUsage() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_get_resource_usage",
		mcplib.WithTitleAnnotation("Get Resource Usage"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription("Get resource quota usage for a team workspace: CPU, memory, pods used vs allocated. Use this to check if a team is running low on resources."),
		mcplib.WithString("team",
			mcplib.Required(),
			mcplib.Description("Team name"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		team, err := req.RequireString("team")
		if err != nil {
			return mcplib.NewToolResultError(err.Error()), nil
		}
		body, err := s.apiGet(ctx, fmt.Sprintf("/api/v1/resources/%s", url.PathEscape(team)))
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to get resource usage for %s: %v", team, err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolGetServicePods() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_get_service_pods",
		mcplib.WithTitleAnnotation("Get Service Pods"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription("Get the state of every pod of a service: phase, container states, last termination reason and exit code (for example OOMKilled), restart count, waiting reason (for example ImagePullBackOff) and resource requests and limits. No env or secret values are returned. A service unknown to the workspace is an error (404 service not found), never an empty list; an empty list is a known service with no pods. If existence cannot be checked the call fails (503) rather than answering empty."),
		mcplib.WithString("team",
			mcplib.Required(),
			mcplib.Description("Team name"),
		),
		mcplib.WithString("service",
			mcplib.Required(),
			mcplib.Description("Service name"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		team, err := req.RequireString("team")
		if err != nil {
			return mcplib.NewToolResultError(err.Error()), nil
		}
		service, err := req.RequireString("service")
		if err != nil {
			return mcplib.NewToolResultError(err.Error()), nil
		}
		body, err := s.apiGet(ctx, fmt.Sprintf("/api/v1/pods/%s/%s", url.PathEscape(team), url.PathEscape(service)))
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to get pods for %s/%s: %v", team, service, err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolListNamespaceEvents() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_list_namespace_events",
		mcplib.WithTitleAnnotation("List Namespace Events"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription("List recent Kubernetes events in a team namespace, newest first (max 200): quota-exceeded FailedCreate, FailedScheduling, back-off and image pull failures. No env or secret values are returned. The cluster retains events for a limited time (default 1h; the response states it as event_retention): the response carries observed_since (oldest instant whose absence of events is meaningful) and coverage_complete (false when since exceeds retention, so older absence is unknown). An unknown service filter is an error (404/503), never an empty list."),
		mcplib.WithString("team",
			mcplib.Required(),
			mcplib.Description("Team name"),
		),
		mcplib.WithString("since",
			mcplib.Description("Time window, 1m to 24h (default 1h)"),
		),
		mcplib.WithString("service",
			mcplib.Description("Only events about this service's workload"),
		),
		mcplib.WithString("type",
			mcplib.Description("Only events of this type: Warning or Normal"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		team, err := req.RequireString("team")
		if err != nil {
			return mcplib.NewToolResultError(err.Error()), nil
		}
		q := url.Values{}
		if v := req.GetString("since", ""); v != "" {
			q.Set("since", v)
		}
		if v := req.GetString("service", ""); v != "" {
			q.Set("app", v)
		}
		if v := req.GetString("type", ""); v != "" {
			q.Set("type", v)
		}
		path := fmt.Sprintf("/api/v1/events/%s", url.PathEscape(team))
		if len(q) > 0 {
			path += "?" + q.Encode()
		}
		body, err := s.apiGet(ctx, path)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to list events for %s: %v", team, err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

// --- Write Tools ---

func (s *Server) toolDeployService() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_deploy_service",
		mcplib.WithTitleAnnotation("Deploy Service"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Deploy a service to the platform.

Actions:
- "onboard": First-time deploy. Builds Docker image, creates Helm manifests, commits to GitOps repo.
- "deploy": Update an existing service to a new version. Rebuilds and updates image tag.
- "update-config": Change environment variables or secrets without rebuilding.

Pre-conditions (BEFORE calling onboard):
- Repo must contain a Dockerfile at <dockerfile_path>. If absent, see
  https://docs.mctl.ai/guides/scaffolding for canonical Node/Python/Go/static
  templates — copy verbatim, adjust EXPOSE port and entrypoint command.
- For auto-deploy on push to main, the repo should also contain
  .github/workflows/ci.yml with a "deploy" job that POSTs to
  https://api.mctl.ai/api/v1/operations/deploy-service/execute on push to main.
  The same scaffolding guide ships the canonical SemVer-bumping job snippet.
- That job authenticates with its own GitHub Actions OIDC token
  (permissions: id-token: write, audience https://api.mctl.ai); no secret is
  stored. It may only deploy a tag of the component onboarded with
  dockerfile_repo set to that same repository, sending a flat body with
  dockerfile_path too when the Dockerfile is not at the repo root.

Order of operations for a brand-new repo:
1. (One-time) mctl_grant_repo_access — install the GitHub App if mctl_list_repos doesn't see the repo.
2. (One-time) mctl_sync_repos — refresh the visible repo list.
3. mctl_deploy_service action=onboard with git_tag="0.1.0".
4. Future pushes to main auto-deploy via the ci.yml job.

The service domain is auto-generated as {team_name}-{component_name}.{platform_domain}.
Custom domains can be added after deployment using mctl_add_custom_domain.
For background workers, set component_type to 'worker-service' (no ingress).
If the worker has no HTTP health endpoint, also set skip_health_check=true —
otherwise the liveness/readiness probes will fail on a path that doesn't exist.
The post-deploy health gate still runs: it checks that Argo CD is Synced and
Healthy and that every pod runs the expected image digest, with no HTTP check
for a service without a public host.

Repository access for building:
- Use mctl_list_repos(team) to see available repos, and mctl_sync_repos(team) to discover new ones.
- Repos in the configured GitHub org are accessed automatically via the platform GitHub App.
- For repos outside the org (private), store a PAT in Vault first:
  Vault path: secret/data/teams/{team_name}/{component_name}/repo-pat → {"pat": "ghp_..."}
- Public repos work without any credentials.

Returns workflow_name. Poll mctl_get_workflow_status(workflow_name) to track progress.`),
		mcplib.WithString("action",
			mcplib.Required(),
			mcplib.Description("Operation type: onboard (first deploy), deploy (update version), update-config (change env)"),
			mcplib.Enum("onboard", "deploy", "update-config"),
		),
		mcplib.WithString("team_name",
			mcplib.Required(),
			mcplib.Description("Team (workspace) name, e.g. 'billing'"),
		),
		mcplib.WithString("component_name",
			mcplib.Required(),
			mcplib.Description("Service name, e.g. 'payment-api'"),
		),
		mcplib.WithString("component_type",
			mcplib.Description("Chart type: base-service (with HTTP/ingress) or worker-service (background). Default: base-service"),
			mcplib.Enum("base-service", "worker-service"),
		),
		mcplib.WithString("dockerfile_repo",
			mcplib.Description("GitHub repo containing Dockerfile, e.g. 'myorg/my-app'. Required for onboard/deploy."),
		),
		mcplib.WithString("git_tag",
			mcplib.Description("Git tag to build, e.g. 'v1.0.0'. Required for onboard/deploy."),
		),
		mcplib.WithString("port",
			mcplib.Description("Service port (default: 8080)"),
		),
		mcplib.WithString("dockerfile_path",
			mcplib.Description("Path to the Dockerfile within dockerfile_repo (default: 'Dockerfile'). Set this to build from a non-default Dockerfile, e.g. a dedicated runtime image for a worker-service."),
		),
		mcplib.WithString("image_tag",
			mcplib.Description("Explicit image tag override. Default: derived from git_tag."),
		),
		mcplib.WithString("env_vars",
			mcplib.Description("Plaintext environment variables, newline-separated KEY=value"),
		),
		mcplib.WithString("secret_env_vars",
			mcplib.Description("Secret environment variables, newline-separated KEY=value. Each key must be an environment variable name ([A-Za-z_][A-Za-z0-9_]*); values are single-line. Stored in Vault, never echoed back in logs or responses."),
		),
		mcplib.WithString("skip_health_check",
			mcplib.Description("Remove the liveness/readiness probes: 'true' or 'false' (default: false). Only set 'true' for a worker-service that has no HTTP health endpoint. It does NOT skip the post-deploy health gate, which checks the Argo CD sync and the running image digest for every service."),
			mcplib.Enum("true", "false"),
		),
		mcplib.WithString("health_check_path",
			mcplib.Description("Override the liveness/readiness probe HTTP path (default: chart default /healthz + /readyz). Leave empty to leave unchanged."),
		),
		mcplib.WithString("clear_env",
			mcplib.Description("Clear existing plaintext environment variables: 'true' or 'false' (default: false)"),
			mcplib.Enum("true", "false"),
		),
		mcplib.WithString("clear_secrets",
			mcplib.Description("Clear existing secret environment variables: 'true' or 'false' (default: false)"),
			mcplib.Enum("true", "false"),
		),
		mcplib.WithString("provision_database",
			mcplib.Description("Also provision a PostgreSQL database: 'true' or 'false' (default: false)"),
			mcplib.Enum("true", "false"),
		),
		mcplib.WithString("autoscaling_enabled",
			mcplib.Description("Enable HPA autoscaling: 'true' or 'false' (default: false)"),
			mcplib.Enum("true", "false"),
		),
		mcplib.WithString("min_replicas",
			mcplib.Description("Minimum replica count when autoscaling is enabled (default: 1)"),
		),
		mcplib.WithString("max_replicas",
			mcplib.Description("Maximum replica count when autoscaling is enabled (default: 5)"),
		),
		mcplib.WithString("cpu_threshold",
			mcplib.Description("CPU utilization % to trigger scale-up (default: 80)"),
		),
		mcplib.WithString("service_template",
			mcplib.Description("Service template preset. Any template name from service-templates/ in mctl-gitops. Unknown names fall back to 'default'."),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		params := extractStringParams(req.GetArguments())
		// Auto-generate domain: workflow computes {team}-{service}.{platform_domain}
		if _, hasHost := params["host"]; !hasHost {
			componentType := params["component_type"]
			if componentType == "" {
				componentType = "base-service"
			}
			if componentType == "worker-service" {
				params["host"] = "none"
			} else {
				params["host"] = "auto"
			}
		}
		// The registry's host pattern is lowercase with no root dot.
		if h := params["host"]; h != "" {
			params["host"] = normalizeDomain(h)
		}
		// When update-config explicitly passes empty env_vars/secret_env_vars,
		// use __CLEAR__ sentinel so the workflow clears existing values
		if params["action"] == "update-config" || params["action"] == "deploy" {
			if v, ok := req.GetArguments()["env_vars"]; ok {
				if s, _ := v.(string); s == "" {
					params["env_vars"] = operations.ClearSentinel
				}
			}
			if v, ok := req.GetArguments()["secret_env_vars"]; ok {
				if s, _ := v.(string); s == "" {
					params["secret_env_vars"] = operations.ClearSentinel
				}
			}
		}
		body, err := s.apiPost(ctx, "/api/v1/operations/deploy-service/execute", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to deploy service: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolCreateTenant() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_create_tenant",
		mcplib.WithTitleAnnotation("Create Workspace"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Create a new team workspace on the platform.

This provisions:
- Kubernetes namespace with resource quotas
- Network policies: intra-namespace traffic is allowed; outbound internet
  egress is ALLOWED unless allow_internet_egress is set to "false". The
  cluster network and node addresses stay unreachable either way. Argo
  Workflow pods get internet access regardless, so builds and deploys work
  in both modes — set "false" for a workspace whose pods must not reach
  external hosts.
- Vault secret scope for the team
- ArgoCD RBAC (team members can view/sync their apps)
- SSO access to Argo Workflows UI

The workspace name must be unique, DNS-safe (lowercase letters, numbers, hyphens).

Returns workflow_name. Poll mctl_get_workflow_status(workflow_name) to track progress.`),
		mcplib.WithString("tenant_name",
			mcplib.Required(),
			mcplib.Description("Workspace name (DNS-safe, 2-63 chars, e.g. 'billing', 'data-team')"),
		),
		mcplib.WithString("display_name",
			mcplib.Description("Human-readable team name (e.g. 'Billing Team')"),
		),
		mcplib.WithString("description",
			mcplib.Description("Team description"),
		),
		// Defaults below are quoted from the operations registry
		// (internal/operations/registry.go, create-tenant). Keep them in sync —
		// cpu_req/memory_req previously advertised "1" and "2Gi" here while the
		// registry applied 500m and 1280Mi.
		mcplib.WithString("workspace_profile", mcplib.Enum("standard", "starter"), mcplib.Description("Funded invited customers require starter: fixed 512Mi production + 256Mi preview requests, one production PVC up to 10Gi, no persistent preview disk. Standard is for administrator/pilot provisioning.")),
		mcplib.WithString("quota_cpu_req",
			mcplib.Description("CPU request quota (default: 500m)"),
		),
		mcplib.WithString("quota_memory_req",
			mcplib.Description("Memory request quota (default: 1280Mi)"),
		),
		mcplib.WithString("quota_cpu_lim", mcplib.Description("CPU limit quota for standard provisioning (default: 3; starter fixes this to 2)")),
		mcplib.WithString("quota_memory_lim", mcplib.Description("Memory limit quota for standard provisioning (default: 4Gi; starter fixes this to 1Gi)")),
		mcplib.WithString("quota_pods",
			mcplib.Description("Maximum pods (default: 10)"),
		),
		// String, not boolean: ValidateInput matches against the registry's
		// string enum, and the advertised contract is "true" or "false".
		// extractStringParams coerces a JSON boolean to the same text, so a
		// client that sends one still gets the value it asked for.
		mcplib.WithString("allow_internet_egress",
			mcplib.Enum("true", "false"),
			mcplib.Description(`Allow outbound internet egress from this workspace's pods: "true" or "false" (default: "true")`),
		),
		mcplib.WithString("contact_email",
			mcplib.Description("Team contact email"),
		),
		mcplib.WithString("confirm",
			mcplib.Description("Type \"yes\" to confirm — only after showing the user what will happen and receiving explicit agreement."),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		if r := requireConfirm(args, fmt.Sprintf("create workspace %q", args["tenant_name"])); r != nil {
			return r, nil
		}
		params := extractStringParams(args)
		params["confirm"] = "yes"
		body, err := s.apiPost(ctx, "/api/v1/operations/create-tenant/execute", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to create tenant: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolListPlatformSkills() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_list_platform_skills",
		mcplib.WithTitleAnnotation("List Platform Skills"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription("List platform-wide skills available to the current user after visibility, status, and tenant binding filters."),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		body, err := s.apiGet(ctx, "/api/v1/platform-skills")
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to list platform skills: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolReadPlatformSkill() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_read_platform_skill",
		mcplib.WithTitleAnnotation("Read Platform Skill"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription("Read a platform-wide skill from the GitOps catalog if the current user has access."),
		mcplib.WithString("skill_name", mcplib.Required(), mcplib.Description("Skill name")),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		name := stringArg(req, "skill_name")
		body, err := s.apiGet(ctx, "/api/v1/platform-skills/"+url.PathEscape(name))
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to read platform skill: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolListTenantSkillBindings() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_list_tenant_skill_bindings",
		mcplib.WithTitleAnnotation("List Tenant Skill Bindings"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription("List platform skill bindings for tenants. Admins see all bindings; tenant members see their own."),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		body, err := s.apiGet(ctx, "/api/v1/platform-skills/bindings/tenants")
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to list tenant skill bindings: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolEnableTenantSkill() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_enable_tenant_skill",
		mcplib.WithTitleAnnotation("Enable Tenant Skill"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(true),
		mcplib.WithDescription("Admin-only. Enable an active tenant-visible platform skill for a tenant through a GitOps workflow."),
		mcplib.WithString("tenant", mcplib.Required(), mcplib.Description("Tenant name")),
		mcplib.WithString("skill", mcplib.Required(), mcplib.Description("Skill name")),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		body, err := s.apiPost(ctx, "/api/v1/platform-skills/bindings/tenants/enable", map[string]string{
			"tenant": stringArg(req, "tenant"),
			"skill":  stringArg(req, "skill"),
		})
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to enable tenant skill: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolDisableTenantSkill() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_disable_tenant_skill",
		mcplib.WithTitleAnnotation("Disable Tenant Skill"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription("Admin-only. Disable a platform skill for a tenant through a GitOps workflow."),
		mcplib.WithString("tenant", mcplib.Required(), mcplib.Description("Tenant name")),
		mcplib.WithString("skill", mcplib.Required(), mcplib.Description("Skill name")),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		body, err := s.apiPost(ctx, "/api/v1/platform-skills/bindings/tenants/disable", map[string]string{
			"tenant": stringArg(req, "tenant"),
			"skill":  stringArg(req, "skill"),
		})
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to disable tenant skill: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolPublishPlatformSkill() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_publish_platform_skill",
		mcplib.WithTitleAnnotation("Publish Platform Skill"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(true),
		mcplib.WithDescription("Admin-only. Publish or update a platform-wide skill through a GitOps workflow."),
		mcplib.WithString("name", mcplib.Required(), mcplib.Description("Skill name")),
		mcplib.WithString("title", mcplib.Required(), mcplib.Description("Human-readable title")),
		mcplib.WithString("description", mcplib.Required(), mcplib.Description("Short description")),
		mcplib.WithString("visibility", mcplib.Required(), mcplib.Enum("public", "tenant", "admin", "platform-internal"), mcplib.Description("Skill visibility")),
		mcplib.WithString("status", mcplib.Enum("draft", "active", "deprecated"), mcplib.Description("Skill status, default active")),
		mcplib.WithString("owner", mcplib.Required(), mcplib.Description("Owning team or group")),
		mcplib.WithString("runtimes", mcplib.Description("Comma-separated runtimes, for example mcp,codex")),
		mcplib.WithString("content", mcplib.Required(), mcplib.Description("Full SKILL.md content")),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		runtimes := []string{}
		for _, part := range strings.Split(stringArg(req, "runtimes"), ",") {
			if part = strings.TrimSpace(part); part != "" {
				runtimes = append(runtimes, part)
			}
		}
		body, err := s.apiPostJSON(ctx, "/api/v1/platform-skills", map[string]interface{}{
			"name":        stringArg(req, "name"),
			"title":       stringArg(req, "title"),
			"description": stringArg(req, "description"),
			"visibility":  stringArg(req, "visibility"),
			"status":      stringArg(req, "status"),
			"owner":       stringArg(req, "owner"),
			"runtimes":    runtimes,
			"content":     stringArg(req, "content"),
		})
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to publish platform skill: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolDeprecatePlatformSkill() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_deprecate_platform_skill",
		mcplib.WithTitleAnnotation("Deprecate Platform Skill"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription("Admin-only. Mark a platform-wide skill deprecated through a GitOps workflow."),
		mcplib.WithString("skill_name", mcplib.Required(), mcplib.Description("Skill name")),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		name := stringArg(req, "skill_name")
		body, err := s.apiPost(ctx, "/api/v1/platform-skills/"+url.PathEscape(name)+"/deprecate", map[string]string{})
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to deprecate platform skill: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolProvisionDatabase() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_provision_database",
		mcplib.WithTitleAnnotation("Provision Database"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Provision a PostgreSQL database on the shared CNPG cluster.

This creates:
- PostgreSQL database and role named {team}-{app}
- Auto-generated password stored in Vault at teams/{team}/{app}/database
- ExternalSecret that syncs Vault credentials to a Kubernetes Secret
- Connection details available as environment variables (DATABASE_URL, DB_HOST, etc.)

The database name follows the convention: {team_name}-{app_name}.

Returns workflow_name. Poll mctl_get_workflow_status(workflow_name) to track progress.`),
		mcplib.WithString("team_name",
			mcplib.Required(),
			mcplib.Description("Team name"),
		),
		mcplib.WithString("app_name",
			mcplib.Required(),
			mcplib.Description("Application name"),
		),
		mcplib.WithString("confirm",
			mcplib.Description("Type \"yes\" to confirm — only after showing the user what will happen and receiving explicit agreement."),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		if r := requireConfirm(args, fmt.Sprintf("provision a database for %q in team %q", args["app_name"], args["team_name"])); r != nil {
			return r, nil
		}
		params := extractStringParams(args)
		params["confirm"] = "yes"
		body, err := s.apiPost(ctx, "/api/v1/operations/provision-database/execute", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to provision database: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolGetTenant() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_get_tenant",
		mcplib.WithTitleAnnotation("Get Workspace Details"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription("Get details of a specific team workspace: members, quotas, and services (same rows as mctl_list_services). If servicesComplete is false, ArgoCD could not be read and services deployed outside the catalogue are missing from the list."),
		mcplib.WithString("name",
			mcplib.Required(),
			mcplib.Description("Tenant (workspace) name"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		name, err := req.RequireString("name")
		if err != nil {
			return mcplib.NewToolResultError(err.Error()), nil
		}
		body, err := s.apiGet(ctx, fmt.Sprintf("/api/v1/tenants/%s", url.PathEscape(name)))
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to get tenant %s: %v", name, err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolDeployAnalyze() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_deploy_analyze",
		mcplib.WithTitleAnnotation("Analyze Repository For Deploy"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(true),
		mcplib.WithDescription(`Statically analyze a tenant-bound GitHub repository at a pinned commit and answer whether it can be deployed as-is (Tier 0: a Dockerfile in the repository).

Returns a schema-valid draft DeployIntent (draft_intent) when every check passes, needs_input entries for values mctl will not guess (runtime.port, runtime.healthPath, metadata.service), or supported=false with a machine-readable reason. Unsupported is a normal answer, not an error. Nothing is cloned, built or run, and no image or digest is involved.

Errors are never reported as "absent" or "unsupported": an unreadable commit is deploy_revision_unreadable (422), a GitHub failure is deploy_github_unavailable or deploy_github_malformed (502), and an unreadable repository binding is deploy_binding_unavailable (503).

revision must be a full 40-hex commit SHA; a branch or tag is refused. Only repositories bound to the tenant (in gitops or the portal) are analyzed, and only repositories mctl's own GitHub credential can read.`),
		mcplib.WithString("tenant", mcplib.Required(), mcplib.Description("Tenant (workspace) name you are a member of")),
		mcplib.WithString("repository", mcplib.Required(), mcplib.Description("GitHub repository as owner/name")),
		mcplib.WithString("revision", mcplib.Required(), mcplib.Description("Full 40-character lowercase hex commit SHA")),
		mcplib.WithString("dockerfile", mcplib.Description("Dockerfile path relative to the repository root (default: Dockerfile)")),
		mcplib.WithString("context", mcplib.Description("Build context relative to the repository root (default: .)")),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		q := url.Values{}
		for _, k := range []string{"tenant", "repository", "revision"} {
			v, err := req.RequireString(k)
			if err != nil {
				return mcplib.NewToolResultError(err.Error()), nil
			}
			q.Set(k, v)
		}
		for _, k := range []string{"dockerfile", "context"} {
			if v := req.GetString(k, ""); v != "" {
				q.Set(k, v)
			}
		}
		body, err := s.apiGet(ctx, "/api/v1/deploy/analyze?"+q.Encode())
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to analyze repository: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolGetRepoBinding() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_get_repo_binding",
		mcplib.WithTitleAnnotation("Get Repository Service Binding"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(true),
		mcplib.WithDescription("List the services (tenant and service) built from a GitHub repository, from the github.com/source-repo annotation in GitOps, limited to tenants you can see. An unreadable GitOps checkout is an error (deploy_binding_unavailable), never an empty list."),
		mcplib.WithString("repository", mcplib.Required(), mcplib.Description("GitHub repository as owner/name")),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		repo, err := req.RequireString("repository")
		if err != nil {
			return mcplib.NewToolResultError(err.Error()), nil
		}
		body, err := s.apiGet(ctx, "/api/v1/deploy/bindings?"+url.Values{"repository": {repo}}.Encode())
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to read repository binding: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolGetServiceConfig() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_get_service_config",
		mcplib.WithTitleAnnotation("Get Service Config"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription("Get full configuration of a service from the GitOps repo: image tag, host, port, component type, and database status. Use this when you need full details beyond what list_services provides."),
		mcplib.WithString("team",
			mcplib.Required(),
			mcplib.Description("Team name that owns the service"),
		),
		mcplib.WithString("service",
			mcplib.Required(),
			mcplib.Description("Service name"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		team, err := req.RequireString("team")
		if err != nil {
			return mcplib.NewToolResultError(err.Error()), nil
		}
		service, err := req.RequireString("service")
		if err != nil {
			return mcplib.NewToolResultError(err.Error()), nil
		}
		body, err := s.apiGet(ctx, fmt.Sprintf("/api/v1/services/%s/%s", url.PathEscape(team), url.PathEscape(service)))
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to get config for %s/%s: %v", team, service, err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolListRecentOperations() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_list_recent_operations",
		mcplib.WithTitleAnnotation("Recent Activity"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription("List the most recent platform operations from the audit log (up to 50 entries). Shows who ran what operation, when, and what workflow was triggered. Useful for reviewing recent activity before making changes."),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		body, err := s.apiGet(ctx, "/api/v1/audit")
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to list recent operations: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolRetireService() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_retire_service",
		mcplib.WithTitleAnnotation("Retire Service"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`DESTRUCTIVE: Remove a service from the platform permanently.

Deletes GitOps manifests, Vault secrets, ArgoCD Application, and all Kubernetes resources.
This action is irreversible — all data and configuration will be lost.

Confirm the team and service names carefully before calling this tool.
Returns workflow_name. Poll mctl_get_workflow_status(workflow_name) to track progress.`),
		mcplib.WithString("team_name",
			mcplib.Required(),
			mcplib.Description("Team name that owns the service"),
		),
		mcplib.WithString("component_name",
			mcplib.Required(),
			mcplib.Description("Service name to retire"),
		),
		mcplib.WithString("confirm",
			mcplib.Description("Type \"yes\" to confirm — only after showing the user what will happen and receiving explicit agreement."),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		if r := requireConfirm(args, fmt.Sprintf("retire service %q in team %q", args["component_name"], args["team_name"])); r != nil {
			return r, nil
		}
		params := extractStringParams(args)
		params["confirm"] = "yes"
		body, err := s.apiPost(ctx, "/api/v1/operations/retire-service/execute", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to retire service: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolDeleteTenant() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_delete_tenant",
		mcplib.WithTitleAnnotation("Delete Workspace"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`DESTRUCTIVE: Delete a team workspace and all its platform resources permanently.

Retires all services in the workspace first, then removes the Kubernetes namespace,
ArgoCD RBAC, and Vault policy.
With delete_customer_account="true" and the exact customer_principal_id, also
delete the exclusive customer owner identity, sessions and private portal data.
This option requires a direct human platform administrator and refuses other memberships.
This action is irreversible.

Confirm the tenant name carefully before calling this tool.
Returns workflow_name. Poll mctl_get_workflow_status(workflow_name) to track progress.`),
		mcplib.WithString("tenant_name",
			mcplib.Required(),
			mcplib.Description("Workspace name to delete"),
		),
		mcplib.WithString("delete_customer_account", mcplib.Enum("true", "false"), mcplib.Description("Explicitly include customer account deletion (default false); confirm this scope with the user.")),
		mcplib.WithString("customer_principal_id", mcplib.Description("Exact principal ID of the exclusive customer owner; required for complete account deletion.")),
		mcplib.WithString("confirm",
			mcplib.Description("Type \"yes\" to confirm — only after showing the user what will happen and receiving explicit agreement."),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		scope := fmt.Sprintf("delete workspace %q and all its services", args["tenant_name"])
		if args["delete_customer_account"] == "true" {
			scope += fmt.Sprintf(" AND customer account %q, its identity, sessions and private portal data", args["customer_principal_id"])
		}
		if r := requireConfirm(args, scope); r != nil {
			return r, nil
		}
		params := extractStringParams(args)
		params["confirm"] = "yes"
		body, err := s.apiPost(ctx, "/api/v1/operations/delete-tenant/execute", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to delete tenant: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolCancelCustomerDeletion() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_cancel_customer_deletion",
		mcplib.WithTitleAnnotation("Cancel Prepared Customer Deletion"),
		mcplib.WithReadOnlyHintAnnotation(false), mcplib.WithDestructiveHintAnnotation(false), mcplib.WithIdempotentHintAnnotation(true),
		mcplib.WithDescription("Cancel an approved customer deletion only before begin. Direct human platform administrator required. Restores the prepared account/name fence; never restores removed resources or cancels a deletion which has begun. Confirm the exact tenant and principal with the user. Retry the same cancellation if portal unfreeze is temporarily unavailable."),
		mcplib.WithString("tenant_name", mcplib.Required(), mcplib.Description("Exact workspace name")),
		mcplib.WithString("customer_principal_id", mcplib.Required(), mcplib.Description("Exact principal named by the prepared deletion")),
		mcplib.WithString("confirm", mcplib.Description("Type yes only after explicit agreement to cancel this prepared deletion")),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		if result := requireConfirm(args, fmt.Sprintf("cancel prepared deletion of workspace %q and customer %q", args["tenant_name"], args["customer_principal_id"])); result != nil {
			return result, nil
		}
		tenant, _ := args["tenant_name"].(string)
		pid, _ := args["customer_principal_id"].(string)
		if !regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`).MatchString(tenant) || !auth.ValidPrincipalID(pid) {
			return mcplib.NewToolResultError("Invalid cancellation target"), nil
		}
		body, err := s.apiPost(ctx, "/api/v1/internal/customer-deletions/"+url.PathEscape(tenant)+"/"+url.PathEscape(pid)+"/cancel", map[string]string{})
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Cancellation incomplete: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolListRepos() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_list_repos",
		mcplib.WithTitleAnnotation("List Repositories"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription(`List GitHub repositories available to a team for deployment.

Shows repos from GitHub App installations registered for the team.
Admins see organization repos + personal repos.
Other teams see personal repos + repos added via GitHub App popup.

If no repos are returned, run mctl_sync_repos first to discover installations.
For repos outside GitHub App scope, store a PAT in Vault (see mctl_deploy_service help).`),
		mcplib.WithString("team",
			mcplib.Required(),
			mcplib.Description("Team name to list repos for"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		team, err := req.RequireString("team")
		if err != nil {
			return mcplib.NewToolResultError(err.Error()), nil
		}
		body, err := s.apiGet(ctx, fmt.Sprintf("/api/v1/repos?team=%s", url.QueryEscape(team)))
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to list repos for team %s: %v", team, err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolGrantRepoAccess() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_grant_repo_access",
		mcplib.WithTitleAnnotation("Grant Repo Access"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(true),
		mcplib.WithDescription(`Generate a GitHub App installation URL to grant the platform access to a repository.

Use this when mctl_list_repos returns no repos, or when a specific private repo is not yet accessible.
The returned URL must be opened in a browser — the user installs the GitHub App on their account or org,
which grants the platform access to clone and build from that repo.

After the browser flow completes, run mctl_sync_repos to register the newly accessible repos.

For a fresh service the typical next step after sync is mctl_deploy_service action=onboard. That call
expects the repo to already contain a Dockerfile (and, for auto-deploy on push, a .github/workflows/ci.yml
with the canonical deploy job, which authenticates with its GitHub Actions OIDC token). If those are missing, see the
copy-paste templates and onboard checklist at https://docs.mctl.ai/guides/scaffolding before calling onboard.`),
		mcplib.WithString("team",
			mcplib.Required(),
			mcplib.Description("Team name that needs access to the repo"),
		),
		mcplib.WithString("repo",
			mcplib.Required(),
			mcplib.Description("Full repository name, e.g. 'myorg/my-app'"),
		),
		mcplib.WithString("service",
			mcplib.Description("Service name (optional, defaults to '_auto')"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		team, err := req.RequireString("team")
		if err != nil {
			return mcplib.NewToolResultError(err.Error()), nil
		}
		repo, err := req.RequireString("repo")
		if err != nil {
			return mcplib.NewToolResultError(err.Error()), nil
		}
		service := ""
		if s, ok := args["service"].(string); ok {
			service = s
		}

		apiPath := fmt.Sprintf("/api/v1/repos/install-url?team=%s&repo=%s",
			url.QueryEscape(team), url.QueryEscape(repo))
		if service != "" {
			apiPath += "&service=" + url.QueryEscape(service)
		}

		body, err := s.apiGet(ctx, apiPath)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to get install URL: %v", err)), nil
		}

		var result struct {
			URL   string `json:"url"`
			State string `json:"state"`
		}
		_ = json.Unmarshal(body, &result)
		if result.URL == "" {
			return mcplib.NewToolResultText(string(body)), nil
		}

		msg := fmt.Sprintf(
			"To grant the platform access to %q, open this URL in your browser and install the GitHub App:\n\n%s\n\nAfter completing the installation, run mctl_sync_repos (team=%q) to register the newly accessible repositories.",
			repo, result.URL, team,
		)
		return mcplib.NewToolResultText(msg), nil
	}

	return tool, handler
}

func (s *Server) toolSyncRepos() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_sync_repos",
		mcplib.WithTitleAnnotation("Sync Repositories"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(true),
		mcplib.WithDescription(`Discover and register GitHub repositories for a team.

Scans GitHub App installations accessible to the user and registers found repos for the team.
After sync, repos appear in mctl_list_repos and in the Backstage onboard-service UI.

For admins: discovers organization installations + user's personal repos.
For other teams: discovers user's personal repos only (org repos are added via GitHub App popup in Backstage UI).

If the GitHub App is not installed on your account, visit: https://github.com/apps/mctl-app/installations/new`),
		mcplib.WithString("team",
			mcplib.Required(),
			mcplib.Description("Team name to sync repos for"),
		),
		mcplib.WithString("user",
			mcplib.Description("Deprecated: accepted for backward compatibility only and ignored server-side. The server always uses the authenticated caller's identity."),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		team, err := req.RequireString("team")
		if err != nil {
			return mcplib.NewToolResultError(err.Error()), nil
		}
		params := map[string]string{"team": team}
		if user, ok := args["user"].(string); ok && user != "" {
			params["user"] = user
		}
		body, err := s.apiPost(ctx, "/api/v1/repos/sync", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to sync repos: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

// --- Custom Domain Tools ---

func (s *Server) toolListDomains() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_list_domains",
		mcplib.WithTitleAnnotation("List Domains"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription("List custom domains for a team or specific service. Shows domain, auto-generated domain ({team}-{service}.{platform_domain}), status (pending/verified/active), and verification timestamp."),
		mcplib.WithString("team",
			mcplib.Required(),
			mcplib.Description("Team name"),
		),
		mcplib.WithString("service",
			mcplib.Description("Service name (optional, filters to specific service)"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		team, _ := args["team"].(string)
		service, _ := args["service"].(string)
		path := "/api/v1/domains?team=" + url.QueryEscape(team)
		if service != "" {
			path += "&service=" + url.QueryEscape(service)
		}
		body, err := s.apiGet(ctx, path)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to list domains: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolAddCustomDomain() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_add_custom_domain",
		mcplib.WithTitleAnnotation("Add Custom Domain"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(true),
		mcplib.WithDescription(`Register a custom domain for a service. This step ONLY registers — it does NOT touch ingress or DNS yet, and does NOT trigger the add-custom-domain workflow.

The service must already be deployed (it gets an auto-generated domain: {team}-{service}.{platform_domain}).

Returns a TXT ownership challenge (challenge_record, challenge_value) and the
CNAME target for the fast path. The challenge is minted by THIS call, so it
cannot exist beforehand — tell the user to create it only after seeing this
response:
  {challenge_record} TXT "{challenge_value}"
(or, if not behind a proxy, a CNAME: {domain} CNAME → {team}-{service}.{platform_domain})

Once the record exists, call mctl_verify_domain: a successful verification is
what triggers the add-custom-domain workflow (ingress update + TLS
certificate via HTTP-01). Triggering that workflow right after this call —
before the record can possibly exist — would fail verification on every
first registration.

This is for a tenant's OWN domain (api.mycompany.com). A hostname inside the
platform domain — anything ending in .mctl.ai, and the bare root — is rejected
immediately with a 400. Those are operator changes: add the host to
ingress.hosts and to the matching ingress.tls[].hosts entry in
platform-gitops/services/{team}/{service}/values.yaml and open a PR, the way
tg.mctl.ai and ui.mctl.ai are declared.

Returns the registered domain info, including the TXT challenge to create.
Use mctl_verify_domain next.`),
		mcplib.WithString("team",
			mcplib.Required(),
			mcplib.Description("Team name"),
		),
		mcplib.WithString("service",
			mcplib.Required(),
			mcplib.Description("Service name"),
		),
		mcplib.WithString("domain",
			mcplib.Required(),
			mcplib.Description("Custom domain to add, e.g. 'api.mycompany.com'"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		params := make(map[string]string, 3)
		for _, k := range []string{"team", "service", "domain"} {
			v, err := req.RequireString(k)
			if err != nil {
				return mcplib.NewToolResultError(err.Error()), nil
			}
			params[k] = v
		}
		// Register domain in mctl-api's own domain registry. The
		// add-custom-domain workflow is deliberately NOT triggered here —
		// see toolVerifyDomain, which triggers it once the TXT/CNAME check
		// this call's challenge depends on actually passes.
		body, err := s.apiPost(ctx, "/api/v1/domains", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to register domain: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolRemoveCustomDomain() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_remove_custom_domain",
		mcplib.WithTitleAnnotation("Remove Custom Domain"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription("Remove a custom domain from a service. If the domain is registered in mctl-api's domain registry (added via mctl_add_custom_domain), this deletes that registry row — DELETE /api/v1/domains/{id} — which itself triggers the remove-custom-domain workflow to clean up the ingress host and TLS certificate entry before the row disappears. If the hostname is not found in the registry (e.g. a legacy domain added before the registry existed), this falls back to triggering the remove-custom-domain workflow directly, same as before. The auto-generated {team}-{service}.{platform_domain} domain is not affected either way."),
		mcplib.WithString("team",
			mcplib.Required(),
			mcplib.Description("Team name"),
		),
		mcplib.WithString("service",
			mcplib.Required(),
			mcplib.Description("Service name"),
		),
		mcplib.WithString("domain",
			mcplib.Required(),
			mcplib.Description("Custom domain to remove"),
		),
		mcplib.WithString("confirm",
			mcplib.Description("Type \"yes\" to confirm — only after showing the user what will happen and receiving explicit agreement."),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		if r := requireConfirm(args, fmt.Sprintf("remove custom domain %q from %q/%q", args["domain"], args["team"], args["service"])); r != nil {
			return r, nil
		}
		team, _ := args["team"].(string)
		service, _ := args["service"].(string)
		team, service = normalizeIdentifier(team), normalizeIdentifier(service)
		domain, _ := args["domain"].(string)

		// Prefer deleting the registered row: DELETE /api/v1/domains/{id}
		// both removes the registry row and (per handlers_domains.go's
		// DeleteDomain) triggers the remove-custom-domain workflow itself,
		// so this is the same teardown the direct workflow POST below
		// achieves, plus the row cleanup. Look the row up by listing this
		// team/service's domains and matching the hostname, since this tool
		// is only given the hostname, not the row id.
		listPath := "/api/v1/domains?team=" + url.QueryEscape(team) + "&service=" + url.QueryEscape(service)
		listBody, listErr := s.apiGet(ctx, listPath)
		// listWarn carries forward EITHER failure mode that makes the list
		// unusable — the call itself failing, or a 200 whose body doesn't
		// parse into the expected shape — so the fallback note below covers
		// both, not just listErr. A successful-but-unparseable list is
		// otherwise indistinguishable from "no matching row" and silently
		// takes the same fallback path as a genuine miss.
		listWarn := listErr
		if listErr == nil {
			var listResp struct {
				Domains []struct {
					ID     string `json:"id"`
					Domain string `json:"domain"`
				} `json:"domains"`
			}
			if err := json.Unmarshal(listBody, &listResp); err != nil {
				listWarn = fmt.Errorf("parse domains list: %w", err)
			} else {
				wantDomain := normalizeDomain(domain)
				for _, d := range listResp.Domains {
					if normalizeDomain(d.Domain) == wantDomain {
						delBody, delErr := s.apiDelete(ctx, "/api/v1/domains/"+d.ID+"?team="+url.QueryEscape(team))
						if delErr != nil {
							return mcplib.NewToolResultError(fmt.Sprintf("Failed to remove domain: %v", delErr)), nil
						}
						return mcplib.NewToolResultText(string(delBody)), nil
					}
				}
			}
		}

		// Fallback: no matching registry row (a legacy hostname predating
		// the registry, or the list was unusable per listWarn) — trigger
		// the workflow directly, same as this tool always did before the
		// registry existed. An unusable list is indistinguishable here from
		// a genuine "not registered", so listWarn is called out explicitly:
		// otherwise a transient 500 (or an access issue on this team, or an
		// unparseable body) silently takes the legacy-fallback path, tears
		// down ingress, and leaves a real registry row behind pointing at a
		// domain that no longer resolves.
		// The hostname is caller-supplied; normalize it so a legacy host
		// spelled with capitals or a root dot still passes
		// remove-custom-domain's lowercase-only pattern.
		wfParams := map[string]string{
			"team_name":    team,
			"service_name": service,
			"domain":       normalizeDomain(domain),
		}
		body, err := s.apiPost(ctx, "/api/v1/operations/remove-custom-domain/execute", wfParams)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to remove domain: %v", err)), nil
		}
		if listWarn != nil {
			return mcplib.NewToolResultText(fmt.Sprintf("%s\n\nNote: could not consult the domains registry to check for a row to clean up (%v) — this triggered the removal workflow directly without confirming whether a registry row exists for this hostname.", string(body), s.redactUpstream(listWarn))), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

// normalizeIdentifier mirrors normalizeIdentifier in internal/api: trim and
// lowercase a team or service name.
func normalizeIdentifier(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// normalizeDomain mirrors normalizeHostname in internal/api: lowercase,
// trim surrounding whitespace, strip a root dot. Every hostname this
// package submits to a workflow (domain workflows and the deploy-service
// host) goes through it, because the registry patterns on those parameters
// accept only that form.
func normalizeDomain(domain string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
}

func (s *Server) toolVerifyDomain() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_verify_domain",
		mcplib.WithTitleAnnotation("Verify Domain DNS"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		// Not read-only: a successful check persists status/verified_at
		// (MarkVerified) and, per this handler, triggers the
		// add-custom-domain workflow — an MCP client must not treat this as
		// side-effect-free.
		mcplib.WithDescription("Check if a custom domain's DNS is correctly configured, and — on success — trigger the add-custom-domain workflow (ingress update + TLS certificate). Verifies the TXT ownership challenge (_mctl-challenge.<domain>) that mctl_add_custom_domain returned; also accepts an unproxied CNAME straight to {team}-{service}.{platform_domain} as a fast path. TXT is checked first because Cloudflare and similar proxies rewrite A/CNAME answers but never the TXT record. This is the step that starts the workflow — mctl_add_custom_domain itself only registers and does not trigger it, since the challenge this call verifies cannot exist before that registration returns."),
		mcplib.WithString("team",
			mcplib.Required(),
			mcplib.Description("Team name"),
		),
		mcplib.WithString("service",
			mcplib.Required(),
			mcplib.Description("Service name"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		team, _ := args["team"].(string)
		service, _ := args["service"].(string)
		team, service = normalizeIdentifier(team), normalizeIdentifier(service)
		// List domains to find IDs, then verify each
		path := "/api/v1/domains?team=" + url.QueryEscape(team) + "&service=" + url.QueryEscape(service)
		body, err := s.apiGet(ctx, path)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to list domains: %v", err)), nil
		}

		var resp struct {
			Domains []struct {
				ID     string `json:"id"`
				Domain string `json:"domain"`
				Status string `json:"status"`
			} `json:"domains"`
		}
		if json.Unmarshal(body, &resp) != nil || len(resp.Domains) == 0 { //nolint:nilerr
			return mcplib.NewToolResultText("No custom domains found for " + team + "/" + service), nil
		}

		var results []string
		for _, d := range resp.Domains {
			vBody, vErr := s.apiPost(ctx, "/api/v1/domains/"+d.ID+"/verify?team="+url.QueryEscape(team), nil)
			if vErr != nil {
				results = append(results, fmt.Sprintf("%s: verification failed: %v", d.Domain, vErr))
				continue
			}
			var vResult struct {
				Verified bool `json:"verified"`
			}
			// Only a domain not already domains.StatusActive can still need
			// the workflow: an active row's TXT record stays published (it
			// is never torn down), so it verifies true on every subsequent
			// call. Without this check a routine status poll across a
			// team/service re-triggers add-custom-domain — a GitOps commit
			// and a cert-manager reissue — for every already-active domain,
			// every time.
			//
			// active is not the only repeat case, though: while the
			// workflow is running (the window between MarkVerified setting
			// StatusVerified and the workflow's own PATCH callback moving it
			// to StatusActive — minutes, not seconds, for a GitOps commit +
			// Argo sync + HTTP-01 issuance), a second verify call in that
			// window still sees StatusVerified, verifies true again, and
			// re-triggers. Accepted for now: skipping StatusVerified too
			// would also block the one case that legitimately needs a
			// retry — a domain stuck at StatusVerified because the
			// workflow trigger itself failed (the wfErr branch below).
			// Closing this properly needs a way to tell "already triggered,
			// awaiting callback" apart from "trigger failed, needs retry" —
			// a distinct in-progress status or a trigger timestamp on the
			// row — which is more than this fix is scoped to do.
			if json.Unmarshal(vBody, &vResult) == nil && vResult.Verified && d.Status != domains.StatusActive { //nolint:nilerr
				// d.Domain is the raw store value; a legacy row may still
				// carry capitals or a root dot that add-custom-domain's
				// pattern rejects.
				wfParams := map[string]string{
					"team_name":    team,
					"service_name": service,
					"domain":       normalizeDomain(d.Domain),
				}
				wfBody, wfErr := s.apiPost(ctx, "/api/v1/operations/add-custom-domain/execute", wfParams)
				if wfErr != nil {
					results = append(results, fmt.Sprintf("%s: %s\nworkflow trigger failed: %v", d.Domain, string(vBody), wfErr))
				} else {
					results = append(results, fmt.Sprintf("%s: %s\nworkflow triggered: %s", d.Domain, string(vBody), string(wfBody)))
				}
				continue
			}
			results = append(results, fmt.Sprintf("%s: %s", d.Domain, string(vBody)))
		}
		return mcplib.NewToolResultText(strings.Join(results, "\n")), nil
	}

	return tool, handler
}

// ERPact site tools (mctl-api#486, owner decision 2026-10-06): a temporary,
// tenant-`erpact`-only stopgap in front of the tenant's own site-deployer —
// see internal/api/handlers_erpact_sites.go. Provisional: removed once
// Option B (an MCP endpoint in the deployer itself) ships.

func (s *Server) toolErpactListSites() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_erpact_list_sites",
		mcplib.WithTitleAnnotation("List ERPact Sites"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription("ERPact-specific and provisional (mctl-api#486): list tenant erpact's sites, with each one's lifecycle status (creating, active). Visible to and callable by tenant erpact's owners and platform admins only. A failed read of the deployer is reported as an error, never as an empty list."),
	)

	handler := func(ctx context.Context, _ mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		body, err := s.apiGet(ctx, "/api/v1/tenants/erpact/sites")
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to list erpact sites: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolErpactCreateSite() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_erpact_create_site",
		mcplib.WithTitleAnnotation("Create ERPact Site"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`ERPact-specific and provisional (mctl-api#486): create a new site for tenant erpact. Requires the owner role on tenant erpact; only works for tenant erpact.

Creation is long-running (end to end, minutes): this call only starts it and returns immediately with status "creating". Poll mctl_erpact_site_status with the same name to follow it to "active". There is a cap on how many sites tenant erpact may have through this tool.

name must start with "erpact-", contain only lowercase letters, digits and hyphens, and not already exist.`),
		mcplib.WithString("name",
			mcplib.Required(),
			mcplib.Description(`Site name, e.g. "erpact-acme". Must start with "erpact-".`),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		name, _ := req.GetArguments()["name"].(string)
		body, err := s.apiPostJSON(ctx, "/api/v1/tenants/erpact/sites", map[string]string{"name": name})
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to create erpact site: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolErpactSiteStatus() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_erpact_site_status",
		mcplib.WithTitleAnnotation("Get ERPact Site Status"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription("ERPact-specific and provisional (mctl-api#486): the lifecycle status of one tenant-erpact site (creating, active), for following up on mctl_erpact_create_site. Visible to and callable by tenant erpact's owners and platform admins only."),
		mcplib.WithString("name",
			mcplib.Required(),
			mcplib.Description(`Site name, as passed to mctl_erpact_create_site, e.g. "erpact-acme".`),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		name, _ := req.GetArguments()["name"].(string)
		body, err := s.apiGet(ctx, "/api/v1/tenants/erpact/sites/"+url.PathEscape(name)+"/status")
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to get erpact site status: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolRollbackService() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_rollback_service",
		mcplib.WithTitleAnnotation("Rollback Service"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Roll back a service to a previously deployed image tag.

Updates image.tag in the GitOps values.yaml and triggers an ArgoCD sync.
Use mctl_get_service_config first to see the current image tag, then specify a previous tag.

Returns workflow_name. Poll mctl_get_workflow_status(workflow_name) to track progress.`),
		mcplib.WithString("team_name",
			mcplib.Required(),
			mcplib.Description("Team name that owns the service"),
		),
		mcplib.WithString("component_name",
			mcplib.Required(),
			mcplib.Description("Service name to roll back"),
		),
		mcplib.WithString("target_tag",
			mcplib.Required(),
			mcplib.Description("Image tag to roll back to (e.g. '1.2.3'). Use mctl_get_service_config to find available tags."),
		),
		mcplib.WithString("confirm",
			mcplib.Description("Type \"yes\" to confirm — only after showing the user what will happen and receiving explicit agreement."),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		if r := requireConfirm(args, fmt.Sprintf("roll back service %q in team %q to tag %q", args["component_name"], args["team_name"], args["target_tag"])); r != nil {
			return r, nil
		}
		params := extractStringParams(args)
		delete(params, "confirm")
		body, err := s.apiPost(ctx, "/api/v1/operations/rollback-service/execute", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to rollback service: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolRollbackRevision() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_rollback_revision",
		mcplib.WithTitleAnnotation("Rollback To Deployment"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Roll a service back to the state of an earlier deployment.

Restores the whole values.yaml, image digest included, as it was at that
deployment's gitops commit, then runs the health gate. Unlike mctl_rollback_service
it does not just change image.tag.

The deployment (mctl_get_deployment) must belong to the same team and service,
have succeeded, been observed healthy, and carry its commit and digest;
otherwise nothing is changed. Returns workflow_name. Poll
mctl_get_workflow_status(workflow_name) to track progress.`),
		mcplib.WithString("team_name",
			mcplib.Required(),
			mcplib.Description("Team name that owns the service"),
		),
		mcplib.WithString("component_name",
			mcplib.Required(),
			mcplib.Description("Service name to roll back"),
		),
		mcplib.WithString("deployment_id",
			mcplib.Required(),
			mcplib.Description("Deployment id (dep_...) to restore, from mctl_get_deployment"),
		),
		mcplib.WithString("confirm",
			mcplib.Description("Type \"yes\" to confirm — only after showing the user what will happen and receiving explicit agreement."),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		if r := requireConfirm(args, fmt.Sprintf("roll back service %q in team %q to deployment %q", args["component_name"], args["team_name"], args["deployment_id"])); r != nil {
			return r, nil
		}
		params := extractStringParams(args)
		delete(params, "confirm")
		body, err := s.apiPost(ctx, "/api/v1/operations/rollback-revision/execute", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to roll back to the deployment: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolCreatePreview() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_create_preview",
		mcplib.WithTitleAnnotation("Create Preview"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Deploy an ephemeral preview environment for a service.

Two modes:
  1. Existing image: provide image_tag — deploys immediately, no build.
  2. Build from branch: provide git_ref + dockerfile_repo — the platform builds
     the image from source, then deploys. image_tag is auto-generated.

The preview is accessible at {app}-{preview_id}.{platform_domain}.
It is automatically deleted after ttl_hours (default: 24).

Returns workflow_name and preview_id. Poll mctl_get_workflow_status to track progress.`),
		mcplib.WithString("team_name",
			mcplib.Required(),
			mcplib.Description("Team name that owns the service"),
		),
		mcplib.WithString("component_name",
			mcplib.Required(),
			mcplib.Description("Service name to preview"),
		),
		mcplib.WithString("image_tag",
			mcplib.Description("Existing image tag to deploy. Omit when git_ref is set — the tag is auto-generated."),
		),
		mcplib.WithString("git_ref",
			mcplib.Description("Branch, SHA, or tag to build from (e.g. 'feat/my-feature'). Triggers a build before deploy."),
		),
		mcplib.WithString("dockerfile_repo",
			mcplib.Description("Source repo in org/repo format (e.g. 'myorg/my-service'). Required when git_ref is set."),
		),
		mcplib.WithString("dockerfile_path",
			mcplib.Description("Path to Dockerfile inside dockerfile_repo (default: Dockerfile)"),
		),
		mcplib.WithString("ttl_hours",
			mcplib.Description("Preview lifetime in hours (default: 24)"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		params := extractStringParams(req.GetArguments())

		if err := operations.PreparePreviewDeployInput(params); err != nil {
			return mcplib.NewToolResultError(err.Error()), nil
		}

		body, err := s.apiPost(ctx, "/api/v1/operations/preview-deploy/execute", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to create preview: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolDeletePreview() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_delete_preview",
		mcplib.WithTitleAnnotation("Delete Preview"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription("Remove a preview environment and all its Kubernetes resources immediately."),
		mcplib.WithString("team_name",
			mcplib.Required(),
			mcplib.Description("Team name that owns the service"),
		),
		mcplib.WithString("component_name",
			mcplib.Required(),
			mcplib.Description("Service name"),
		),
		mcplib.WithString("preview_id",
			mcplib.Required(),
			mcplib.Description("Preview ID returned by mctl_create_preview"),
		),
		mcplib.WithString("confirm",
			mcplib.Description("Type \"yes\" to confirm — only after showing the user what will happen and receiving explicit agreement."),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		if r := requireConfirm(args, fmt.Sprintf("delete preview %q for %q in team %q", args["preview_id"], args["component_name"], args["team_name"])); r != nil {
			return r, nil
		}
		params := extractStringParams(args)
		delete(params, "confirm")
		body, err := s.apiPost(ctx, "/api/v1/operations/preview-delete/execute", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to delete preview: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolGetServiceLogs() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_get_service_logs",
		mcplib.WithTitleAnnotation("Get Service Logs"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription(`Fetch recent log lines for a service from Loki.

Returns log lines sorted by timestamp (most recent first).
Use this when debugging service issues or investigating errors.

Parameters:
- lines: number of log lines to return (default 100, max 1000)
- since: time window — e.g. "15m", "1h", "6h", "24h" (default "1h"), between 1m and 720h

A failed or unconfigured log read is an error (503/504), never an empty list;
404 means the tenant or service does not exist. An empty "lines" with
"count": 0 means only that Loki answered with no lines in this window. The
"lines" limit and "since" window actually used are echoed in the response.
Invalid "lines" or "since" values are rejected.

Requires in-cluster deployment with Loki enabled (LOKI_URL env var).`),
		mcplib.WithString("team",
			mcplib.Required(),
			mcplib.Description("Team name that owns the service"),
		),
		mcplib.WithString("service",
			mcplib.Required(),
			mcplib.Description("Service name"),
		),
		mcplib.WithString("lines",
			mcplib.Description("Number of log lines to return, 1-1000 (default: 100); other values are rejected"),
		),
		mcplib.WithString("since",
			mcplib.Description("Time window, a duration between 1m and 720h, e.g. 15m, 1h, 6h, 24h (default: 1h); other values are rejected"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		team, _ := args["team"].(string)
		service, _ := args["service"].(string)

		path := fmt.Sprintf("/api/v1/logs/%s/%s", url.PathEscape(team), url.PathEscape(service))

		q := url.Values{}
		if lines, ok := args["lines"].(string); ok && lines != "" {
			q.Set("lines", lines)
		}
		if since, ok := args["since"].(string); ok && since != "" {
			q.Set("since", since)
		}
		if len(q) > 0 {
			path += "?" + q.Encode()
		}

		body, err := s.apiGet(ctx, path)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to get logs for %s/%s: %v", team, service, err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolGetWorkflowLogs() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_get_workflow_logs",
		mcplib.WithTitleAnnotation("Get Workflow Step Logs"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription(`Fetch Argo Workflow step logs from the workflow log archive.

Use this for workflow/job failures. mctl_get_service_logs cannot reach these:
it queries Loki, which only ingests long-lived service pods, never Argo step pods.

Call WITHOUT "step" first to list the archived steps of a run. That listing is
itself diagnostic — a step missing from an otherwise-populated workflow never
produced output, which is the signature of a pod stuck Pending (e.g. an image
pull or scheduling problem) rather than a step that ran and failed.

Then call again with "step" (a substring such as "run-poller" or
"notify-telegram") to read that step's log tail.

Covers completed runs even after the Workflow object and its pods are gone —
the archive retains logs far longer than the cluster does. Access is
team-scoped; cron-driven runs (mctl-agents-*) are admin-only.`),
		mcplib.WithString("workflow_name",
			mcplib.Required(),
			mcplib.Description("Full workflow name, e.g. mctl-agents-issue-poll-1785399300"),
		),
		mcplib.WithString("step",
			mcplib.Description("Step name substring to read logs for (e.g. run-poller). Omit to list archived steps."),
		),
		mcplib.WithString("lines",
			mcplib.Description("Trailing log lines per step (default: 100, max: 1000)"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		workflowName, _ := args["workflow_name"].(string)

		path := fmt.Sprintf("/api/v1/workflows/%s/logs", url.PathEscape(workflowName))

		q := url.Values{}
		if step, ok := args["step"].(string); ok && step != "" {
			q.Set("step", step)
		}
		if lines, ok := args["lines"].(string); ok && lines != "" {
			q.Set("lines", lines)
		}
		if len(q) > 0 {
			path += "?" + q.Encode()
		}

		body, err := s.apiGet(ctx, path)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to get workflow logs for %s: %v", workflowName, err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

// --- Discovery Tools ---

func (s *Server) toolListWorkflows() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_list_workflows",
		mcplib.WithTitleAnnotation("List Workflows"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription(`List recent Argo Workflow runs for a team.

Shows workflows that were submitted for the team's namespace (team-{name}).
Use this to find workflow names before calling mctl_get_workflow_status.
Admins can see workflows across all namespaces.`),
		mcplib.WithString("team",
			mcplib.Description("Team name to filter workflows (optional for admins)"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		path := "/api/v1/workflows"
		if team, ok := args["team"].(string); ok && team != "" {
			path += "?team=" + url.QueryEscape(team)
		}
		body, err := s.apiGet(ctx, path)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to list workflows: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolListOperations() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_list_operations",
		mcplib.WithTitleAnnotation("List Operations"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription("List all available platform operations with their parameters, risk levels, and descriptions. Use this to discover what actions are available on the platform."),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		body, err := s.apiGet(ctx, "/api/v1/operations")
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to list operations: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolGetOperation() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_get_operation",
		mcplib.WithTitleAnnotation("Get Operation Details"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription("Get detailed schema of a specific platform operation: all parameters with types, defaults, validation patterns, and risk level. Use this to understand exactly what an operation requires before executing it."),
		mcplib.WithString("name",
			mcplib.Required(),
			mcplib.Description("Operation name (e.g. 'deploy-service', 'create-tenant')"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		name, err := req.RequireString("name")
		if err != nil {
			return mcplib.NewToolResultError(err.Error()), nil
		}
		body, err := s.apiGet(ctx, fmt.Sprintf("/api/v1/operations/%s", url.PathEscape(name)))
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to get operation %s: %v", name, err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolScaleService() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_scale_service",
		mcplib.WithTitleAnnotation("Scale Service"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(true),
		mcplib.WithDescription(`Scale a service by updating its autoscaling configuration.

Enables or disables HPA autoscaling and sets min/max replica counts and CPU threshold.
This is a convenience wrapper around deploy-service with action=update-config.

Returns workflow_name. Poll mctl_get_workflow_status(workflow_name) to track progress.`),
		mcplib.WithString("team_name",
			mcplib.Required(),
			mcplib.Description("Team name that owns the service"),
		),
		mcplib.WithString("component_name",
			mcplib.Required(),
			mcplib.Description("Service name to scale"),
		),
		mcplib.WithString("autoscaling_enabled",
			mcplib.Required(),
			mcplib.Description("Enable HPA autoscaling: 'true' or 'false'"),
			mcplib.Enum("true", "false"),
		),
		mcplib.WithString("min_replicas",
			mcplib.Description("Minimum replica count (default: 1)"),
		),
		mcplib.WithString("max_replicas",
			mcplib.Description("Maximum replica count (default: 5)"),
		),
		mcplib.WithString("cpu_threshold",
			mcplib.Description("CPU utilization % to trigger scale-up (default: 80)"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		params := extractStringParams(req.GetArguments())
		params["action"] = "update-config"
		body, err := s.apiPost(ctx, "/api/v1/operations/deploy-service/execute", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to scale service: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolListPreviews() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_list_previews",
		mcplib.WithTitleAnnotation("List Previews"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription(`List active preview environments for a team.

Lists the preview Helm releases deployed by mctl_create_preview into the {team}-preview namespace,
named preview-{service}-{id}, with replica readiness and creation time. A failed read is a tool
error, never an empty list. An empty list with preview_namespace "absent" means the preview
namespace does not exist.

Use this to check which previews are running before creating new ones or cleaning up stale ones.`),
		mcplib.WithString("team",
			mcplib.Required(),
			mcplib.Description("Team name"),
		),
		mcplib.WithString("service",
			mcplib.Description("Service name (optional, filters to specific service)"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		team, err := req.RequireString("team")
		if err != nil {
			return mcplib.NewToolResultError(err.Error()), nil
		}
		path := "/api/v1/previews?team=" + url.QueryEscape(team)
		if svc, ok := args["service"].(string); ok && svc != "" {
			path += "&service=" + url.QueryEscape(svc)
		}
		body, err := s.apiGet(ctx, path)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to list previews for %s: %v", team, err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

// --- Incident Tools ---

func (s *Server) toolListIncidents() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_list_incidents",
		mcplib.WithTitleAnnotation("List Incidents"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription(`List platform incidents (alerts from AlertManager, GitHub Actions failures, polling).

Returns incidents with their status, severity, and summary. Filter by team, service, status, or severity.
Default: returns active incidents (open + analyzing + fix_proposed + acknowledged), most recent first.
Pass status=open for the legacy "freshly fired" filter, or status=resolved to inspect history.`),
		mcplib.WithString("team",
			mcplib.Description("Filter by team/tenant name"),
		),
		mcplib.WithString("service",
			mcplib.Description("Filter by service name"),
		),
		mcplib.WithString("status",
			mcplib.Description("Filter by status: active, open, analyzing, fix_proposed, resolved, suppressed, acknowledged (default: active = any non-terminal)"),
		),
		mcplib.WithString("severity",
			mcplib.Description("Filter by severity: critical, warning, info"),
		),
		mcplib.WithString("limit",
			mcplib.Description("Maximum number of results (default: 20)"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		path := "/api/v1/incidents?"
		if v, ok := args["team"].(string); ok && v != "" {
			path += "tenant=" + url.QueryEscape(v) + "&"
		}
		if v, ok := args["service"].(string); ok && v != "" {
			path += "service=" + url.QueryEscape(v) + "&"
		}
		if v, ok := args["status"].(string); ok && v != "" {
			path += "status=" + url.QueryEscape(v) + "&"
		} else {
			// Default: anything the operator might still need to react to.
			// Empty filter would expose resolved+suppressed noise; "open" used
			// to be the default but missed analyzing/fix_proposed/acknowledged
			// which is where most live incidents actually sit.
			path += "status=active&"
		}
		if v, ok := args["severity"].(string); ok && v != "" {
			path += "severity=" + url.QueryEscape(v) + "&"
		}
		if v, ok := args["limit"].(string); ok && v != "" {
			path += "limit=" + url.QueryEscape(v) + "&"
		} else {
			path += "limit=20&"
		}
		path = strings.TrimRight(path, "&?")

		body, err := s.apiGet(ctx, path)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to list incidents: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolGetIncident() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_get_incident",
		mcplib.WithTitleAnnotation("Get Incident Detail"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription(`Get full details of an incident including evidence, analysis, and PR information.

Accepts a full incident ID or a unique prefix of at least 8 characters (Telegram
notifications show 8). A prefix that matches more than one incident is refused
with 409; retry with a longer prefix or the full ID.
Returns the incident with all collected evidence (logs, alerts, workflow data).

Also returns trace_id (the 32-hex trace to open in Tempo, then pivot to Loki) with
trace_source "reported" (sent by the producer) or "workflow_audit" (derived from the
failed workflow's submit audit record). When no trace id could be obtained,
trace_unavailable gives the reason. A missing trace_id means "not known", never
"no trace exists". trace_unavailable is "not_reported" when no trace can exist for
the incident's source; "not_derived_on_list" for an argo incident on a list
response (call this tool to resolve it); "not_derived" on a create, patch,
acknowledge or resolve response; or, when this tool ran the derivation and could
not produce a trace, one of "workflow_name_unknown", "audit_unavailable",
"audit_record_not_found", "audit_record_forbidden" or
"no_traceparent_in_audit_record".`),
		mcplib.WithString("id",
			mcplib.Required(),
			mcplib.Description("Incident ID (full ID, or a unique prefix of at least 8 characters; an ambiguous prefix is rejected)"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		id, err := req.RequireString("id")
		if err != nil {
			return mcplib.NewToolResultError(err.Error()), nil
		}
		body, err := s.apiGet(ctx, "/api/v1/incidents/"+url.PathEscape(id))
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to get incident %s: %v", id, err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolIncidentSummary() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_incident_summary",
		mcplib.WithTitleAnnotation("Incident Summary"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription(`Get aggregate counts of active incidents by status, severity, and type.

Useful for a quick overview of platform health. Excludes resolved and suppressed incidents.`),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		body, err := s.apiGet(ctx, "/api/v1/incidents/summary")
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to get incident summary: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolAcknowledgeIncident() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_acknowledge_incident",
		mcplib.WithTitleAnnotation("Acknowledge Incident"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(true),
		mcplib.WithDescription(`Mark an incident as acknowledged/reviewed.

Records the current user as the acknowledger. Use this when you've reviewed an incident
and want to signal that someone is aware of it.`),
		mcplib.WithString("id",
			mcplib.Required(),
			mcplib.Description("Incident ID (full ID, or a unique prefix of at least 8 characters; an ambiguous prefix is rejected)"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		id, err := req.RequireString("id")
		if err != nil {
			return mcplib.NewToolResultError(err.Error()), nil
		}
		body, err := s.apiPost(ctx, "/api/v1/incidents/"+url.PathEscape(id)+"/ack", nil)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to acknowledge incident %s: %v", id, err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

func (s *Server) toolResolveIncident() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_resolve_incident",
		mcplib.WithTitleAnnotation("Resolve Incident"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(true),
		mcplib.WithDescription(`Mark an incident as resolved.

Optionally provide a reason for the resolution. This closes the incident and records
the resolution timestamp.`),
		mcplib.WithString("id",
			mcplib.Required(),
			mcplib.Description("Incident ID (full ID, or a unique prefix of at least 8 characters; an ambiguous prefix is rejected)"),
		),
		mcplib.WithString("reason",
			mcplib.Description("Optional resolution reason"),
		),
	)

	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		id, err := req.RequireString("id")
		if err != nil {
			return mcplib.NewToolResultError(err.Error()), nil
		}
		params := make(map[string]string)
		if v, ok := args["reason"].(string); ok && v != "" {
			params["reason"] = v
		}
		body, err := s.apiPost(ctx, "/api/v1/incidents/"+url.PathEscape(id)+"/resolve", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to resolve incident %s: %v", id, err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}

	return tool, handler
}

// --- Prompts ---

// promptPlatformSkill exposes the platform skill catalog as a single generic
// prompt taking the skill name as an argument. The prompt list is global and
// built before any user authenticates, so enumerating the catalog as
// individual prompts would leak admin and platform-internal skill names to
// every client; access to skill content stays enforced by the REST handler.
func (s *Server) promptPlatformSkill() (mcplib.Prompt, server.PromptHandlerFunc) {
	prompt := mcplib.NewPrompt("platform-skill",
		mcplib.WithPromptDescription("Load a platform-wide skill from the GitOps catalog into the conversation. Use the mctl_list_platform_skills tool to discover skill names available to you."),
		mcplib.WithArgument("skill",
			mcplib.RequiredArgument(),
			mcplib.ArgumentDescription("Platform skill name, e.g. mctl-platform"),
		),
	)

	handler := func(ctx context.Context, req mcplib.GetPromptRequest) (*mcplib.GetPromptResult, error) {
		name := strings.TrimSpace(req.Params.Arguments["skill"])
		if name == "" {
			return nil, fmt.Errorf("missing required argument: skill")
		}
		body, err := s.apiGet(ctx, "/api/v1/platform-skills/"+url.PathEscape(name))
		if err != nil {
			return nil, fmt.Errorf("failed to read platform skill %q: %s", name, s.redactUpstream(err))
		}
		var skill struct {
			Metadata struct {
				Title       string `json:"title"`
				Description string `json:"description"`
			} `json:"metadata"`
			Content string `json:"content"`
		}
		if err := json.Unmarshal(body, &skill); err != nil {
			return nil, fmt.Errorf("failed to parse platform skill %q: %s", name, s.redactUpstream(err))
		}
		description := skill.Metadata.Description
		if description == "" {
			description = skill.Metadata.Title
		}
		return mcplib.NewGetPromptResult(description, []mcplib.PromptMessage{
			mcplib.NewPromptMessage(mcplib.RoleUser, mcplib.NewTextContent(skill.Content)),
		}), nil
	}

	return prompt, handler
}

// --- HTTP helpers ---

// effectiveToken returns the token from context (SSE mode) or falls back to s.apiToken (stdio mode).
func (s *Server) effectiveToken(ctx context.Context) string {
	if t := auth.TokenFromContext(ctx); t != "" {
		return t
	}
	return s.apiToken
}

func (s *Server) apiGet(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", s.apiURL+path, nil)
	if err != nil {
		return nil, err
	}
	return s.doRequest(req, s.effectiveToken(ctx))
}

// apiGetStatus is apiGet for a caller that must react to the STATUS rather
// than to an error string. doRequest collapses every >=400 into an error
// carrying the API's message and nothing else, which is right for tools that
// only report a failure — but the lifecycle read has to tell 503 ("the store
// did not answer; ownership is UNKNOWN") from 404 ("the store answered: it
// holds no record"), and those two are one sentence apart in the body and a
// whole decision apart in meaning.
func (s *Server) apiGetStatus(ctx context.Context, path string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", s.apiURL+path, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	if token := s.effectiveToken(ctx); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("reading response: %w", err)
	}
	return body, resp.StatusCode, nil
}

func (s *Server) apiPost(ctx context.Context, path string, body map[string]string) ([]byte, error) {
	return s.apiPostJSON(ctx, path, body)
}

func (s *Server) apiPostJSON(ctx context.Context, path string, body interface{}) ([]byte, error) {
	jsonBody, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", s.apiURL+path, strings.NewReader(string(jsonBody)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return s.doRequest(req, s.effectiveToken(ctx))
}

func (s *Server) apiDelete(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "DELETE", s.apiURL+path, nil)
	if err != nil {
		return nil, err
	}
	return s.doRequest(req, s.effectiveToken(ctx))
}

func (s *Server) doRequest(req *http.Request, token string) ([]byte, error) {
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}

	if resp.StatusCode >= 400 {
		var apiErr struct {
			Error   string `json:"error"`
			Code    string `json:"code"`
			Details struct {
				DecideURL string `json:"decide_url"`
			} `json:"details"`
		}
		if json.Unmarshal(body, &apiErr) == nil && apiErr.Error != "" {
			// A decide_page_required refusal (a DevLoop approval or a
			// proposal approve from a bearer token) is only useful with its
			// code and the decide page link the person must open, so both
			// are kept rather than reduced to the message.
			if apiErr.Code == "decide_page_required" {
				msg := apiErr.Code + ": " + apiErr.Error
				if apiErr.Details.DecideURL != "" {
					msg += " decide_url: " + apiErr.Details.DecideURL
				}
				return nil, fmt.Errorf("%s", msg)
			}
			return nil, fmt.Errorf("%s", apiErr.Error)
		}
		return nil, fmt.Errorf("API returned %d: %s", resp.StatusCode, string(body))
	}

	return body, nil
}

// extractStringParams flattens tool arguments into the string map the REST
// layer takes. Every numeric and boolean parameter on this surface is
// advertised as a string, but clients that honour the intent of the
// parameter (limit, dry_run, ttl_hours) send a JSON number or boolean.
// Dropping those silently turned `dry_run: true` into "flag absent" and
// `limit: 5` into "no limit", so scalars are coerced to the text a string
// client would have sent. Values that are not scalars (objects, arrays,
// null) are still dropped: they have no faithful single-string form.
func extractStringParams(args map[string]any) map[string]string {
	result := make(map[string]string, len(args))
	for k, v := range args {
		switch t := v.(type) {
		case string:
			result[k] = t
		case bool:
			result[k] = strconv.FormatBool(t)
		case float64:
			result[k] = strconv.FormatFloat(t, 'f', -1, 64)
		case float32:
			result[k] = strconv.FormatFloat(float64(t), 'f', -1, 32)
		case int:
			result[k] = strconv.Itoa(t)
		case int64:
			result[k] = strconv.FormatInt(t, 10)
		case json.Number:
			result[k] = t.String()
		}
	}
	return result
}

func stringArg(req mcplib.CallToolRequest, name string) string {
	if value, ok := req.GetArguments()[name].(string); ok {
		return value
	}
	return ""
}

// requireConfirm checks that args["confirm"] == "yes" (case-insensitive).
// Returns an instructive error result if not confirmed, nil if confirmed.
func requireConfirm(args map[string]any, subject string) *mcplib.CallToolResult {
	confirm, _ := args["confirm"].(string)
	if strings.EqualFold(strings.TrimSpace(confirm), "yes") {
		return nil
	}
	return mcplib.NewToolResultError(fmt.Sprintf(
		"Confirmation required to %s.\n\n"+
			"This action cannot be undone. Before retrying:\n"+
			"1. Show the user exactly what will happen\n"+
			"2. Ask them to explicitly say \"yes\"\n"+
			"3. Call this tool again with confirm=\"yes\"",
		subject,
	))
}

// ─── mctl-agents triggers ─────────────────────────────────────────────
// Six admin-only tools that drive the mctl-agents pipeline (proactive
// platform R&D — researcher → analyst → spec-writer per service, plus a
// mentor weekly digest, plus a Tier 2 implementer that opens PRs from
// accepted proposals, plus a Tier 3 shepherd that drives those PRs to
// merge). Three of them submit the same Argo ClusterWorkflowTemplate
// `mctl-agents-run` with different `mode` parameters;
// `mctl_trigger_implementer` submits the separate `mctl-agents-implement`
// template (RiskMedium — opens PRs in sibling repos);
// `mctl_trigger_shepherd` submits the separate `mctl-agents-shepherd`
// template (RiskMedium — drives review fix loops and merges PRs);
// `mctl_list_recent_agent_runs` lists recent runs.

func (s *Server) toolTriggerAgentsRun() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_trigger_agents_run",
		mcplib.WithTitleAnnotation("Run mctl-agents (full)"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Trigger a full mctl-agents run — every service-agent (researcher → analyst → spec-writer in parallel) followed by the mentor weekly digest. Same as the weekly Saturday 00:00 UTC cron, on demand.

Cost: ~$10 against the Claude Pro/Max subscription (no Console billing).
Duration: ~15 minutes.
Result: a chore(agents) commit lands in mctl-gitops main under platform-gitops/agents-state/.

Admin-only. Returns workflow_name; poll mctl_get_workflow_status(workflow_name) or mctl_list_recent_agent_runs to track progress.`),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		body, err := s.apiPost(ctx, "/api/v1/operations/mctl-agents-run/execute", map[string]string{})
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to trigger agents run: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolTriggerMentorOnly() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_trigger_mentor_only",
		mcplib.WithTitleAnnotation("Run mctl-agents (mentor only)"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Trigger mentor only — re-aggregates the existing per-service proposals into a fresh weekly digest. Skips the expensive service-agent runs. Useful after manually triaging proposals when you want the digest to reflect updated state.

Cost: ~$1.
Duration: ~2 minutes.
Result: only platform-gitops/agents-state/_mentor/digest/<YYYY-WNN>.md is rewritten in mctl-gitops main.

Admin-only. Returns workflow_name.`),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		body, err := s.apiPost(ctx, "/api/v1/operations/mctl-agents-mentor-only/execute", map[string]string{})
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to trigger mentor: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolTriggerSingleService() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_trigger_single_service",
		mcplib.WithTitleAnnotation("Run mctl-agents (single service)"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Trigger one service-agent only (no mentor). Useful after a large change in a specific repo when you want fresh proposals for that service without paying for a full pipeline run.

Cost: ~$1.50.
Duration: ~7 minutes.
Result: only that service's inbox/ and proposals/ are updated in mctl-gitops main.

Admin-only. Returns workflow_name.`),
		mcplib.WithString("service",
			mcplib.Required(),
			mcplib.Description("Which service-agent to run"),
			mcplib.Enum(operations.MctlAgentsSingleServiceServices()...),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		params := extractStringParams(req.GetArguments())
		body, err := s.apiPost(ctx, "/api/v1/operations/mctl-agents-single-service/execute", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to trigger single service: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolTriggerIncidentResponder() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_trigger_incident_responder",
		mcplib.WithTitleAnnotation("Run mctl-agents incident responder"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Trigger the incident responder: diagnose TypeGeneric incidents stuck in status=analyzing (older than 30 minutes) and write auto-accepted proposals for the Tier 2 implementer, then resolve the incident. Same as the every-30-minute cron (15,45 * * * * UTC), on demand.

Cost: ~$2 (subscription quota), max 5 incidents per run.
Duration: variable, up to ~10 minutes.
Result: proposal directories (requirements/design/tasks.md + .status.yaml status=accepted) land in mctl-gitops main under platform-gitops/agents-state/<service>/proposals/incident-<id>/, and matched incidents are resolved.

Admin-only. Returns workflow_name; poll mctl_get_workflow_status or mctl_list_recent_agent_runs for progress.`),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		body, err := s.apiPost(ctx, "/api/v1/operations/mctl-agents-incidents/execute", map[string]string{})
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to trigger incident responder: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolTriggerImplementer() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_trigger_implementer",
		mcplib.WithTitleAnnotation("Run mctl-agents Tier 2 implementer"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Trigger Tier 2 implementer for at most one accepted proposal. Before any model call it queries GitHub for the deterministic feat/agents-<slug> branch and canonical PR. Existing open/merged/closed results are reconciled without spending model quota. Only when no prior result exists does it run the sub-agent, push the branch, and open a PR.

Failures and no-commit results move to needs-triage and are not retried automatically. Retry requires an operator-reviewed GitOps change moving that one proposal back to accepted.

Cost: at most one model attempt per invocation.
Duration: variable, typically 1-10 minutes per proposal.
Result: a reconciled existing result or at most one new PR, plus a durable .status.yaml projection.

Optional service/slug filters narrow the run scope. There is no force or unbounded batch mode.

Admin-only. Returns workflow_name; poll mctl_get_workflow_status or mctl_list_recent_agent_runs for progress.`),
		mcplib.WithString("service",
			mcplib.Description("Optional. Filter to one service. Leave empty to consider all services."),
			mcplib.Enum(operations.MctlAgentsServiceEnum()...),
		),
		mcplib.WithString("slug",
			mcplib.Description("Optional. Filter to one proposal slug (across services unless service is also set)."),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		params := extractStringParams(req.GetArguments())
		body, err := s.apiPost(ctx, "/api/v1/operations/mctl-agents-implement/execute", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to trigger implementer: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolTriggerShepherd() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_trigger_shepherd",
		mcplib.WithTitleAnnotation("Run mctl-agents Tier 3 PR shepherd"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Trigger Tier 3 PR shepherd to drive an existing implementer-PR through codex review fix loops to merge.

The shepherd reads .status.yaml entries with status in {implementing, review-fixing}, evaluates decide() against the linked PR's codex review state, and may invoke the implementer with --review-feedback or merge the PR with --match-head-commit.

Cost: ~$1-5 per proposal (subscription quota).
Duration: 1-10 minutes per proposal.
Result: either a follow-up commit on the implementer's branch (review-fixing transition) or a merged PR + .status.yaml=merged.

Admin-only. Returns workflow_name; poll mctl_get_workflow_status or mctl_list_recent_agent_runs for progress.`),
		mcplib.WithString("service",
			mcplib.Description("Optional. Filter to one service. Leave empty to consider all services."),
			// `mctl-agents` is intentionally INCLUDED here, mirroring the
			// Tier 2 implementer's allowlist (which added mctl-agents in
			// mctlhq/mctl-agents PR #11). The implementer produces PRs in
			// the agents repo itself for self-improvement (e.g. the Tier 3
			// shepherd PRs); the shepherd must drive those to merge too.
			// Keep aligned with internal/operations/registry.go entry for
			// `mctl-agents-shepherd` and with the implementer's enum.
			mcplib.Enum(operations.MctlAgentsServiceEnum()...),
		),
		mcplib.WithString("slug",
			mcplib.Description("Optional. Filter to one proposal slug (across services unless service is also set)."),
		),
		mcplib.WithString("dry_run",
			mcplib.Description("Set to 'true' to evaluate decide() for every matched proposal and print the decision WITHOUT calling the implementer or merging anything. Default 'false'."),
			mcplib.Enum("true", "false"),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		params := extractStringParams(req.GetArguments())
		body, err := s.apiPost(ctx, "/api/v1/operations/mctl-agents-shepherd/execute", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to trigger shepherd: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolTriggerReconcile() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_trigger_reconcile",
		mcplib.WithTitleAnnotation("Run mctl-agents reconcile sweep"),
		// Not purely read-only: for a proposal whose .status.yaml lost its
		// pr field, reconcile may OPEN the canonical PR for an
		// already-pushed branch (allow_pr_create=not dry_run). It never
		// runs a model or merges, but it can create a PR, matching why
		// toolTriggerShepherd and toolTriggerImplementer both set this hint.
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Reconcile pass: read canonical GitHub PR state for every non-terminal proposal and project it onto platform-gitops/agents-state/<service>/proposals/<slug>/.status.yaml (merged PR -> merged, closed-unmerged -> rejected, conflicted open PR -> needs-triage).

Discovers canonical feat/agents-* PRs even when .status.yaml lost its pr field, and may open that one PR for a branch a prior attempt pushed before dying. Never runs a model, applies code fixes, or merges.

Cost: none (no model).
Duration: ~3-5 minutes for a full sweep.
Result: updated .status.yaml entries in mctl-gitops main, and possibly one newly opened PR per proposal missing its pr field.

Optional service filter narrows the sweep; dry_run=true prints every decision and writes nothing.

Admin-only.`),
		mcplib.WithString("service",
			mcplib.Description("Optional. Reconcile only this service. Leave empty to sweep every service."),
			mcplib.Enum(operations.MctlAgentsServiceEnum()...),
		),
		mcplib.WithString("dry_run",
			mcplib.Description("Set to 'true' to print every would-be flip without writing .status.yaml or opening any PR. Default 'false'."),
			mcplib.Enum("true", "false"),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		params := extractStringParams(req.GetArguments())
		body, err := s.apiPost(ctx, "/api/v1/operations/mctl-agents-reconcile/execute", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to trigger reconcile: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

// ─── Cloudflare MCP portal ────────────────────────────────────────────
// One admin-only tool, and it dispatches rather than applies. The portal's
// upstream OAuth registration -- endpoints, client, and above all the SCOPE
// the portal asks each upstream for -- is described in mctl-gitops as OpenTofu
// at infrastructure/cloudflare/portal/ and applied by
// .github/workflows/cloudflare-apply.yml there. The root is pinned on this
// side: that workflow applies whichever root its input names, so letting a
// caller choose would make this "apply any Cloudflare root".
//
// The Cloudflare write token is an environment secret on that repository's
// `cloudflare-apply` environment, issued only to a job that requests the
// environment and only after a required reviewer approves it. mctl-api holds
// no Cloudflare credential and this tool does not give it one: it starts the
// run, a human reads the plan the run publishes, and a human approves the
// write. Calling this tool cannot change Cloudflare on its own, which is the
// property that makes it safe to expose at all.

func (s *Server) toolTriggerPortalServerAuthApply() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_trigger_portal_server_auth_apply",
		mcplib.WithTitleAnnotation("Apply Cloudflare MCP portal server auth"),
		mcplib.WithReadOnlyHintAnnotation(false),
		// Not destructive: this call writes nothing anywhere. It queues a
		// GitHub Actions run whose first job only reads Cloudflare and
		// publishes a comparison, and whose second job cannot start until a
		// human approves it on a protected environment. Same classification
		// as mctl_trigger_agents_run, and for the same reason -- what it
		// starts is gated, not what it does.
		mcplib.WithDestructiveHintAnnotation(false),
		// Each call starts another run. Harmless (the apply is a rewrite of
		// the same committed blob) but not a no-op, and every run costs a
		// reviewer another approval to dismiss.
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Dispatch mctl-gitops' cloudflare-apply.yml on infrastructure/cloudflare/portal: apply the committed OAuth registration of the Cloudflare MCP portal's upstream servers (issuer/authorization/token/revocation endpoints, client registration, and the scope the portal requests).

Nothing is written to Cloudflare by this call. The run's plan job publishes an OpenTofu plan for infrastructure/cloudflare/portal; the apply job then waits for a required reviewer on the cloudflare-apply environment. Read the plan in the run before approving.

Use it when the committed configuration has changed (a scope was widened or narrowed) or when the nightly drift check reported that the live registration no longer matches it. To change WHAT is applied, open a pull request against infrastructure/cloudflare/portal/mcp-servers.tf — this tool only applies what is already on main.

After an apply, the upstream must be signed out and back in in the portal: a refresh is intersected with the family's original grant, so a new scope does not reach a live session.

Admin-only. Returns a link to the workflow's run list — the dispatch API returns no run id, because at that moment the run does not exist yet.`),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		// No parameters and no body from the caller. The one input the
		// workflow does take -- which OpenTofu root to apply -- is pinned
		// server-side, because cloudflare-apply.yml will apply whichever root
		// it is given, the Cloudflare zone roots included.
		body, err := s.apiPost(ctx, "/api/v1/cloudflare/portal/server-auth/apply", map[string]string{})
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to dispatch portal server-auth apply: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolTriggerApprove() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_trigger_approve",
		mcplib.WithTitleAnnotation("Approve mctl-agents proposal (break-glass only)"),
		// Destructive: authorizes the Tier 2 implementer to spend a model
		// attempt and open a PR for the approved proposal, same class as
		// toolTriggerImplementer and toolTriggerShepherd.
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(true),
		mcplib.WithDescription(`Break-glass only: flip platform-gitops/agents-state/<service>/proposals/<slug>/.status.yaml from proposed to accepted via a gitops commit, recording the approver identity. This tool does not approve a proposal on a normal server.

A proposal is approved on the DevLoop decide page only (owner decision 2026-11-18): a bearer token cannot prove a person decided, because AI clients hold it too. So this call is refused with 403 decide_page_required unless the server's break-glass DEVLOOP_BEARER_APPROVE_ENABLED is on, and even then only for a human admin acting directly. The refusal names the proposal's DevLoop workflow_id and, when its grant is pending and the page is enabled, the decide_url.

To get a proposal approved: call mctl_get_dev_loop_approval for its DevLoop, give the person its decide_url and ask them to open it. The page has them sign in fresh to ZITADEL with a second factor and approve or reject there; the DevLoop then flips the proposal itself. Do not open the link for them, never call this tool on your own initiative, and never to relay a "yes", "approve" or "go ahead" typed in chat.

Under the break-glass this is the automated form of the old manual .status.yaml edit; the Tier 2 implementer only picks up accepted proposals. Idempotent on already-accepted proposals; any other status fails. It is distinct from mctl_approve_dev_loop, which signals a running Temporal DevLoopWorkflow; for a proposal with a live DevLoopWorkflow, calling this operation would race the DevLoop's own approve, though it is idempotent if it lands on an already-accepted proposal.

The approver parameter is optional: if omitted, the server defaults it to the authenticated caller's identity.

expected_content_digest is required: the digest of the proposal content you reviewed. Compute it from the reviewed commit of mctl-gitops with scripts/proposal-content-digest.py --rev <commit> platform-gitops/agents-state/<service>/proposals/<slug>. The flip refuses content that no longer hashes to it; a call without it is refused with approval_content_unbound, a malformed one with approval_content_digest_malformed, and nothing is submitted.

Cost: none (no model).
Duration: <1 minute.
Result: under the break-glass, .status.yaml for the one named proposal flips to accepted in mctl-gitops main.

Human admins only, acting directly, and only under the break-glass; a service or agent credential is refused either way.`),
		mcplib.WithString("service",
			mcplib.Required(),
			mcplib.Description("Service owning the proposal."),
			mcplib.Enum(operations.MctlAgentsServices()...),
		),
		mcplib.WithString("slug",
			mcplib.Required(),
			mcplib.Description("Proposal slug (directory name under proposals/), e.g. issue-42-fix-foo."),
		),
		mcplib.WithString("approver",
			mcplib.Description("Optional. Identity of whoever approved (recorded in .status.yaml and the commit message). Defaults to the authenticated caller's identity if omitted."),
		),
		mcplib.WithString("expected_content_digest",
			mcplib.Required(),
			mcplib.Description("The digest of the proposal content you reviewed, sha256:<64 lowercase hex>. Compute it with mctl-gitops scripts/proposal-content-digest.py."),
			mcplib.Pattern(`^sha256:[0-9a-f]{64}$`),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		params := extractStringParams(req.GetArguments())
		body, err := s.apiPost(ctx, "/api/v1/operations/mctl-agents-approve/execute", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to trigger approve: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolTriggerIssue() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_trigger_issue",
		mcplib.WithTitleAnnotation("Run mctl-agents issue-investigator"),
		// Not destructive: the investigator only writes a proposal and posts
		// an issue comment. It opens no PR and merges nothing — the proposal
		// stops at status=proposed for human approval.
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Trigger the mctl-agents issue-investigator to turn a GitHub issue into a spec-driven proposal.

Given a GitHub issue URL under the mctlhq org, the investigator reads the issue, clones the target repo read-only to ground the design in real code, and writes requirements.md / design.md / tasks.md plus a .status.yaml (status=proposed) under platform-gitops/agents-state/<service>/proposals/<slug>/. It then comments the proposal link back on the issue.

The proposal stops at status=proposed and awaits human approval — a person approves it on the DevLoop decide page (hand them the decide_url from mctl_get_dev_loop_approval; the DevLoop then flips .status.yaml to 'accepted') before the Tier 2 implementer (mctl_trigger_implementer) picks it up. No PR is opened by this step.

Only when the server runs with MCTL_SUBMIT_CREATES_EXECUTION=on (off by default): the server first records the run as an execution of the issue's work item (opening the item if the issue has none) and passes its ids to the workflow; if that cannot be done nothing is submitted, and a second trigger while the issue's previous run is still open is refused (409 execution_active). With the switch off, the run is submitted without a server-created execution.

Cost: ~$3 (subscription quota).
Duration: ~5-10 minutes.
Result: a new proposal directory committed to mctl-gitops main, plus a comment on the issue.

Admin-only. Returns workflow_name; poll mctl_get_workflow_status or mctl_list_recent_agent_runs for progress.

Set use_temporal=true to route through the dev-workflow control plane's Temporal deployment instead (plan phase 4) — a durable DevLoopWorkflow that pins a registry-resolved agent version, then waits for a signalled approval (POST /api/v1/agents/dev-loop/{workflow_id}/approve) before running the implementer, rather than requiring a separate mctl_trigger_implementer call against a gitops .status.yaml flip. Defaults to false (the direct-Argo path this tool has always used) until that slice is proven in production. Requires the server's Temporal client to be configured — returns 503 otherwise.

The Temporal start is idempotent on the workflow id dev-loop-mctlhq-{repo}-{issue}: calling this again for an issue that already has a DevLoopWorkflow does not duplicate a running one or restart a closed one. The one exception is a loop an operator abandoned (mctl_abandon_dev_loop) before it reached the implement step: then a new run starts on the same workflow id, re-investigates the issue, and the response says outcome restarted_after_abandon with the abandoned run as previous_run_id. The response's started field says whether anything new was actually submitted this call; started:false means nothing was — check the existing execution's run_id and status (also in the response) with mctl_get_dev_loop rather than assuming a fresh run began.`),
		mcplib.WithString("issue_url",
			mcplib.Required(),
			mcplib.Description("Full GitHub issue URL under the mctlhq org, e.g. https://github.com/mctlhq/mctl-telegram/issues/123"),
		),
		mcplib.WithBoolean("use_temporal",
			mcplib.Description("Start a durable DevLoopWorkflow on Temporal instead of submitting the investigate CWFT directly. Defaults to false."),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		if useTemporal, ok := req.GetArguments()["use_temporal"].(bool); ok && useTemporal {
			body, err := s.apiPostJSON(ctx, "/api/v1/agents/dev-loop/start", map[string]interface{}{
				"issue_url": stringArg(req, "issue_url"),
			})
			if err != nil {
				return mcplib.NewToolResultError(fmt.Sprintf("Failed to start dev-loop workflow: %v", err)), nil
			}
			return mcplib.NewToolResultText(string(body)), nil
		}
		params := extractStringParams(req.GetArguments())
		body, err := s.apiPost(ctx, "/api/v1/operations/mctl-agents-investigate/execute", params)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to trigger issue-investigator: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolApproveDevLoop() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_approve_dev_loop",
		mcplib.WithTitleAnnotation("Approve a DevLoopWorkflow"),
		// Not destructive: it unblocks a workflow that is itself scoped and
		// reviewable — it does not delete or overwrite anything.
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Re-send the durable Temporal "approve" signal for a DevLoopWorkflow grant a person ALREADY approved on the DevLoop decide page. This tool does not decide a DevLoop approval.

A DevLoop approval is decided on the DevLoop decide page only (owner decision 2026-11-18): a bearer token cannot prove a person decided, because AI clients hold it too. So this call is refused with 403 decide_page_required when it would decide -- approve a pending grant, or record an approval for a loop with no grant -- unless the server's break-glass DEVLOOP_BEARER_APPROVE_ENABLED is on. The refusal carries details.decide_url when the grant is pending and the page is enabled.

To get a proposal decided: call mctl_get_dev_loop_approval, give the person its decide_url and ask them to open it. The page has them sign in fresh to ZITADEL with a second factor and approve or reject there. Do not open the link for them, and never relay a "yes", "approve" or "go ahead" typed in chat: a chat message is not a signed-in decision. Without a decide_url the grant is not pending or the page is not enabled on this server; say so instead of trying to approve.

The one remaining use: the grant is already in state "approved" (decided on the page) but the run did not get the signal, for example because the signal failed after the decision was recorded. Then this call re-sends the grant's approval_ref and decides nothing; bind it with approval.decided_context_digest as binding_context_digest.

This calls the same handler/path as the REST endpoint (POST /api/v1/agents/dev-loop/{workflow_id}/approve) and the Temporal CLI signal — it does NOT start a new workflow, and it does NOT edit a proposal's .status.yaml directly.

This is distinct from the standalone mctl-agents-approve REST operation (mctl_trigger_approve), which directly mutates a proposal's .status.yaml outside DevLoop's ownership and, like a bearer decision here, is refused with 403 decide_page_required unless the break-glass is on. Use this tool only for workflow_ids returned by mctl_trigger_issue with use_temporal=true or by mctl_get_workflow_status for a dev-loop-* workflow.

To approve with amendments, edit the proposal's requirements.md, design.md or tasks.md on mctl-gitops main through a PR before approving. The edit supersedes the pending grant, and the loop asks for a decision on the new one; approve that, and the implementer works from the amended files. The reason argument does not carry amendments, and neither does an @MCTL reinvestigate comment (mctlhq/mctl-agents#729).

Human admins only, acting directly: a service or agent credential is refused 403 (mctl-api#571), break-glass or not. Requires the server's Temporal client to be configured — returns 503 otherwise.`),
		mcplib.WithString("workflow_id",
			mcplib.Required(),
			mcplib.Description("The DevLoopWorkflow's Temporal workflow ID, e.g. dev-loop-mctlhq-mctl-telegram-296."),
		),
		// No `approver` argument on purpose: the approver is the authenticated
		// caller, established by the credential this call is made with, and
		// the endpoint rejects a body that tries to set it (gitops#986).
		mcplib.WithString("reason",
			mcplib.Description("Optional. Free-text reason for the approval, recorded on the signal payload and in the audit log for audit only. The implementer never sees it, so it cannot carry amendments."),
		),
		// The optional binding (mctl-api#869): all three or none.
		mcplib.WithString("binding_approval_ref",
			mcplib.Description("Optional binding. The aar_ id of the grant you were shown (approval.id from mctl_get_dev_loop_approval). Send all three binding_* arguments or none; only that grant is decided, never the newest."),
		),
		mcplib.WithString("binding_context_digest",
			mcplib.Description("Optional binding. decision_context.context_digest of that grant at render time, as mctl_get_dev_loop_approval returns it."),
		),
		mcplib.WithString("binding_content_digest",
			mcplib.Description("Optional binding. The grant's artifact_hash (proposal content digest) at render time: approval.artifact_hash from mctl_get_dev_loop_approval."),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		workflowID := stringArg(req, "workflow_id")
		body := map[string]interface{}{}
		if reason := stringArg(req, "reason"); reason != "" {
			body["reason"] = reason
		}
		ref, cd, ct := stringArg(req, "binding_approval_ref"), stringArg(req, "binding_context_digest"), stringArg(req, "binding_content_digest")
		if ref != "" || cd != "" || ct != "" {
			// A partial binding is sent as is: the API refuses it with
			// 422 approval_binding_missing.
			body["binding"] = map[string]interface{}{"approval_ref": ref, "context_digest": cd, "content_digest": ct}
		}
		respBody, err := s.apiPostJSON(ctx, "/api/v1/agents/dev-loop/"+url.PathEscape(workflowID)+"/approve", body)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to approve dev-loop workflow: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(respBody)), nil
	}
	return tool, handler
}

func (s *Server) toolAbandonDevLoop() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_abandon_dev_loop",
		mcplib.WithTitleAnnotation("Abandon a DevLoopWorkflow"),
		// Destructive: it ends a running loop, and the run it ends is never
		// resumed: mctl_trigger_issue(use_temporal=true) can only start a NEW
		// run on the same workflow id, and only for a loop abandoned before
		// the implement step (mctl-api#640). Idempotent: a repeat against a
		// finished execution only reports its final status.
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(true),
		mcplib.WithDescription(`Gracefully end an EXISTING DevLoopWorkflow execution by sending its durable Temporal "abandon" signal (mctl-agents#420).

Use it for a loop that must not continue — typically one parked at the approval gate for a proposal that will never be approved. The workflow ends at its next observation point (the approval park observes it) and records "abandoned: <reason>" as its result. Unlike a Temporal terminate, it keeps the workflow's own cleanup, which releases the lifecycle-ownership row.

Wraps POST /api/v1/agents/dev-loop/{workflow_id}/abandon. Returns outcome "signalled" for a running execution (status still reads "Running" at that moment; poll mctl_get_dev_loop for the terminal status) or "already_finished" with the final status for one that had already ended, in which case nothing is signalled. A 404 means no DevLoopWorkflow exists under that id. A 409 means the run that was looked at ended and a new run took the id before the signal; the new run was not abandoned, so call again if it should be. Who abandoned the loop is the authenticated caller, not an argument.

This does not edit the proposal's .status.yaml.

Admin-only. Requires the server's Temporal client to be configured — returns 503 otherwise.`),
		mcplib.WithString("workflow_id",
			mcplib.Required(),
			mcplib.Description("The DevLoopWorkflow's Temporal workflow ID, e.g. dev-loop-mctlhq-mctl-telegram-296."),
		),
		mcplib.WithString("reason",
			mcplib.Required(),
			mcplib.Description("Why the loop is being ended, e.g. \"superseded by mctl-gitops#1363\". Recorded on the signal and in the workflow's result."),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		workflowID := strings.TrimSpace(stringArg(req, "workflow_id"))
		reason := strings.TrimSpace(stringArg(req, "reason"))
		if workflowID == "" {
			return mcplib.NewToolResultError("missing required argument: workflow_id"), nil
		}
		if reason == "" {
			return mcplib.NewToolResultError("missing required argument: reason"), nil
		}
		respBody, err := s.apiPostJSON(ctx, "/api/v1/agents/dev-loop/"+url.PathEscape(workflowID)+"/abandon",
			map[string]interface{}{"reason": reason})
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to abandon dev-loop workflow: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(respBody)), nil
	}
	return tool, handler
}

func (s *Server) toolGetDevLoop() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_get_dev_loop",
		mcplib.WithTitleAnnotation("Describe a DevLoopWorkflow"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription(`Read-only liveness check for a DevLoopWorkflow: is there a live loop for this issue, and is it still running?

Wraps GET /api/v1/agents/dev-loop/{workflow_id} (mctl-api#244) — no side effects, unlike mctl_approve_dev_loop or mctl_trigger_issue with use_temporal=true. Use this BEFORE deciding how to approve a proposal: a hand-edited .status.yaml is invisible to a workflow already parked on the approve signal (wait_condition has no timeout, so the loop then waits forever), and re-signalling approve on an already-accepted proposal is not a safe probe either — the standalone mctl-agents-approve operation treats it as an idempotent no-op and can send an already-approved proposal straight into the implementer.

Returns: workflow_id, status (Temporal's short execution status — "Running", "Completed", "Failed", "Canceled", "Terminated", "ContinuedAsNew", "TimedOut", or "Unknown"), shepherd_in_loop (whether this specific execution ticks its own PR shepherd; only meaningful while status is "Running"), and shepherd_in_loop_known.

Read shepherd_in_loop_known before acting on shepherd_in_loop=false. While status is "Running", that false means either a live execution declining to shepherd or a query that did not complete (an old worker, an outage, a timeout); shepherd_in_loop_known=false is the second — the value is false and the answer is unknown. For a finished execution the false is derived from the status and known is true: a Completed workflow definitively is not ticking a shepherd. When status is "Unknown" — this route's own answer for an execution status it could not determine — known is false: nothing was determined, so the false is derived from nothing. For deciding whether the cron should sweep the distinction does not matter; for comparing this answer against anything else it does.

This does not distinguish which step a Running execution is on (investigating vs. parked at approval vs. implementing) — it answers "is a loop alive for this issue", not "what is it doing right now". A 404 means no DevLoopWorkflow was ever started for this workflow_id (or it aged out of retention) — the proposal, if one exists, predates use_temporal and its .status.yaml can be edited directly.

Admin-only. Requires the server's Temporal client to be configured — returns 503 otherwise.`),
		mcplib.WithString("workflow_id",
			mcplib.Description("The DevLoopWorkflow's Temporal workflow ID, e.g. dev-loop-mctlhq-mctl-telegram-296. Provide this or issue_url, not both."),
		),
		mcplib.WithString("issue_url",
			mcplib.Description("Full GitHub issue URL under the mctlhq org, e.g. https://github.com/mctlhq/mctl-telegram/issues/123 — the workflow_id is derived from it (dev-loop-mctlhq-{repo}-{issue}). Provide this or workflow_id, not both."),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		workflowID := strings.TrimSpace(stringArg(req, "workflow_id"))
		issueURL := strings.TrimSpace(stringArg(req, "issue_url"))
		switch {
		case workflowID != "" && issueURL != "":
			return mcplib.NewToolResultError("provide workflow_id or issue_url, not both"), nil
		case workflowID == "" && issueURL == "":
			return mcplib.NewToolResultError("missing required argument: workflow_id or issue_url"), nil
		case issueURL != "":
			derived, err := temporalclient.WorkflowIDForIssueURL(issueURL)
			if err != nil {
				return mcplib.NewToolResultError(fmt.Sprintf("invalid issue_url: %v", err)), nil
			}
			workflowID = derived
		}
		body, err := s.apiGet(ctx, "/api/v1/agents/dev-loop/"+url.PathEscape(workflowID))
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to describe dev-loop workflow: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolGetDevLoopApproval() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_get_dev_loop_approval",
		mcplib.WithTitleAnnotation("Read a DevLoopWorkflow's approval grant"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription(`Read-only: the approval grant a bound mctl_approve_dev_loop of this DevLoopWorkflow would decide, so a reviewer can verify what they are about to bind to. Wraps GET /api/v1/agents/dev-loop/{workflow_id}/approval (mctl-api#936). It decides nothing and sends no signal.

Returns: workflow_id, approval (id, state, artifact_hash, expires_at and the rest of the grant), decision_context (context_digest, context_complete, missing_fields) and, while the grant is pending and the DevLoop decide page is enabled, decide_url. This is the newest grant of the run's one open execution, in any state; superseded grants are not returned because they cannot be decided.

The binding_* arguments of mctl_approve_dev_loop come from here: binding_approval_ref = approval.id, binding_context_digest = decision_context.context_digest, binding_content_digest = approval.artifact_hash. A parked loop can supersede its grant at any time, so read it right before deciding; only a grant in state "pending" with context_complete true can be newly approved. For a grant already in state "approved" (re-sending after a lost signal), the approve compares against the digest recorded at the decision, so use approval.decided_context_digest as binding_context_digest there.

An error that says the grant state is UNKNOWN means the read failed, not that no grant is pending. Only the error that says no approval grant exists is proven absence.

decide_url is how a person decides this grant: give it to them and ask them to open it. The page has them sign in to ZITADEL fresh, with a second factor, and approve or reject exactly this grant. You do not decide: mctl_approve_dev_loop refuses to decide a pending grant (403 decide_page_required) unless the server's break-glass is on, and even then do not call it on your own initiative or to relay a "yes" from chat. No decide_url means the grant is not pending or the page is not enabled on this server.

A human admin reads every grant and the requesting service its own; everyone else is refused 403.`),
		mcplib.WithString("workflow_id",
			mcplib.Description("The DevLoopWorkflow's Temporal workflow ID, e.g. dev-loop-mctlhq-mctl-telegram-296. Provide this or issue_url, not both."),
		),
		mcplib.WithString("issue_url",
			mcplib.Description("Full GitHub issue URL under the mctlhq org, e.g. https://github.com/mctlhq/mctl-telegram/issues/123. The workflow_id is derived from it. Provide this or workflow_id, not both."),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		workflowID := strings.TrimSpace(stringArg(req, "workflow_id"))
		issueURL := strings.TrimSpace(stringArg(req, "issue_url"))
		switch {
		case workflowID != "" && issueURL != "":
			return mcplib.NewToolResultError("provide workflow_id or issue_url, not both"), nil
		case workflowID == "" && issueURL == "":
			return mcplib.NewToolResultError("missing required argument: workflow_id or issue_url"), nil
		case issueURL != "":
			derived, err := temporalclient.WorkflowIDForIssueURL(issueURL)
			if err != nil {
				return mcplib.NewToolResultError(fmt.Sprintf("invalid issue_url: %v", err)), nil
			}
			workflowID = derived
		}
		body, status, err := s.apiGetStatus(ctx, "/api/v1/agents/dev-loop/"+url.PathEscape(workflowID)+"/approval")
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Grant state is UNKNOWN, the read failed: %v", err)), nil
		}
		var parsed struct {
			Code     string `json:"code"`
			Error    string `json:"error"`
			Approval struct {
				ID string `json:"id"`
			} `json:"approval"`
		}
		decodeErr := json.Unmarshal(body, &parsed)
		switch {
		// Only the API's typed code is proven absence: a bare 404 can be a
		// server that does not have this route yet.
		case status == http.StatusNotFound && decodeErr == nil && parsed.Code == "approval_grant_missing":
			return mcplib.NewToolResultError("No approval grant exists to decide: " + parsed.Error), nil
		case status == http.StatusOK && decodeErr == nil && parsed.Approval.ID != "":
			return mcplib.NewToolResultText(string(body)), nil
		case status == http.StatusOK:
			return mcplib.NewToolResultError("Grant state is UNKNOWN: the API answered 200 without a readable grant."), nil
		case decodeErr == nil && parsed.Error != "":
			return mcplib.NewToolResultError(fmt.Sprintf("Grant state is UNKNOWN (HTTP %d): %s", status, parsed.Error)), nil
		}
		return mcplib.NewToolResultError(fmt.Sprintf("Grant state is UNKNOWN (HTTP %d).", status)), nil
	}
	return tool, handler
}

func (s *Server) toolListRecentAgentRuns() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_list_recent_agent_runs",
		mcplib.WithTitleAnnotation("Recent mctl-agents runs"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription(`List the most recent mctl-agents triggers (up to 10): scheduled cron runs and operator-initiated submissions, merged and sorted newest-first. Each item includes operation, mode, service (for single-service runs), status, who triggered it (user id or "cron"), timestamp, and a "source" field of "cron" or "operator" so the caller can distinguish autonomous schedule firings from manual triggers. If one of the two histories could not be read, the answer holds the other and names the missing one in "operatorHistoryError" or "cronHistoryError": the list is then not complete. Admin-only.`),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		body, err := s.apiGet(ctx, "/api/v1/agent-runs")
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to list agent runs: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

// agentRegistryEnvironmentEnum mirrors agentregistry.EnvironmentProduction /
// EnvironmentShadow — the only two environments the registry accepts in v1.
var agentRegistryEnvironmentEnum = []string{"production", "shadow"}

func (s *Server) toolCreateAgent() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_create_agent",
		mcplib.WithTitleAnnotation("Create Agent Definition"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Register a new agent definition in the agent registry (e.g. issue-investigator, implementer, shepherd). Required once per agent before any version can be published for it. Idempotent to call again with the same name is not guaranteed — check mctl_list_agent_versions first if unsure whether it already exists. Admin-only.`),
		mcplib.WithString("name",
			mcplib.Required(),
			mcplib.Description("Agent name, e.g. issue-investigator, implementer, shepherd, incident-responder, service-agent, mentor"),
		),
		mcplib.WithString("description",
			mcplib.Description("Human-readable description of what this agent does"),
		),
		mcplib.WithString("owner",
			mcplib.Description("Owning repo or team, e.g. mctl-agents"),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		body, err := s.apiPostJSON(ctx, "/api/v1/agents", map[string]interface{}{
			"name":        stringArg(req, "name"),
			"description": stringArg(req, "description"),
			"owner":       stringArg(req, "owner"),
		})
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to create agent definition: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolPublishAgentVersion() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_publish_agent_version",
		mcplib.WithTitleAnnotation("Publish Agent Version"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Publish an immutable version of an agent to the registry. The agent must already have a definition (mctl_create_agent). A published version can then be promoted to an environment with mctl_promote_agent. Admin-only.`),
		mcplib.WithString("agent_name",
			mcplib.Required(),
			mcplib.Description("Agent name, e.g. issue-investigator, implementer, shepherd, incident-responder, service-agent, mentor"),
		),
		mcplib.WithString("version",
			mcplib.Required(),
			mcplib.Description("Semver-ish version string for this publish, e.g. 1.22.0"),
		),
		mcplib.WithString("manifest_json",
			mcplib.Required(),
			mcplib.Description("The agent's AgentManifest (agents/_manifests/<agent>/agent.yaml) contents, as JSON or the raw YAML text"),
		),
		mcplib.WithString("git_sha",
			mcplib.Required(),
			mcplib.Description("mctl-agents commit SHA this version was published from"),
		),
		mcplib.WithString("image_repository",
			mcplib.Required(),
			mcplib.Description("Bare image repository this version runs under — no tag, no digest. The `version` field supplies the tag when the CWFT resolves it. e.g. ghcr.io/mctlhq/mctl-agents"),
		),
		mcplib.WithString("image_digest",
			mcplib.Description("Image digest, if known (sha256:...)"),
		),
		mcplib.WithString("prompt_hash",
			mcplib.Required(),
			mcplib.Description("Hash identifying the prompt content this version was published with"),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		agent := stringArg(req, "agent_name")
		body, err := s.apiPostJSON(ctx, "/api/v1/agents/"+url.PathEscape(agent)+"/versions", map[string]interface{}{
			"version":          stringArg(req, "version"),
			"manifest_json":    stringArg(req, "manifest_json"),
			"git_sha":          stringArg(req, "git_sha"),
			"image_repository": stringArg(req, "image_repository"),
			"image_digest":     stringArg(req, "image_digest"),
			"prompt_hash":      stringArg(req, "prompt_hash"),
		})
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to publish agent version: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolListAgentVersions() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_list_agent_versions",
		mcplib.WithTitleAnnotation("List Agent Versions"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription(`List every published version of an mctl-agents agent (e.g. issue-investigator, implementer, shepherd), newest first.

Each version is immutable and carries the manifest, git SHA, image reference, and prompt hash it was published with. Use this to find a version to pass to mctl_promote_agent. Admin-only.`),
		mcplib.WithString("agent_name",
			mcplib.Required(),
			mcplib.Description("Agent name, e.g. issue-investigator, implementer, shepherd, incident-responder, service-agent, mentor"),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		agent := stringArg(req, "agent_name")
		body, err := s.apiGet(ctx, "/api/v1/agents/"+url.PathEscape(agent)+"/versions")
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to list agent versions: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolListAgentAssets() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_list_agent_assets",
		mcplib.WithTitleAnnotation("List Agent Assets"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription(`Read-only merged index of agent assets: the registry catalog, gitops execution profiles, release intents, agent-platform policy catalogs and platform skills, with reverse references (which profiles use a skill, tool, policyRef or model-policy task). Each source reports status ok or unavailable; an unavailable source is null, never empty. Admin-only. The index carries no eligibility or grant semantics.`),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		body, err := s.apiGet(ctx, "/api/v1/agent-assets")
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to list agent assets: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolGetSyncWindows() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_get_sync_windows",
		mcplib.WithTitleAnnotation("Get Sync Windows"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription(`Read-only Argo CD sync windows CONFIGURED in one AppProject, its spec.syncWindows, whether open or closed right now (kind allow or deny, schedule, duration, time zone, applications, namespaces, clusters, manualSync) and, when application is given, whether that application may sync right now (canSync) with its active and assigned windows. A project whose spec has no syncWindows returns an empty list; a read Argo CD refused or could not answer is an error, never an empty list. Admin-only. Windows are changed only by a gitops pull request on the AppProject (spec.syncWindows); this tool cannot change them.`),
		mcplib.WithString("project",
			mcplib.Required(),
			mcplib.Description("Argo CD AppProject name, e.g. default, admins, labs"),
		),
		mcplib.WithString("application",
			mcplib.Description("Optional Argo CD Application name in that project, e.g. admins-mctl-api, to also get its canSync state"),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		query := url.Values{"project": {stringArg(req, "project")}}
		if app := stringArg(req, "application"); app != "" {
			query.Set("application", app)
		}
		body, err := s.apiGet(ctx, "/api/v1/sync-windows?"+query.Encode())
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to get sync windows: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolGetAgentPreflight() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_get_agent_preflight",
		mcplib.WithTitleAnnotation("Preflight Agent"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription(`Read-only preflight report: would this agent and profile pass the platform's CI-equivalent rules (budget and timeout ceilings, sandbox, known references, approval gates, capability discovery, binding lifecycle)? Give either environment, or definition_version and profile (optional profile_version). Resolves through the registry and falls back to the gitops profile, reporting which. Each check is pass, fail or unknown and names the CI rule it mirrors; unknown is never pass. Admin-only. This carries no eligibility semantics; validate-agent-platform.py in CI stays authoritative.`),
		mcplib.WithString("agent_name",
			mcplib.Required(),
			mcplib.Description("Agent name, e.g. issue-investigator, implementer, shepherd"),
		),
		mcplib.WithString("environment",
			mcplib.Enum(agentRegistryEnvironmentEnum...),
			mcplib.Description("Environment to preflight. Give this or definition_version+profile, not both."),
		),
		mcplib.WithString("definition_version",
			mcplib.Description("Explicit AgentDefinition version for a pin. Requires profile."),
		),
		mcplib.WithString("profile",
			mcplib.Description("ExecutionProfile name to pair with definition_version."),
		),
		mcplib.WithString("profile_version",
			mcplib.Description("Optional explicit ExecutionProfile version for the pin."),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		agent := stringArg(req, "agent_name")
		query := url.Values{}
		for _, k := range []string{"environment", "definition_version", "profile", "profile_version"} {
			if v := stringArg(req, k); v != "" {
				query.Set(k, v)
			}
		}
		path := "/api/v1/agents/" + url.PathEscape(agent) + "/preflight?" + query.Encode()
		body, err := s.apiGet(ctx, path)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to preflight agent: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

// agentPlatformAPIVersionEnum selects between the v1 agent_releases resolve
// path and the v1alpha2 ReleaseBinding resolve path in toolResolveAgent.
var agentPlatformAPIVersionEnum = []string{"v1", "v1alpha2"}

func (s *Server) toolResolveAgent() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_resolve_agent",
		mcplib.WithTitleAnnotation("Resolve Agent Release"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription(`Resolve which version of an agent is currently released to an environment.

This is the read path the dev-loop pipeline pins a version from at the start of a run. Returns 404 if no version has ever been promoted to that agent/environment pair. Admin-only.

api_version defaults to "v1" (the agent_versions/agent_releases resolve path — byte-identical to before this argument existed). Pass api_version="v1alpha2" to resolve through the ReleaseBinding layer instead: either the active binding for agent_name+environment, or an explicit pin via definition_version+profile (optionally profile_version — the highest published compatible version is used if omitted).`),
		mcplib.WithString("agent_name",
			mcplib.Required(),
			mcplib.Description("Agent name, e.g. issue-investigator, implementer, shepherd, incident-responder, service-agent, mentor"),
		),
		mcplib.WithString("environment",
			mcplib.Enum(agentRegistryEnvironmentEnum...),
			mcplib.Description("Environment to resolve. Required for api_version=v1, or for api_version=v1alpha2 when definition_version is not given."),
		),
		mcplib.WithString("api_version",
			mcplib.Enum(agentPlatformAPIVersionEnum...),
			mcplib.Description("Which resolve contract to use: v1 (agent_versions/agent_releases, default) or v1alpha2 (ReleaseBinding). Omit for the default v1 behaviour."),
		),
		mcplib.WithString("definition_version",
			mcplib.Description("v1alpha2 only: an explicit AgentDefinition version to resolve, instead of the active binding for environment. Requires profile."),
		),
		mcplib.WithString("profile",
			mcplib.Description("v1alpha2 only: the ExecutionProfile name to pair with definition_version for an explicit pin."),
		),
		mcplib.WithString("profile_version",
			mcplib.Description("v1alpha2 only: an explicit ExecutionProfile version for the pin. If omitted, the highest published version compatible with the definition's declared range is used."),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		agent := stringArg(req, "agent_name")
		environment := stringArg(req, "environment")
		apiVersion := stringArg(req, "api_version")

		if apiVersion == "v1alpha2" {
			definitionVersion := stringArg(req, "definition_version")
			profile := stringArg(req, "profile")
			profileVersion := stringArg(req, "profile_version")

			query := url.Values{}
			if definitionVersion != "" {
				query.Set("definition_version", definitionVersion)
				query.Set("profile", profile)
				if profileVersion != "" {
					query.Set("profile_version", profileVersion)
				}
			} else {
				query.Set("environment", environment)
			}
			path := "/api/v1/agents/" + url.PathEscape(agent) + "/bindings/resolve?" + query.Encode()
			body, err := s.apiGet(ctx, path)
			if err != nil {
				return mcplib.NewToolResultError(fmt.Sprintf("Failed to resolve agent binding: %v", err)), nil
			}
			return mcplib.NewToolResultText(string(body)), nil
		}

		// Default: byte-identical to the tool's behaviour before api_version
		// existed.
		path := "/api/v1/agents/" + url.PathEscape(agent) + "/resolve?environment=" + url.QueryEscape(environment)
		body, err := s.apiGet(ctx, path)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to resolve agent release: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolPromoteAgent() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_promote_agent",
		mcplib.WithTitleAnnotation("Promote Agent Version"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Promote a published agent version to an environment (production or shadow).

Takes effect for the next dev-loop run that resolves this agent/environment — in-flight runs keep whatever version they already pinned. Use mctl_list_agent_versions to find a version first. Records a promotion audit row. Admin-only.`),
		mcplib.WithString("agent_name",
			mcplib.Required(),
			mcplib.Description("Agent name, e.g. issue-investigator, implementer, shepherd, incident-responder, service-agent, mentor"),
		),
		mcplib.WithString("environment",
			mcplib.Required(),
			mcplib.Enum(agentRegistryEnvironmentEnum...),
			mcplib.Description("Environment to promote into"),
		),
		mcplib.WithString("version",
			mcplib.Required(),
			mcplib.Description("Published agent version to promote, from mctl_list_agent_versions"),
		),
		mcplib.WithString("reason",
			mcplib.Description("Why this version is being promoted, recorded in the audit log"),
		),
		mcplib.WithString("confirm",
			mcplib.Description("Type \"yes\" to confirm — only after showing the user what will happen and receiving explicit agreement."),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		if r := requireConfirm(args, fmt.Sprintf("promote agent %q to version %q in environment %q", args["agent_name"], args["version"], args["environment"])); r != nil {
			return r, nil
		}
		agent := stringArg(req, "agent_name")
		body, err := s.apiPostJSON(ctx, "/api/v1/agents/"+url.PathEscape(agent)+"/releases", map[string]interface{}{
			"environment": stringArg(req, "environment"),
			"version":     stringArg(req, "version"),
			"reason":      stringArg(req, "reason"),
		})
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to promote agent: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolListAgentExecutions() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_list_agent_executions",
		mcplib.WithTitleAnnotation("List Agent Executions"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription(`List durable execution records from DevLoopWorkflow runs (dev-workflow control plane, plan phase 4): which agent version actually ran, on which Argo workflow, with what result. Unlike mctl_list_recent_agent_runs (which reflects live/recently-completed Argo state and expires with the workflow object's TTL), these records persist independent of Argo. Admin-only.`),
		mcplib.WithString("agent_name",
			mcplib.Description("Filter to one agent, e.g. issue-investigator, implementer. Omit to list across every agent."),
		),
		mcplib.WithString("workflow_id",
			mcplib.Description("Filter to one Temporal workflow (all its recorded steps), e.g. dev-loop-mctlhq-mctl-telegram-296. Combines with agent_name (AND) when both are set."),
		),
		mcplib.WithNumber("limit",
			mcplib.Description("Max records to return, newest first. Defaults to 20, capped at 100."),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		path := "/api/v1/agents/executions?"
		query := url.Values{}
		if agent, ok := args["agent_name"].(string); ok && agent != "" {
			query.Set("agent", agent)
		}
		if workflowID, ok := args["workflow_id"].(string); ok && workflowID != "" {
			query.Set("workflow_id", workflowID)
		}
		if limit, ok := args["limit"].(float64); ok && limit > 0 {
			query.Set("limit", fmt.Sprintf("%d", int(limit)))
		}
		body, err := s.apiGet(ctx, path+query.Encode())
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to list agent executions: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolRollbackAgent() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_rollback_agent",
		mcplib.WithTitleAnnotation("Rollback Agent Release"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Roll an agent's release in an environment back to the version it had immediately before the current one.

Reads the most recent promotion audit row for this agent/environment and reverts to its from_version — no gitops PR, no redeploy. Fails if there is no prior promotion to roll back to. Admin-only.`),
		mcplib.WithString("agent_name",
			mcplib.Required(),
			mcplib.Description("Agent name, e.g. issue-investigator, implementer, shepherd, incident-responder, service-agent, mentor"),
		),
		mcplib.WithString("environment",
			mcplib.Required(),
			mcplib.Enum(agentRegistryEnvironmentEnum...),
			mcplib.Description("Environment to roll back"),
		),
		mcplib.WithString("reason",
			mcplib.Description("Why this rollback is happening, recorded in the audit log"),
		),
		mcplib.WithString("confirm",
			mcplib.Description("Type \"yes\" to confirm — only after showing the user what will happen and receiving explicit agreement."),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		if r := requireConfirm(args, fmt.Sprintf("roll back agent %q in environment %q to its prior version", args["agent_name"], args["environment"])); r != nil {
			return r, nil
		}
		agent := stringArg(req, "agent_name")
		body, err := s.apiPostJSON(ctx, "/api/v1/agents/"+url.PathEscape(agent)+"/releases", map[string]interface{}{
			"environment": stringArg(req, "environment"),
			"rollback":    true,
			"reason":      stringArg(req, "reason"),
		})
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to roll back agent: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

// ─── v1alpha2 agent platform (ADR 007) ───────────────────────────────────
// Seven tools for the immutable AgentDefinition/ExecutionProfile version
// layer and the append-only ReleaseBinding ledger. See
// docs/agent-platform-registry.md for the full contract; toolResolveAgent
// above is the eighth touch point (extended, not duplicated).

func (s *Server) toolPublishAgentDefinitionVersion() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_publish_agent_definition_version",
		mcplib.WithTitleAnnotation("Publish Agent Definition Version"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Publish an immutable v1alpha2 AgentDefinition version: the full definition spec, its source manifest provenance (repo/path/gitSha/contentHash), and the ExecutionProfile compatibility range it declares. The agent must already have a definition (mctl_create_agent). (agent_name, version) is a once-only key — republishing the same pair is rejected with a conflict. Admin-only.`),
		mcplib.WithString("agent_name",
			mcplib.Required(),
			mcplib.Description("Agent name, e.g. issue-investigator, implementer, shepherd, incident-responder, service-agent, mentor"),
		),
		mcplib.WithString("version",
			mcplib.Required(),
			mcplib.Description("Semver-ish version string for this definition publish, e.g. 1.4.0"),
		),
		mcplib.WithString("spec",
			mcplib.Required(),
			mcplib.Description("The full v1alpha2 AgentDefinition spec, as JSON"),
		),
		mcplib.WithString("owner",
			mcplib.Required(),
			mcplib.Description("Owning repo or team, e.g. mctl-agents"),
		),
		mcplib.WithString("source_repo",
			mcplib.Description("Repo this version was published from"),
		),
		mcplib.WithString("source_path",
			mcplib.Description("Path within source_repo to the manifest this version was published from"),
		),
		mcplib.WithString("source_git_sha",
			mcplib.Required(),
			mcplib.Description("Commit SHA this version was published from"),
		),
		mcplib.WithString("source_content_hash",
			mcplib.Required(),
			mcplib.Description("Content hash of the spec at publish time"),
		),
		mcplib.WithString("profile_range",
			mcplib.Required(),
			mcplib.Description("Declared ExecutionProfile compatibility range, e.g. \">=2.0.0 <3.0.0\""),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		agent := stringArg(req, "agent_name")
		body, err := s.apiPostJSON(ctx, "/api/v1/agents/"+url.PathEscape(agent)+"/definition-versions", map[string]interface{}{
			"version": stringArg(req, "version"),
			"spec":    stringArg(req, "spec"),
			"owner":   stringArg(req, "owner"),
			"source_manifest": map[string]interface{}{
				"repo":         stringArg(req, "source_repo"),
				"path":         stringArg(req, "source_path"),
				"git_sha":      stringArg(req, "source_git_sha"),
				"content_hash": stringArg(req, "source_content_hash"),
			},
			"profile_range": stringArg(req, "profile_range"),
		})
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to publish agent definition version: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolPublishAgentProfileVersion() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_publish_agent_profile_version",
		mcplib.WithTitleAnnotation("Publish Agent Execution Profile Version"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Publish an immutable ExecutionProfile version: its full policy spec, provenance, and required policy-ceiling fields. Profile names are a global key space, not namespaced per agent. (profile_name, version) is a once-only key. Admin-only.`),
		mcplib.WithString("profile_name",
			mcplib.Required(),
			mcplib.Description("Execution profile name, e.g. standard-investigate"),
		),
		mcplib.WithString("version",
			mcplib.Required(),
			mcplib.Description("Semver-ish version string for this profile publish, e.g. 2.1.0"),
		),
		mcplib.WithString("spec",
			mcplib.Required(),
			mcplib.Description("The full ExecutionProfile spec, as JSON, including every required policy-ceiling field"),
		),
		mcplib.WithString("owner",
			mcplib.Required(),
			mcplib.Description("Owning repo or team, e.g. mctl-agents"),
		),
		mcplib.WithString("source_repo",
			mcplib.Description("Repo this version was published from"),
		),
		mcplib.WithString("source_path",
			mcplib.Description("Path within source_repo to the manifest this version was published from"),
		),
		mcplib.WithString("source_git_sha",
			mcplib.Required(),
			mcplib.Description("Commit SHA this version was published from"),
		),
		mcplib.WithString("source_content_hash",
			mcplib.Required(),
			mcplib.Description("Content hash of the spec at publish time"),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		profile := stringArg(req, "profile_name")
		body, err := s.apiPostJSON(ctx, "/api/v1/agent-profiles/"+url.PathEscape(profile)+"/versions", map[string]interface{}{
			"version": stringArg(req, "version"),
			"spec":    stringArg(req, "spec"),
			"owner":   stringArg(req, "owner"),
			"source_manifest": map[string]interface{}{
				"repo":         stringArg(req, "source_repo"),
				"path":         stringArg(req, "source_path"),
				"git_sha":      stringArg(req, "source_git_sha"),
				"content_hash": stringArg(req, "source_content_hash"),
			},
		})
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to publish agent profile version: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

// agentPlatformLifecycleEnum is the target states a definition/profile
// version's lifecycle may transition to. "published" is never a valid
// target — it is only ever the initial state a publish call sets.
var agentPlatformLifecycleEnum = []string{"deprecated", "disabled"}

// agentPlatformKindEnum selects which version kind
// mctl_set_agent_version_lifecycle transitions.
var agentPlatformKindEnum = []string{"definition", "profile"}

func (s *Server) toolSetAgentVersionLifecycle() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_set_agent_version_lifecycle",
		mcplib.WithTitleAnnotation("Set Agent Version Lifecycle"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Transition a published AgentDefinition or ExecutionProfile version to deprecated or disabled. Only published -> deprecated, published -> disabled and deprecated -> disabled are valid; any other transition is rejected. The immutable spec is left untouched — only the lifecycle state, actor and reason change. A disabled version can no longer be bound (or restored by rollback). Admin-only.`),
		mcplib.WithString("kind",
			mcplib.Required(),
			mcplib.Enum(agentPlatformKindEnum...),
			mcplib.Description("Which version kind to transition: definition or profile"),
		),
		mcplib.WithString("name",
			mcplib.Required(),
			mcplib.Description("Agent name (kind=definition) or execution profile name (kind=profile)"),
		),
		mcplib.WithString("version",
			mcplib.Required(),
			mcplib.Description("The exact published version to transition"),
		),
		mcplib.WithString("lifecycle",
			mcplib.Required(),
			mcplib.Enum(agentPlatformLifecycleEnum...),
			mcplib.Description("Target lifecycle state"),
		),
		mcplib.WithString("reason",
			mcplib.Description("Why this transition is happening, recorded on the version"),
		),
		mcplib.WithString("confirm",
			mcplib.Description("Type \"yes\" to confirm — only after showing the user what will happen and receiving explicit agreement."),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		if r := requireConfirm(args, fmt.Sprintf("transition %s %q@%q to lifecycle %q", args["kind"], args["name"], args["version"], args["lifecycle"])); r != nil {
			return r, nil
		}
		kind := stringArg(req, "kind")
		name := stringArg(req, "name")
		version := stringArg(req, "version")
		payload := map[string]interface{}{
			"lifecycle": stringArg(req, "lifecycle"),
			"reason":    stringArg(req, "reason"),
		}
		var path string
		if kind == "profile" {
			path = "/api/v1/agent-profiles/" + url.PathEscape(name) + "/versions/" + url.PathEscape(version) + "/lifecycle"
		} else {
			path = "/api/v1/agents/" + url.PathEscape(name) + "/definition-versions/" + url.PathEscape(version) + "/lifecycle"
		}
		body, err := s.apiPostJSON(ctx, path, payload)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to set version lifecycle: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolBindAgentRelease() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_bind_agent_release",
		mcplib.WithTitleAnnotation("Bind Agent Release (v1alpha2)"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Append a new ReleaseBinding revision binding a compatible AgentDefinition version and ExecutionProfile version to (agent, environment). Append-only: this never overwrites, it always adds a new revision, and the active binding for a pair is always the highest revision. Rejected with 422 if the profile version does not satisfy the definition's declared compatibility range, if either version is deprecated/disabled, or if binding_source is compatibility-fixture (non-promotable — use registry). Admin-only.`),
		mcplib.WithString("agent_name",
			mcplib.Required(),
			mcplib.Description("Agent name, e.g. issue-investigator"),
		),
		mcplib.WithString("environment",
			mcplib.Required(),
			mcplib.Enum(agentRegistryEnvironmentEnum...),
			mcplib.Description("Environment to bind into"),
		),
		mcplib.WithString("definition_version",
			mcplib.Required(),
			mcplib.Description("Published AgentDefinition version to bind"),
		),
		mcplib.WithString("profile_name",
			mcplib.Required(),
			mcplib.Description("Execution profile name to bind"),
		),
		mcplib.WithString("profile_version",
			mcplib.Required(),
			mcplib.Description("Published ExecutionProfile version to bind — must satisfy the definition's declared compatibility range"),
		),
		mcplib.WithString("binding_source",
			mcplib.Enum("registry", "manual", "compatibility-fixture"),
			mcplib.Description("Provenance of this binding. Defaults to \"registry\" if omitted. \"compatibility-fixture\" is always rejected — it is non-promotable by design."),
		),
		mcplib.WithString("intent_repo",
			mcplib.Description("gitops repo this binding's intent came from, if bindingSource=registry"),
		),
		mcplib.WithString("intent_path",
			mcplib.Description("Path to the ReleaseBindingIntent file, if bindingSource=registry"),
		),
		mcplib.WithString("intent_git_sha",
			mcplib.Description("Merge commit SHA the intent was reconciled from, if bindingSource=registry"),
		),
		mcplib.WithString("reason",
			mcplib.Description("Why this binding is being created, recorded on the revision"),
		),
		mcplib.WithString("confirm",
			mcplib.Description("Type \"yes\" to confirm — only after showing the user what will happen and receiving explicit agreement."),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		if r := requireConfirm(args, fmt.Sprintf("bind agent %q to definition %q + profile %q@%q in environment %q",
			args["agent_name"], args["definition_version"], args["profile_name"], args["profile_version"], args["environment"])); r != nil {
			return r, nil
		}
		agent := stringArg(req, "agent_name")
		payload := map[string]interface{}{
			"environment":        stringArg(req, "environment"),
			"definition_version": stringArg(req, "definition_version"),
			"profile":            stringArg(req, "profile_name"),
			"profile_version":    stringArg(req, "profile_version"),
			"binding_source":     stringArg(req, "binding_source"),
			"reason":             stringArg(req, "reason"),
		}
		if repo, path, sha := stringArg(req, "intent_repo"), stringArg(req, "intent_path"), stringArg(req, "intent_git_sha"); repo != "" || path != "" || sha != "" {
			payload["intent"] = map[string]interface{}{
				"repo":    repo,
				"path":    path,
				"git_sha": sha,
			}
		}
		body, err := s.apiPostJSON(ctx, "/api/v1/agents/"+url.PathEscape(agent)+"/bindings", payload)
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to bind agent release: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolRollbackAgentBinding() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_rollback_agent_binding",
		mcplib.WithTitleAnnotation("Rollback Agent Binding (v1alpha2)"),
		mcplib.WithReadOnlyHintAnnotation(false),
		mcplib.WithDestructiveHintAnnotation(true),
		mcplib.WithIdempotentHintAnnotation(false),
		mcplib.WithDescription(`Roll (agent, environment) back to an exact prior ReleaseBinding revision. Appends a new revision that copies the target revision's definition/profile pair and sets rollbackOf to the revision it restored — never a guess at "one step back". Rejected with 422 if the target revision's definition or profile version has since become disabled. Admin-only.`),
		mcplib.WithString("agent_name",
			mcplib.Required(),
			mcplib.Description("Agent name, e.g. issue-investigator"),
		),
		mcplib.WithString("environment",
			mcplib.Required(),
			mcplib.Enum(agentRegistryEnvironmentEnum...),
			mcplib.Description("Environment to roll back"),
		),
		mcplib.WithNumber("revision",
			mcplib.Required(),
			mcplib.Description("The exact prior binding revision number to restore"),
		),
		mcplib.WithString("reason",
			mcplib.Description("Why this rollback is happening, recorded on the new revision"),
		),
		mcplib.WithString("confirm",
			mcplib.Description("Type \"yes\" to confirm — only after showing the user what will happen and receiving explicit agreement."),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		args := req.GetArguments()
		if r := requireConfirm(args, fmt.Sprintf("roll back agent %q in environment %q to binding revision %v", args["agent_name"], args["environment"], args["revision"])); r != nil {
			return r, nil
		}
		agent := stringArg(req, "agent_name")
		revision, _ := args["revision"].(float64)
		body, err := s.apiPostJSON(ctx, "/api/v1/agents/"+url.PathEscape(agent)+"/bindings/rollback", map[string]interface{}{
			"environment": stringArg(req, "environment"),
			"revision":    int(revision),
			"reason":      stringArg(req, "reason"),
		})
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to roll back agent binding: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolListAgents() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_list_agents",
		mcplib.WithTitleAnnotation("List Agents"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription(`List every registered agent in the registry: owner, v1 version count, v1alpha2 definition-version count, and the active v1alpha2 binding revision per environment. Admin-only.`),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		body, err := s.apiGet(ctx, "/api/v1/agents")
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to list agents: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}

func (s *Server) toolGetAgent() (mcplib.Tool, server.ToolHandlerFunc) {
	tool := mcplib.NewTool("mctl_get_agent",
		mcplib.WithTitleAnnotation("Get Agent"),
		mcplib.WithReadOnlyHintAnnotation(true),
		mcplib.WithDestructiveHintAnnotation(false),
		mcplib.WithDescription(`Get one agent's full catalog entry: owner, every v1 version and v1alpha2 definition version (with per-version lifecycle), and the active v1alpha2 binding per environment. Admin-only.`),
		mcplib.WithString("agent_name",
			mcplib.Required(),
			mcplib.Description("Agent name, e.g. issue-investigator, implementer, shepherd, incident-responder, service-agent, mentor"),
		),
	)
	handler := func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		agent := stringArg(req, "agent_name")
		body, err := s.apiGet(ctx, "/api/v1/agents/"+url.PathEscape(agent))
		if err != nil {
			return mcplib.NewToolResultError(fmt.Sprintf("Failed to get agent: %v", err)), nil
		}
		return mcplib.NewToolResultText(string(body)), nil
	}
	return tool, handler
}
