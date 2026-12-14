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
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mcplib "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/mctlhq/mctl-api/internal/accesslog"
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
		// After the owner-only filter, so that one still sees the whole list
		// it bases its call/list heuristic on. The dialogs-status principal
		// sees, and can call, mctl_get_service_status alone.
		server.WithToolFilter(s.dialogsStatusToolFilter),
		// Outermost of the middlewares: a call one of the others refuses is
		// recorded. A tool the filter above hides never gets this far.
		server.WithToolHandlerMiddleware(accesslog.ToolMiddleware("mctl")),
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
		// The dialogs-status principal calls one tool for its own tenants;
		// checked here as well as by the filter, never by the filter alone.
		server.WithToolHandlerMiddleware(s.dialogsStatusMiddleware),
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
	srv.AddTool(s.toolProposeAllowlistChange())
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
