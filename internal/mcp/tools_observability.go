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
	"fmt"
	"net/url"

	mcplib "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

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
