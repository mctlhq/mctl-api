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
	"strings"

	mcplib "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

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
