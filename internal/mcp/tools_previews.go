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
	"github.com/mctlhq/mctl-api/internal/operations"
)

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
