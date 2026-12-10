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
	"fmt"
	"net/url"

	mcplib "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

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
