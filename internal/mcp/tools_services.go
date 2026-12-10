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
