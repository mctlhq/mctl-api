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
	"regexp"

	mcplib "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/mctlhq/mctl-api/internal/auth"
)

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
