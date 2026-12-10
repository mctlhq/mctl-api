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
