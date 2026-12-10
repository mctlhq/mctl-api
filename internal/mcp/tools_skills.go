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
	"strings"

	mcplib "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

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
