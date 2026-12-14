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
	"log/slog"
	"regexp"

	mcplib "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/mctlhq/mctl-api/internal/auth"
)

// DialogsStatusCodeDenied is the refusal code of a dialogs-status tool call
// outside its one tool or its tenants.
const DialogsStatusCodeDenied = "dialogs_status_denied"

// dialogsStatusToolFilter shows the dialogs-status principal only
// auth.DialogsStatusTool. mcp-go applies the filter to tools/call as well, so
// every other tool is also not callable: it answers "not found". Every other
// caller sees the list unchanged.
func (s *Server) dialogsStatusToolFilter(ctx context.Context, tools []mcplib.Tool) []mcplib.Tool {
	if !auth.UserFromContext(ctx).IsDialogsStatus() {
		return tools
	}
	out := make([]mcplib.Tool, 0, 1)
	for i := range tools {
		if tools[i].Name == auth.DialogsStatusTool {
			out = append(out, tools[i])
		}
	}
	return out
}

// dialogsStatusMiddleware is the server-side check of a dialogs-status
// tools/call, independent of the filter above: the tool must be
// auth.DialogsStatusTool and its team argument a string naming one of the
// principal's tenants. The REST read the tool then makes is checked again
// by the API's dialogs-status gate and the handler's tenant check.
func (s *Server) dialogsStatusMiddleware(next server.ToolHandlerFunc) server.ToolHandlerFunc {
	return func(ctx context.Context, req mcplib.CallToolRequest) (*mcplib.CallToolResult, error) {
		user := auth.UserFromContext(ctx)
		if !user.IsDialogsStatus() {
			return next(ctx, req)
		}
		tool := req.Params.Name
		if tool != auth.DialogsStatusTool {
			slog.Warn("dialogs-status principal: tool refused", "principal", user.ID, "tool", tool)
			return mcplib.NewToolResultError(fmt.Sprintf(
				"%s: the dialogs-status principal may only call %s", DialogsStatusCodeDenied, auth.DialogsStatusTool)), nil
		}
		team, _ := req.GetArguments()["team"].(string)
		if !user.DialogsStatusAllowsTeam(team) {
			// The team value is neither logged nor echoed: a misconfigured
			// client could pass its bearer secret there.
			slog.Warn("dialogs-status principal: team refused", "principal", user.ID, "tool", tool)
			return mcplib.NewToolResultError(fmt.Sprintf(
				"%s: the team is not one the dialogs-status principal may read", DialogsStatusCodeDenied)), nil
		}
		// The service must be a service name (a DNS label), so nothing else
		// reaches the REST path, and like the team it is neither logged nor
		// echoed when refused.
		service, _ := req.GetArguments()["service"].(string)
		// A token can itself be a DNS label: the configured one is refused
		// the same way, so it never reaches the REST path either.
		if !dialogsStatusServicePattern.MatchString(service) || auth.IsDialogsStatusToken(service) {
			slog.Warn("dialogs-status principal: service refused", "principal", user.ID, "tool", tool)
			return mcplib.NewToolResultError(DialogsStatusCodeDenied + ": the service is not a service name"), nil
		}
		return next(ctx, req)
	}
}

// dialogsStatusServicePattern is a DNS label, the shape of a service name.
var dialogsStatusServicePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
