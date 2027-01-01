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

package accesslog

import (
	"context"
	"log/slog"
	"time"

	mcplib "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/mctlhq/mctl-api/internal/auth"
)

// ToolMiddleware writes an access record for every tool call that reaches a
// handler, on the MCP server named by server. Register it first, so that it is
// outermost and records calls an inner middleware refuses. The tool's
// arguments and result are never recorded.
func ToolMiddleware(serverName string) server.ToolHandlerMiddleware {
	return func(next server.ToolHandlerFunc) server.ToolHandlerFunc {
		return func(ctx context.Context, req mcplib.CallToolRequest) (res *mcplib.CallToolResult, err error) {
			start := time.Now()
			status := "panic"
			defer func() {
				attrs := []slog.Attr{
					slog.String("kind", "mcp_tool"),
					slog.String("mcp_server", serverName),
					slog.String("tool", req.Params.Name),
					slog.String("status", status),
					slog.Int64("duration_ms", time.Since(start).Milliseconds()),
				}
				attrs = append(attrs, ActorAttrs(ctx, auth.UserFromContext(ctx))...)
				attrs = append(attrs, ClientAttrs(ctx)...)
				Write(ctx, attrs...)
			}()
			res, err = next(ctx, req)
			status = "ok"
			if err != nil || (res != nil && res.IsError) {
				status = "error"
			}
			return res, err
		}
	}
}
