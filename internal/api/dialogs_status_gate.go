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

package api

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/operations"
)

// Dialogs-status principal (service:dialogs-status): the read-only,
// tenant-bound credential the voice-assistant integration asks
// mctl_get_service_status with. The MCP server admits that one tool for the
// principal's tenants (internal/mcp dialogsStatusToolFilter and
// dialogsStatusMiddleware); this gate admits only the routes that tool needs.

const (
	codeDialogsStatusRouteNotAllowed = "dialogs_status_route_not_allowed"
	operationDialogsStatusDenied     = "dialogs_status.denied"
	dialogsStatusStatusPrefix        = "/api/v1/status/"
)

// dialogsStatusGate confines the dialogs-status principal to the MCP
// transport (POST, GET and DELETE /mcp) and to
// GET /api/v1/status/{team}/{service} for a team it is bound to: the REST
// read mctl_get_service_status makes over loopback with the caller's token.
// Everything else answers 403 before any handler runs, so a route added to
// the API tomorrow is closed to it too. A refusal is audited and logged with
// its method only; neither the path nor the token is recorded.
func (h *Handlers) dialogsStatusGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := auth.UserFromContext(r.Context())
		if !user.IsDialogsStatus() || dialogsStatusRouteAllowed(user, r) {
			next.ServeHTTP(w, r)
			return
		}
		// Only the method is recorded, never the path: a misconfigured client
		// could put its bearer secret in the path, and the log and the audit
		// row would then keep it.
		slog.Warn("dialogs-status principal: route refused", "principal", user.ID, "method", r.Method)
		h.logAudit(r, audit.Entry{
			UserID:    user.ID,
			Operation: operationDialogsStatusDenied,
			Status:    "denied",
			RiskLevel: string(operations.RiskLow),
			Parameters: map[string]string{
				"method": r.Method,
				"code":   codeDialogsStatusRouteNotAllowed,
			},
			Message: "route outside the dialogs-status principal",
		})
		writeErrorCode(w, http.StatusForbidden, codeDialogsStatusRouteNotAllowed,
			"the dialogs-status principal may only call the MCP endpoint and read the status of its own tenants' services", nil)
	})
}

// dialogsStatusRouteAllowed reports whether r is one of the requests the
// dialogs-status principal may make.
func dialogsStatusRouteAllowed(user *auth.User, r *http.Request) bool {
	if r.URL.Path == "/mcp" {
		switch r.Method {
		case http.MethodPost, http.MethodGet, http.MethodDelete:
			return true
		}
		return false
	}
	if r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, dialogsStatusStatusPrefix) {
		return false
	}
	// An escaped path is refused outright: chi routes on RawPath when it is
	// set, so the team the handler sees could differ from the one decoded
	// here. Tenant and service names never need escaping.
	if r.URL.RawPath != "" {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, dialogsStatusStatusPrefix), "/")
	if len(parts) != 2 || parts[1] == "" {
		return false
	}
	return user.DialogsStatusAllowsTeam(parts[0])
}
