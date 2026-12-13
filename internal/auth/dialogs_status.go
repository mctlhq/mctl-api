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

package auth

import (
	"bufio"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// Dialogs-status principal: the voice-assistant integration (a Yandex
// Dialogs skill) answers "is my release out, is my service healthy" with its
// own read-only credential instead of a person's OAuth token. Modelled on the
// support-incident-producer principal: a static token, not an admin, no
// named permission, no groups. Unlike the other static principals it is
// bound to a fixed set of tenants (MCTL_DIALOGS_STATUS_TEAMS), and it reaches
// exactly one thing: the MCP tool mctl_get_service_status for those tenants,
// which needs POST/GET/DELETE /mcp and the REST read that tool makes,
// GET /api/v1/status/{team}/{service}. The API's dialogs-status gate refuses
// every other route, and the MCP server hides and refuses every other tool and
// every other team.
const (
	DialogsStatusUserID   = "service:dialogs-status"
	dialogsStatusTokenEnv = "MCTL_DIALOGS_STATUS_TOKEN" //nolint:gosec // env var name, not a credential
	dialogsStatusTeamsEnv = "MCTL_DIALOGS_STATUS_TEAMS"
	// DialogsStatusTool is the one MCP tool the principal may call.
	DialogsStatusTool = "mctl_get_service_status"
)

// dialogsStatusTeamPattern is a DNS label, the shape of a tenant name.
var dialogsStatusTeamPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// NewDialogsStatusUser builds the dialogs-status principal bound to teams.
// Exported for tests; only the middleware mints it from a token. The slice is
// copied, so a caller cannot widen a minted principal afterwards.
func NewDialogsStatusUser(teams []string) *User {
	return &User{ID: DialogsStatusUserID, dialogsStatus: true, dialogsStatusTeams: slices.Clone(teams)}
}

// IsDialogsStatus reports whether this principal authenticated with the
// dialogs-status token.
func (u *User) IsDialogsStatus() bool { return u != nil && u.dialogsStatus }

// DialogsStatusTeams returns a copy of the tenants the dialogs-status
// principal is bound to, and nil for every other principal.
func (u *User) DialogsStatusTeams() []string {
	if !u.IsDialogsStatus() {
		return nil
	}
	return slices.Clone(u.dialogsStatusTeams)
}

// DialogsStatusAllowsTeam reports whether the dialogs-status principal may
// read team. False for every other principal and for an empty team.
func (u *User) DialogsStatusAllowsTeam(team string) bool {
	return u.IsDialogsStatus() && team != "" && slices.Contains(u.dialogsStatusTeams, team)
}

// ParseDialogsStatusTeams parses MCTL_DIALOGS_STATUS_TEAMS: a comma-separated
// list of tenant names. Empty entries, a name that is not a DNS label, the
// group name "admins" and a duplicate are refused, and so is an empty list.
func ParseDialogsStatusTeams(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("%s is empty", dialogsStatusTeamsEnv)
	}
	var teams []string
	for _, part := range strings.Split(raw, ",") {
		team := strings.TrimSpace(part)
		switch {
		case team == "":
			return nil, fmt.Errorf("%s has an empty entry", dialogsStatusTeamsEnv)
		case !dialogsStatusTeamPattern.MatchString(team):
			return nil, fmt.Errorf("%s: %q is not a tenant name (lowercase letters, digits and '-', at most 63)", dialogsStatusTeamsEnv, team)
		case team == "admins":
			return nil, fmt.Errorf("%s: %q is the platform admin group, not a tenant", dialogsStatusTeamsEnv, team)
		case slices.Contains(teams, team):
			return nil, fmt.Errorf("%s: %q is listed twice", dialogsStatusTeamsEnv, team)
		}
		teams = append(teams, team)
	}
	return teams, nil
}

// ValidateDialogsStatusEnv is the boot check (cmd/api config.validate): with
// MCTL_DIALOGS_STATUS_TOKEN set, MCTL_DIALOGS_STATUS_TEAMS must be present and
// well formed, or the process refuses to start. A token problem (too short,
// shared with another principal) is not a boot error: like every other static
// principal it only disables this one (dialogsStatusConfig).
func ValidateDialogsStatusEnv() error {
	if strings.TrimSpace(os.Getenv(dialogsStatusTokenEnv)) == "" {
		return nil
	}
	if _, err := ParseDialogsStatusTeams(os.Getenv(dialogsStatusTeamsEnv)); err != nil {
		return fmt.Errorf("%s is set: %w", dialogsStatusTokenEnv, err)
	}
	return nil
}

var dialogsStatusUnsetLogged sync.Once

// dialogsStatusConfig reads the dialogs-status token and its tenants. It
// returns ("", nil), with the principal disabled and the reason logged, when
// the token is unset, shorter than minSurfaceTokenLen, equal to the
// mctl-agent service token or to any other static principal's token
// (writers, registry publisher, support-incident producer, surfaces,
// security and bridge providers, Glovo worker and facade), or when the
// tenants are missing or malformed. The other readers refuse equality with
// this token in turn, so a shared value disables both sides. Comparison
// tokens are re-read from the environment, so a token that was itself
// refused is still not reusable here. The token value is never logged.
func dialogsStatusConfig() (string, []string) {
	token := strings.TrimSpace(os.Getenv(dialogsStatusTokenEnv))
	if token == "" {
		dialogsStatusUnsetLogged.Do(func() {
			slog.Info("dialogs-status token not set; dialogs-status principal disabled", "env", dialogsStatusTokenEnv)
		})
		return "", nil
	}
	if len(token) < minSurfaceTokenLen {
		slog.Error("dialogs-status token too short; dialogs-status principal disabled", "env", dialogsStatusTokenEnv, "min_length", minSurfaceTokenLen)
		return "", nil
	}
	others := []string{"MCTL_AGENT_SERVICE_TOKEN", usageWriterTokenEnv, evidenceWriterTokenEnv, registryPublisherTokenEnv,
		supportIncidentProducerTokenEnv, securityProviderTokensEnv, bridgeProviderTokensEnv, glovoFacadeTokenEnv}
	for _, env := range surfaceTokenEnv {
		others = append(others, env)
	}
	for _, env := range others {
		v := strings.TrimSpace(os.Getenv(env))
		if v == "" {
			continue
		}
		if v == token {
			slog.Error("dialogs-status token equals another principal's token; dialogs-status principal disabled", "env", dialogsStatusTokenEnv, "equals", env)
			return "", nil
		}
		// Multi-line "ref=token" variables: compare each token too.
		sc := bufio.NewScanner(strings.NewReader(v))
		for sc.Scan() {
			if _, tok, ok := strings.Cut(strings.TrimSpace(sc.Text()), "="); ok && strings.TrimSpace(tok) == token {
				slog.Error("dialogs-status token equals another principal's token; dialogs-status principal disabled", "env", dialogsStatusTokenEnv, "equals", env)
				return "", nil
			}
		}
	}
	// The Glovo worker credential lives in a file, not an env value. Read raw,
	// not through glovoWorkerToken, which drops a credential it refused (and
	// refuses one equal to this token).
	if path := strings.TrimSpace(os.Getenv(glovoWorkerTokenFileEnv)); path != "" {
		if raw, err := os.ReadFile(path); err == nil && strings.TrimSpace(string(raw)) == token { //nolint:gosec // operator-configured path
			slog.Error("dialogs-status token equals another principal's token; dialogs-status principal disabled", "env", dialogsStatusTokenEnv, "equals", glovoWorkerTokenFileEnv)
			return "", nil
		}
	}
	teams, err := ParseDialogsStatusTeams(os.Getenv(dialogsStatusTeamsEnv))
	if err != nil {
		slog.Error("dialogs-status tenants invalid; dialogs-status principal disabled", "env", dialogsStatusTeamsEnv, "error", err)
		return "", nil
	}
	return token, teams
}

// dialogsStatusUserFor matches a bearer token against the dialogs-status
// token in constant time.
func dialogsStatusUserFor(configured string, teams []string, token string) *User {
	if len(teams) == 0 || !secretMatches(configured, token) {
		return nil
	}
	return NewDialogsStatusUser(teams)
}
