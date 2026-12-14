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
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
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

// dialogsStatusTeamPattern is a DNS label, the shape of a tenant name: it
// neither starts nor ends with '-'.
var dialogsStatusTeamPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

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

// IsDialogsStatusToken reports whether v is the configured dialogs-status
// token, so a caller that pasted its secret into an argument shaped like a
// name can be refused without the value reaching a log or a request path.
func IsDialogsStatusToken(v string) bool {
	token := strings.TrimSpace(os.Getenv(dialogsStatusTokenEnv))
	return token != "" && subtle.ConstantTimeCompare([]byte(v), []byte(token)) == 1
}

// ParseDialogsStatusTeams parses MCTL_DIALOGS_STATUS_TEAMS: a comma-separated
// list of tenant names. Empty entries, a name that is not a DNS label, the
// group name "admins" and a duplicate are refused, and so is an empty list.
func ParseDialogsStatusTeams(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("%s is empty", dialogsStatusTeamsEnv)
	}
	// Errors name the entry by position, never by value: an operator who
	// pasted the token into this variable must not find it in the logs.
	var teams []string
	for i, part := range strings.Split(raw, ",") {
		team := strings.TrimSpace(part)
		switch {
		case team == "":
			return nil, fmt.Errorf("%s: entry %d is empty", dialogsStatusTeamsEnv, i+1)
		case !dialogsStatusTeamPattern.MatchString(team):
			return nil, fmt.Errorf("%s: entry %d is not a tenant name (lowercase letters, digits and '-', at most 63, no '-' at either end)", dialogsStatusTeamsEnv, i+1)
		case team == "admins":
			return nil, fmt.Errorf("%s: entry %d is the platform admin group, not a tenant", dialogsStatusTeamsEnv, i+1)
		case slices.Contains(teams, team):
			return nil, fmt.Errorf("%s: entry %d repeats an earlier one", dialogsStatusTeamsEnv, i+1)
		}
		teams = append(teams, team)
	}
	return teams, nil
}

// ValidateDialogsStatusEnv is the boot check (cmd/api config.validate): with
// MCTL_DIALOGS_STATUS_TOKEN set, the token must be long enough, must not equal
// any other static principal's token, and MCTL_DIALOGS_STATUS_TEAMS must be
// present and well formed, or the process refuses to start. A shared token is
// a boot error, not only a disabled principal: some readers (the mctl-agent
// service token among them) keep accepting a shared value, and the voice
// integration holding it would then act with their rights.
func ValidateDialogsStatusEnv() error {
	raw := os.Getenv(dialogsStatusTokenEnv)
	token := strings.TrimSpace(raw)
	if token == "" {
		if raw != "" {
			// Set, but only whitespace: a broken Secret, not "unset".
			return fmt.Errorf("%s holds only whitespace", dialogsStatusTokenEnv)
		}
		return nil
	}
	if len(token) < minSurfaceTokenLen {
		return fmt.Errorf("%s is shorter than %d characters", dialogsStatusTokenEnv, minSurfaceTokenLen)
	}
	if !dialogsStatusTokenPrintable(token) {
		return fmt.Errorf("%s may contain only visible ASCII characters (no whitespace or control characters)", dialogsStatusTokenEnv)
	}
	env, err := dialogsStatusCollision(token)
	if err != nil {
		return fmt.Errorf("%s is set: %w", dialogsStatusTokenEnv, err)
	}
	if env != "" {
		return fmt.Errorf("%s equals the credential in %s; give each principal its own token", dialogsStatusTokenEnv, env)
	}
	if _, err := ParseDialogsStatusTeams(os.Getenv(dialogsStatusTeamsEnv)); err != nil {
		return fmt.Errorf("%s is set: %w", dialogsStatusTokenEnv, err)
	}
	return nil
}

// dialogsStatusTokenPrintable reports whether every byte of the token is
// visible ASCII (0x21-0x7e). Whitespace (the line break of a multi-line
// Secret), control characters such as DEL, and non-ASCII bytes cannot be sent
// in an Authorization header, so a token with them could never be used.
func dialogsStatusTokenPrintable(token string) bool {
	for i := 0; i < len(token); i++ {
		if token[i] < 0x21 || token[i] > 0x7e {
			return false
		}
	}
	return true
}

// dialogsStatusSingleTokenEnvs are the variables that each hold one token.
func dialogsStatusSingleTokenEnvs() []string {
	envs := []string{"MCTL_AGENT_SERVICE_TOKEN", usageWriterTokenEnv, evidenceWriterTokenEnv, registryPublisherTokenEnv,
		supportIncidentProducerTokenEnv, glovoFacadeTokenEnv}
	for _, env := range surfaceTokenEnv {
		envs = append(envs, env)
	}
	return envs
}

// dialogsStatusRefTokenEnvs are the variables that hold "ref=token" lines.
var dialogsStatusRefTokenEnvs = []string{securityProviderTokensEnv, bridgeProviderTokensEnv}

// dialogsStatusCollision returns the variable whose credential equals token,
// or "" when none does. Single-token variables are compared whole; only the
// "ref=token" variables are split into lines (no length limit per line). The
// Glovo worker credential is read raw from its file, not through
// glovoWorkerToken, which drops a credential it refused; a file that is
// configured but cannot be read is an error, because the comparison could not
// be made.
func dialogsStatusCollision(token string) (string, error) {
	for _, env := range dialogsStatusSingleTokenEnvs() {
		if strings.TrimSpace(os.Getenv(env)) == token {
			return env, nil
		}
	}
	for _, env := range dialogsStatusRefTokenEnvs {
		for _, line := range strings.Split(os.Getenv(env), "\n") {
			if _, tok, ok := strings.Cut(strings.TrimSpace(line), "="); ok && strings.TrimSpace(tok) == token {
				return env, nil
			}
		}
	}
	if path := strings.TrimSpace(os.Getenv(glovoWorkerTokenFileEnv)); path != "" {
		raw, err := readDialogsStatusTokenFile(path)
		if err != nil {
			// Neither the path nor the os error (which repeats the path) is
			// returned: a token pasted into the variable would reach the logs.
			return "", fmt.Errorf("cannot read the file named in %s to compare tokens", glovoWorkerTokenFileEnv)
		}
		if strings.TrimSpace(string(raw)) == token {
			return glovoWorkerTokenFileEnv, nil
		}
	}
	return "", nil
}

// dialogsStatusTokenFileMax bounds the token file read at boot.
const dialogsStatusTokenFileMax = 4096

// readDialogsStatusTokenFile reads a token file for the comparison. It opens
// without blocking (O_NONBLOCK: a FIFO without a writer would otherwise hang
// startup), then checks the opened file itself, so nothing can be swapped in
// between: only a regular file of at most dialogsStatusTokenFileMax bytes is
// read, through a limit.
func readDialogsStatusTokenFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // operator-configured path
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > dialogsStatusTokenFileMax {
		return nil, errors.New("not a regular file of a token's size")
	}
	raw, err := io.ReadAll(io.LimitReader(f, dialogsStatusTokenFileMax+1))
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(string(raw)) == "" {
		// An empty or blank file (mid-rotation, or not yet written) holds
		// nothing to compare against; refuse rather than pass unchecked.
		return nil, errors.New("token file is empty")
	}
	if int64(len(raw)) != info.Size() {
		// Grew or shrank while being read (a rotation): the comparison
		// would be against a partial token.
		return nil, errors.New("token file changed while being read")
	}
	return raw, nil
}

var dialogsStatusUnsetLogged sync.Once

// dialogsStatusConfig reads the dialogs-status token and its tenants. It
// returns ("", nil), with the principal disabled and the reason logged, when
// the token is unset, shorter than minSurfaceTokenLen, equal to any other
// static principal's token (dialogsStatusCollision), when that comparison
// could not be made, or when the tenants are missing or malformed. Boot
// refuses all but the unset case (ValidateDialogsStatusEnv); this is the
// second line. The other readers refuse equality with this token in turn.
// The token value is never logged.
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
	if !dialogsStatusTokenPrintable(token) {
		slog.Error("dialogs-status token has characters outside visible ASCII; dialogs-status principal disabled", "env", dialogsStatusTokenEnv)
		return "", nil
	}
	env, err := dialogsStatusCollision(token)
	if err != nil {
		slog.Error("dialogs-status token could not be compared with the other tokens; dialogs-status principal disabled", "env", dialogsStatusTokenEnv, "error", err)
		return "", nil
	}
	if env != "" {
		slog.Error("dialogs-status token equals another principal's token; dialogs-status principal disabled", "env", dialogsStatusTokenEnv, "equals", env)
		return "", nil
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
