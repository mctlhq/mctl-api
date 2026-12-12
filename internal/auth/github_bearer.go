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
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
)

// GitHubBearerMode is GITHUB_BEARER_MODE: what a raw GitHub token presented
// as the bearer may do (mctl-api#525).
//
// GitHub's GET /user, the only check such a token gets, answers 200 for every
// token that acts for a user: any personal access token whatever its scopes,
// and the user tokens held by third-party OAuth and GitHub Apps. None of them
// proves the holder was meant to reach this API.
type GitHubBearerMode string

const (
	// GitHubBearerDenyAdmin refuses a GitHub token whose caller is a
	// platform admin; other callers are unchanged. The default.
	GitHubBearerDenyAdmin GitHubBearerMode = "deny-admin"
	// GitHubBearerObserve refuses nothing and only counts and logs what
	// deny-admin would refuse. It restores admin by GitHub token: rollback
	// only.
	GitHubBearerObserve GitHubBearerMode = "observe"
	// GitHubBearerDeny refuses every GitHub token.
	GitHubBearerDeny GitHubBearerMode = "deny"
)

// ParseGitHubBearerMode reads GITHUB_BEARER_MODE; empty is deny-admin. An
// unknown value is an error so that a typo stops the boot instead of picking
// a policy.
func ParseGitHubBearerMode(raw string) (GitHubBearerMode, error) {
	switch m := GitHubBearerMode(strings.TrimSpace(raw)); m {
	case "":
		return GitHubBearerDenyAdmin, nil
	case GitHubBearerDenyAdmin, GitHubBearerObserve, GitHubBearerDeny:
		return m, nil
	default:
		return "", fmt.Errorf("GITHUB_BEARER_MODE %q is not one of observe, deny-admin, deny", raw)
	}
}

// WithGitHubBearerMode sets the policy for raw GitHub tokens. Without it, or
// with any value that is not observe or deny, Middleware applies deny-admin.
func WithGitHubBearerMode(m GitHubBearerMode) MiddlewareOption {
	return func(c *middlewareConfig) { c.githubBearerMode = m }
}

var githubBearerDecisions = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "github_bearer_decisions_total",
	Help: "Requests authenticated by a raw GitHub token, by token kind, whether the caller is a platform admin, and decision under GITHUB_BEARER_MODE (allowed, would_deny = the next stricter mode refuses it, denied).",
}, []string{"kind", "admin", "decision"})

func init() {
	prometheus.MustRegister(githubBearerDecisions)
}

// recordGitHubBearer counts one decision and logs every one that is not a
// plain "allowed". The log is not deduplicated like the sightings: it is how
// the callers that still have to move off GitHub tokens are found.
func recordGitHubBearer(r *http.Request, u *User, admin, decision string) {
	githubBearerDecisions.WithLabelValues(u.githubTokenKind, admin, decision).Inc()
	if decision == "allowed" {
		return
	}
	slog.Warn("github bearer token "+decision, "login", u.ID, "kind", u.githubTokenKind, "admin", admin,
		"user_agent", userAgentFromContext(withUserAgent(r.Context(), r.UserAgent())), "path", r.URL.Path)
}

// recordUndecidedGitHubBearer counts a GitHub token whose request was refused
// before the policy ran, because principal authorization was unavailable.
// Whether the caller is an admin is unknown, and leaving it out would let
// would_deny read zero while such callers still exist.
func recordUndecidedGitHubBearer(r *http.Request, u *User) {
	if u.githubTokenKind != "" {
		recordGitHubBearer(r, u, "unknown", "would_deny")
	}
}

// applyGitHubBearerMode runs the policy on a caller authenticated by a raw
// GitHub token. It must run after applyPrincipalAuthz, so that IsAdmin is the
// final answer in every TENANT_AUTHZ_MODE. It answers false after writing the
// refusal.
func applyGitHubBearerMode(r *http.Request, mode GitHubBearerMode, u *User, writeErr func(string)) bool {
	if u.githubTokenKind == "" {
		return true
	}
	admin := u.IsAdmin()
	decision := "allowed"
	switch mode {
	case GitHubBearerObserve:
		if admin {
			decision = "would_deny"
		}
	case GitHubBearerDeny:
		decision = "denied"
	default:
		if admin {
			decision = "denied"
		} else {
			decision = "would_deny"
		}
	}
	recordGitHubBearer(r, u, strconv.FormatBool(admin), decision)
	if decision != "denied" {
		return true
	}
	if admin {
		writeErr("GitHub tokens are not accepted for platform admins; sign in with `mctl auth login` or connect through OAuth")
	} else {
		writeErr("GitHub tokens are not accepted; sign in with `mctl auth login` or connect through OAuth")
	}
	return false
}
