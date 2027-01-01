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

// How a request authenticated, as the access log names it.
const (
	AuthMethodNone        = "none"
	AuthMethodAgentRun    = "agent_run_token"
	AuthMethodMctlOAuth   = "mctl_oauth"
	AuthMethodOIDC        = "oidc_jwt"
	AuthMethodGitHubToken = "github_token"
	AuthMethodStaticToken = "static_token"
)

// setCredential records how u authenticated with token. It reads only the
// issuer of a token verified as a JWT; nothing of the token is kept. The shape
// alone says nothing: a static secret may look like a JWT.
func setCredential(u *User, token string, oauth *OAuthServer) {
	switch {
	case u.dev:
		u.authMethod, u.tokenKind = AuthMethodNone, AuthMethodNone
	case u.agent != "":
		u.authMethod, u.tokenKind = AuthMethodAgentRun, "agent_run"
	case u.viaJWT && u.ci:
		u.authMethod, u.tokenKind = AuthMethodOIDC, "github_actions"
	case u.viaJWT && oauth != nil && normalizeIssuer(jwtIssuer(token)) == normalizeIssuer(oauth.BaseURL):
		u.authMethod, u.tokenKind = AuthMethodMctlOAuth, "access_token"
	case u.viaJWT:
		u.authMethod, u.tokenKind = AuthMethodOIDC, "id_token"
	case u.githubTokenKind != "":
		u.authMethod, u.tokenKind = AuthMethodGitHubToken, u.githubTokenKind
	default:
		u.authMethod, u.tokenKind = AuthMethodStaticToken, "static"
	}
}

// Credential names how this caller authenticated and with what kind of token;
// both are empty for a user the middleware did not authenticate. A relayed or
// delegated subject has none: the credential was the surface's or the agent's.
func (u *User) Credential() (method, tokenKind string) {
	if u == nil {
		return "", ""
	}
	return u.authMethod, u.tokenKind
}
