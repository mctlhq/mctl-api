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
	"encoding/base64"
	"testing"
)

func base64URL(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func TestSetCredential(t *testing.T) {
	oauth := &OAuthServer{BaseURL: "https://issuer.example.test"}
	jwt := func(iss string) string {
		return "h." + base64URL(`{"iss":"`+iss+`"}`) + ".s"
	}
	cases := []struct {
		name         string
		user         *User
		token        string
		method, kind string
	}{
		{"dev", &User{dev: true}, "", AuthMethodNone, AuthMethodNone},
		{"agent run", &User{agent: "implementer"}, "opaque", AuthMethodAgentRun, "agent_run"},
		{"mctl oauth", &User{}, jwt(oauth.BaseURL), AuthMethodMctlOAuth, "access_token"},
		{"other issuer", &User{}, jwt("https://other.example.test"), AuthMethodOIDC, "id_token"},
		{"ci", &User{ci: true}, jwt("https://ci.example.test"), AuthMethodOIDC, "github_actions"},
		{"github", &User{githubTokenKind: "classic_pat"}, "ghp_x", AuthMethodGitHubToken, "classic_pat"},
		{"static", NewServiceUser(), "static", AuthMethodStaticToken, "static"},
	}
	for _, c := range cases {
		setCredential(c.user, c.token, oauth)
		if method, kind := c.user.Credential(); method != c.method || kind != c.kind {
			t.Errorf("%s: credential = %s/%s, want %s/%s", c.name, method, kind, c.method, c.kind)
		}
	}
}
