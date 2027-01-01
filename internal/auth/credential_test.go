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
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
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
		{"mctl oauth", &User{viaJWT: true}, jwt(oauth.BaseURL), AuthMethodMctlOAuth, "access_token"},
		{"other issuer", &User{viaJWT: true}, jwt("https://other.example.test"), AuthMethodOIDC, "id_token"},
		{"ci", &User{ci: true, viaJWT: true}, jwt("https://ci.example.test"), AuthMethodOIDC, "github_actions"},
		{"github", &User{githubTokenKind: "classic_pat"}, "ghp_x", AuthMethodGitHubToken, "classic_pat"},
		{"static", NewServiceUser(), "static", AuthMethodStaticToken, "static"},
		{"static shaped like a jwt", NewServiceUser(), jwt(oauth.BaseURL), AuthMethodStaticToken, "static"},
	}
	for _, c := range cases {
		setCredential(c.user, c.token, oauth)
		if method, kind := c.user.Credential(); method != c.method || kind != c.kind {
			t.Errorf("%s: credential = %s/%s, want %s/%s", c.name, method, kind, c.method, c.kind)
		}
	}
}

// The middleware, not the token's shape, says whether a JWT was verified, with
// the federation registry and without it.
func TestMiddlewareCredentialOfAStaticAndAJWTToken(t *testing.T) {
	oauth := &OAuthServer{BaseURL: "https://issuer.example.test", JWTSecret: []byte("0123456789abcdef0123456789abcdef")}
	signed, err := signJWT(jwtPayload{Issuer: oauth.BaseURL, Subject: "octocat", Audience: audience{oauth.BaseURL},
		ExpiresAt: time.Now().Add(time.Hour).Unix()}, oauth.JWTSecret)
	if err != nil {
		t.Fatal(err)
	}
	static := "h." + base64URL(`{"iss":"`+oauth.BaseURL+`"}`) + ".s"
	t.Setenv("MCTL_AGENT_SERVICE_TOKEN", static)
	for _, disabled := range []string{"false", "true"} {
		t.Setenv("MCTL_FEDERATION_DISABLED", disabled)
		for token, want := range map[string]string{static: AuthMethodStaticToken, signed: AuthMethodMctlOAuth} {
			var got string
			h := Middleware(nil, nil, nil, oauth)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				got, _ = UserFromContext(r.Context()).Credential()
			}))
			req := httptest.NewRequest(http.MethodGet, "/x", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if got != want {
				t.Errorf("federation disabled=%s: status %d, method %q, want %q", disabled, rec.Code, got, want)
			}
		}
	}
}
