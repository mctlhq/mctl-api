// Copyright 2026 MCTL Authors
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

package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mctlhq/mctl-api/internal/api"
	"github.com/mctlhq/mctl-api/internal/auth"
)

func TestConfigureConnectIsNotReadyByDefault(t *testing.T) {
	o := auth.NewOAuthServer("https://api.example", "c", "s", []byte("secret"), nil, auth.NewGitHubValidator(nil))
	routes, err := configureConnect(o, nil, http.NotFoundHandler())
	if err != nil {
		t.Fatal(err)
	}
	if routes.Ready || o.ConnectReady {
		t.Fatal("connect must not be ready in this build")
	}
	if _, rerr := o.ResolveResource([]string{auth.ConnectResource}); rerr == nil {
		t.Fatal("the connect resource resolved while not ready")
	}
	router := api.NewRouter(api.Options{OAuthServer: o, Connect: routes})
	req := httptest.NewRequest("GET", "/.well-known/oauth-protected-resource", nil)
	req.Host = auth.ConnectHost
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("connect host = %d, want 503", rec.Code)
	}
}

func TestConfigureConnectRefusesCollisions(t *testing.T) {
	o := auth.NewOAuthServer("https://api.example", "c", "s", []byte("secret"), nil, auth.NewGitHubValidator(nil))
	o.SupportResource = auth.ConnectResource
	if _, err := configureConnect(o, nil, nil); err == nil {
		t.Fatal("a support resource equal to the connect resource was accepted")
	}
	o = auth.NewOAuthServer("https://api.example", "c", "s", []byte("secret"), nil, auth.NewGitHubValidator(nil))
	if _, err := configureConnect(o, &api.GlovoBasketRoutes{Host: "Connect.Mctl.AI"}, nil); err == nil {
		t.Fatal("a Glovo basket host equal to the connect host was accepted")
	}
	// A port-qualified basket host names the reserved host too.
	o = auth.NewOAuthServer("https://api.example", "c", "s", []byte("secret"), nil, auth.NewGitHubValidator(nil))
	if _, err := configureConnect(o, &api.GlovoBasketRoutes{Host: "connect.mctl.ai:443"}, nil); err == nil {
		t.Fatal("a port-qualified Glovo basket host equal to the connect host was accepted")
	}
	if _, err := configureConnect(nil, nil, nil); err == nil {
		t.Fatal("a nil OAuth server was accepted")
	}
}
