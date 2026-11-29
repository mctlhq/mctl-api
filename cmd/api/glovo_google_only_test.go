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

package main

import (
	"strings"
	"testing"

	mctlapi "github.com/mctlhq/mctl-api/internal/api"
)

// GLOVO_GOOGLE_ONLY_MODE: off and shadow boot with any configuration;
// anything unknown refuses the boot, so a typo is never read as off. enforce
// without a Google sign-in to enforce is refused too (see below).
func TestGlovoGoogleOnlyModeAtBoot(t *testing.T) {
	base := func(raw string) config {
		return config{OAuthGitHubClientID: "gh", OAuthJWTSecret: "k", GlovoGoogleOnlyRaw: raw}
	}
	for _, tc := range []struct {
		raw  string
		want mctlapi.GlovoGoogleOnlyMode
	}{{"", mctlapi.GlovoGoogleOnlyOff}, {"off", mctlapi.GlovoGoogleOnlyOff}, {"shadow", mctlapi.GlovoGoogleOnlyShadow}} {
		c := base(tc.raw)
		if err := c.validate(); err != nil {
			t.Errorf("GLOVO_GOOGLE_ONLY_MODE=%q: validate = %v, want it to boot", tc.raw, err)
		}
		if got := c.glovoGoogleOnlyMode(); got != tc.want {
			t.Errorf("GLOVO_GOOGLE_ONLY_MODE=%q: mode = %q, want %q", tc.raw, got, tc.want)
		}
	}
	for _, raw := range []string{"ENFORCE", "Shadow", "on", "true", "garbage"} {
		c := base(raw)
		err := c.validate()
		if err == nil || !strings.Contains(err.Error(), "GLOVO_GOOGLE_ONLY_MODE") {
			t.Errorf("GLOVO_GOOGLE_ONLY_MODE=%q: validate = %v, want a refusal naming the variable", raw, err)
		}
		// Even if validate were skipped, a refused value never becomes a
		// working mode.
		if got := c.glovoGoogleOnlyMode(); got != mctlapi.GlovoGoogleOnlyOff {
			t.Errorf("GLOVO_GOOGLE_ONLY_MODE=%q: mode = %q, want off", raw, got)
		}
	}
}

// enforce boots only where a person could still sign in to Glovo: through
// ZITADEL, in principal mode, with the customers Google IdP.
func TestGlovoGoogleOnlyEnforceAtBoot(t *testing.T) {
	const org, google = "395272528420931285", "395272528420932777"
	ready := func(upstream string) config {
		c := zitadelUpstreamConfig(upstream)
		c.OIDCProvidersRaw = testCustomersProviders
		c.ZitadelHook = zitadelHookConfig{CustomersOrgID: org, GoogleIdPID: google}
		c.TenantAuthzModeRaw = "principal"
		return c
	}
	check := func(c config) error {
		c.GlovoGoogleOnlyRaw = "enforce"
		mode, err := mctlapi.ParseTenantAuthzMode(c.TenantAuthzModeRaw)
		if err != nil {
			t.Fatal(err)
		}
		return c.validateGlovoGoogleOnly(mode)
	}
	for _, upstream := range []string{"zitadel", "both"} {
		c := ready(upstream)
		if err := check(c); err != nil {
			t.Errorf("enforce under %s with everything configured: %v", upstream, err)
		}
		c.GlovoGoogleOnlyRaw = "enforce"
		if got := c.glovoGoogleOnlyMode(); got != mctlapi.GlovoGoogleOnlyEnforce {
			t.Errorf("mode = %q, want enforce", got)
		}
	}
	for name, tc := range map[string]struct {
		change func(*config)
		want   string
	}{
		"github upstream":           {func(c *config) { c.OAuthUpstreamRaw = "github" }, "OAUTH_UPSTREAM"},
		"unset upstream":            {func(c *config) { c.OAuthUpstreamRaw = "" }, "OAUTH_UPSTREAM"},
		"legacy authz":              {func(c *config) { c.TenantAuthzModeRaw = "" }, "TENANT_AUTHZ_MODE"},
		"shadow authz":              {func(c *config) { c.TenantAuthzModeRaw = "shadow" }, "TENANT_AUTHZ_MODE"},
		"no Google IdP":             {func(c *config) { c.ZitadelHook.GoogleIdPID = "" }, "Google sign-in"},
		"IdP of another org":        {func(c *config) { c.ZitadelHook.CustomersOrgID = "395272528420930001" }, "Google sign-in"},
		"no customers organization": {func(c *config) { c.OIDCProvidersRaw = testZitadelProviders }, "Google sign-in"},
		"no provider entry":         {func(c *config) { c.OIDCProvidersRaw = "" }, "Google sign-in"},
	} {
		c := ready("zitadel")
		tc.change(&c)
		err := check(c)
		if err == nil || !strings.Contains(err.Error(), "GLOVO_GOOGLE_ONLY_MODE=enforce") || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want a refusal naming %q", name, err, tc.want)
		}
		// The same configuration still boots the guard off or in shadow.
		for _, raw := range []string{"off", "shadow"} {
			c.GlovoGoogleOnlyRaw = raw
			mode, _ := mctlapi.ParseTenantAuthzMode(c.TenantAuthzModeRaw)
			if err := c.validateGlovoGoogleOnly(mode); err != nil {
				t.Errorf("%s with %s: %v", name, raw, err)
			}
		}
	}
	// validate is what main calls, so the refusal has to come out of it.
	c := config{OAuthGitHubClientID: "gh", OAuthJWTSecret: "k", GlovoGoogleOnlyRaw: "enforce"}
	if err := c.validate(); err == nil || !strings.Contains(err.Error(), "GLOVO_GOOGLE_ONLY_MODE=enforce") {
		t.Errorf("validate = %v, want the enforce refusal", err)
	}
}
