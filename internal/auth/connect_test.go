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

package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestNormalizeConnectHost(t *testing.T) {
	for _, tc := range []struct {
		raw           string
		isConnect, ok bool
	}{
		{"connect.mctl.ai", true, true},
		{"CONNECT.MCTL.AI", true, true},
		{"Connect.Mctl.Ai:443", true, true},
		{"connect.mctl.ai:80", true, false},
		{"connect.mctl.ai:8443", true, false},
		{"connect.mctl.ai:", true, false},
		{"connect.mctl.ai.", true, false},
		{"connect.mctl.ai.:443", true, false},
		{"connect.mctl.ai:abc", true, false},
		{"connect.mctl.ai:443:443", true, false},
		{"api.mctl.ai", false, true},
		{"api.mctl.ai:8443", false, true},
		{"connect.mctl.ai.evil.example", false, true},
		{"xconnect.mctl.ai", false, true},
		{"[::1]:443", false, true},
		{"[::1]", false, true},
		{"", false, true},
		{"garbage:::", false, true},
	} {
		isC, ok := NormalizeConnectHost(tc.raw)
		if isC != tc.isConnect || ok != tc.ok {
			t.Errorf("NormalizeConnectHost(%q) = %v, %v; want %v, %v", tc.raw, isC, ok, tc.isConnect, tc.ok)
		}
	}
}

func TestValidateConnectCollisions(t *testing.T) {
	o := newResourceServer(t)
	if err := o.ValidateConnectCollisions(); err != nil {
		t.Fatalf("clean server: %v", err)
	}
	for name, mut := range map[string]func(o *OAuthServer){
		"base url":       func(o *OAuthServer) { o.BaseURL = ConnectBaseURL },
		"base url slash": func(o *OAuthServer) { o.BaseURL = ConnectBaseURL + "/" },
		"base on host":   func(o *OAuthServer) { o.BaseURL = "https://connect.mctl.ai/api" },
		"audience":       func(o *OAuthServer) { o.AccessTokenAudience = ConnectResource },
		"support":        func(o *OAuthServer) { o.SupportResource = ConnectResource },
		"support host":   func(o *OAuthServer) { o.SupportResource = "https://connect.mctl.ai" },
		"glovo":          func(o *OAuthServer) { o.GlovoResource = ConnectResource + "/" },
		"glovo link":     func(o *OAuthServer) { o.GlovoLinkResource = ConnectResource },
		"downstream":     func(o *OAuthServer) { o.DownstreamResources = []DownstreamResource{{Resource: ConnectResource}} },
	} {
		t.Run(name, func(t *testing.T) {
			o := newResourceServer(t)
			mut(o)
			if err := o.ValidateConnectCollisions(); err == nil {
				t.Fatal("collision accepted")
			}
		})
	}
}

func TestResolveConnectResource(t *testing.T) {
	o := newResourceServer(t)
	for _, v := range []string{ConnectResource, ConnectResource + "/"} {
		if _, err := o.ResolveResource([]string{v}); !errors.Is(err, ErrConnectNotReady) || !errors.Is(err, ErrInvalidTarget) {
			t.Fatalf("not ready %q: %v", v, err)
		}
	}
	o.ConnectReady = true
	if got, err := o.ResolveResource([]string{ConnectResource}); err != nil || got != ConnectResource {
		t.Fatalf("ready: %q %v", got, err)
	}
	if got, err := o.FlowResource([]string{ConnectResource}); err != nil || got != ConnectResource {
		t.Fatalf("flow resource: %q %v", got, err)
	}
	for _, v := range []string{
		"https://connect.mctl.ai",
		"https://connect.mctl.ai/other",
		"https://connect.mctl.ai/mcp/x",
		"http://connect.mctl.ai/mcp",
		ConnectResource + "#frag",
	} {
		if _, err := o.ResolveResource([]string{v}); !errors.Is(err, ErrInvalidTarget) {
			t.Errorf("%q resolved: %v", v, err)
		}
	}
	if _, err := o.ResolveResource([]string{ConnectResource, ConnectResource}); !errors.Is(err, ErrInvalidTarget) {
		t.Errorf("two values: %v", err)
	}
	if _, err := o.ResolveResource([]string{ConnectResource, o.BaseURL}); !errors.Is(err, ErrInvalidTarget) {
		t.Errorf("mixed values: %v", err)
	}
}

func TestConnectExactAudience(t *testing.T) {
	o := newResourceServer(t)
	o.GlovoResource = GlovoResourceIntended
	o.DownstreamResources = []DownstreamResource{{Resource: testTGRes}}
	mint := func(aud audience) string {
		tok, err := signJWT(jwtPayload{Issuer: o.BaseURL, Subject: "alice", Audience: aud,
			ExpiresAt: time.Now().Add(time.Hour).Unix()}, o.JWTSecret)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	// Classification does not depend on readiness.
	for _, ready := range []bool{false, true} {
		o.ConnectReady = ready
		u, err := o.ValidateJWT(mint(audience{ConnectResource}))
		if err != nil || !u.IsConnectAudience() || u.IsGlovoAudience() || u.IsSupportAudience() {
			t.Fatalf("singleton connect aud (ready=%v): %v", ready, err)
		}
		if aud, _ := u.TokenAudience(); len(aud) != 1 || aud[0] != ConnectResource {
			t.Fatalf("token audience = %v", aud)
		}
		for _, aud := range []audience{
			{ConnectResource, o.BaseURL},
			{o.BaseURL, ConnectResource},
			{ConnectResource, testSupportRes},
			{ConnectResource, GlovoResourceIntended},
			{ConnectResource, testTGRes},
			{ConnectResource, ConnectResource},
			{ConnectResource, "https://other.example"},
		} {
			if _, err := o.ValidateJWT(mint(aud)); err == nil || !strings.Contains(err.Error(), "connect") {
				t.Fatalf("aud %v: err = %v, want a connect aud_mismatch", aud, err)
			}
		}
	}
	// Never a Connect token: default, support, aud-less (grace) and empty.
	for name, aud := range map[string]audience{"default": {o.BaseURL}, "support": {testSupportRes}, "aud-less": nil, "empty": {}} {
		u, err := o.ValidateJWT(mint(aud))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if u.IsConnectAudience() {
			t.Fatalf("%s token reported as connect", name)
		}
	}
	var nilUser *User
	if nilUser.IsConnectAudience() || (&User{ID: "x"}).IsConnectAudience() {
		t.Fatal("non-connect caller reported as connect")
	}
}

// Asymmetric signing keys: the same rules hold, and a missing audience is
// refused outright.
func TestConnectExactAudienceAsymmetric(t *testing.T) {
	o, _ := newDownstreamServer(t)
	mint := func(aud audience) string {
		tok, err := o.signAccessToken(jwtPayload{Issuer: o.BaseURL, Subject: "alice", Audience: aud,
			ExpiresAt: time.Now().Add(time.Hour).Unix()})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	if u, err := o.ValidateJWT(mint(audience{ConnectResource})); err != nil || !u.IsConnectAudience() {
		t.Fatalf("singleton: %v", err)
	}
	for _, aud := range []audience{
		{ConnectResource, o.BaseURL}, {ConnectResource, testSupportRes}, {ConnectResource, testTGRes}, {ConnectResource, testAliceRes},
	} {
		if _, err := o.ValidateJWT(mint(aud)); err == nil {
			t.Fatalf("aud %v accepted", aud)
		}
	}
	for _, aud := range []audience{nil, {}} {
		if _, err := o.ValidateJWT(mint(aud)); err == nil {
			t.Fatalf("aud %v accepted under asymmetric signing", aud)
		}
	}
}

// The flag survives the federation (local OAuth provider) path to auth.User.
func TestConnectAudienceThroughFederation(t *testing.T) {
	o := newResourceServer(t)
	tok, err := signJWT(jwtPayload{Issuer: o.BaseURL, Subject: "alice", Audience: audience{ConnectResource},
		ExpiresAt: time.Now().Add(time.Hour).Unix()}, o.JWTSecret)
	if err != nil {
		t.Fatal(err)
	}
	v, err := newLocalOAuthProvider(o).Verify(context.Background(), tok)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Claims.ConnectAudience {
		t.Fatal("provider dropped ConnectAudience")
	}
	if u := userFromVerified(v); !u.IsConnectAudience() {
		t.Fatal("userFromVerified dropped the connect audience (github provider)")
	}
	pv := *v
	pv.Identity = Identity{Provider: ProviderPrincipal, Subject: testUserPID, Display: "alice", Kind: KindHuman}
	if u := userFromVerified(&pv); !u.IsConnectAudience() {
		t.Fatal("userFromVerified dropped the connect audience (principal provider)")
	}
	// Another token never sets it.
	other, _ := signJWT(jwtPayload{Issuer: o.BaseURL, Subject: "alice", Audience: audience{o.BaseURL},
		ExpiresAt: time.Now().Add(time.Hour).Unix()}, o.JWTSecret)
	ov, err := newLocalOAuthProvider(o).Verify(context.Background(), other)
	if err != nil || ov.Claims.ConnectAudience || userFromVerified(ov).IsConnectAudience() {
		t.Fatalf("default token reported as connect: %v", err)
	}
}

// Code exchange and refresh preserve the Connect resource, refuse another one,
// and refuse Connect itself while it is not ready, including for a session
// that began while it was.
func TestConnectTokenLifecycle(t *testing.T) {
	ctx := context.Background()
	o, _ := newDownstreamServer(t)
	o.ConnectReady = true
	code, err := downstreamCode(t, o, testUserPID, ConnectResource)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := o.ExchangeCodeForResource(ctx, code, "v", "c", testRedirect, ClientAssertion{}, []string{o.BaseURL}); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("connect code for the default resource: %v", err)
	}
	access, refresh, err := o.ExchangeCodeForResource(ctx, code, "v", "c", testRedirect, ClientAssertion{}, []string{ConnectResource})
	if err != nil {
		// The refused attempt may have spent the code; issue another.
		code, err = downstreamCode(t, o, testUserPID, ConnectResource)
		if err != nil {
			t.Fatal(err)
		}
		access, refresh, err = o.ExchangeCodeForResource(ctx, code, "v", "c", testRedirect, ClientAssertion{}, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	if c := claimsOf(t, access); c["aud"] != ConnectResource {
		t.Fatalf("aud = %v, want exactly %s", c["aud"], ConnectResource)
	}
	if _, _, err := o.RefreshAccessTokenForResource(ctx, refresh, "c", ClientAssertion{}, []string{o.BaseURL}); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("connect refresh for the default resource: %v", err)
	}
	access, refresh, err = o.RefreshAccessTokenForResource(ctx, refresh, "c", ClientAssertion{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c := claimsOf(t, access); c["aud"] != ConnectResource {
		t.Fatalf("refreshed aud = %v", c["aud"])
	}

	// The reverse: a default session never mints for Connect.
	dcode, err := downstreamCode(t, o, testUserPID, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := o.ExchangeCodeForResource(ctx, dcode, "v", "c", testRedirect, ClientAssertion{}, []string{ConnectResource}); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("default code for connect: %v", err)
	}

	// Not ready: the session started while ready mints nothing.
	pending, err := downstreamCode(t, o, testUserPID, ConnectResource)
	if err != nil {
		t.Fatal(err)
	}
	o.ConnectReady = false
	if _, _, err := o.RefreshAccessTokenForResource(ctx, refresh, "c", ClientAssertion{}, nil); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("refresh while not ready: %v", err)
	}
	if _, _, err := o.RefreshAccessTokenForResource(ctx, refresh, "c", ClientAssertion{}, []string{ConnectResource}); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("refresh naming connect while not ready: %v", err)
	}
	if _, _, err := o.ExchangeCodeForResource(ctx, pending, "v", "c", testRedirect, ClientAssertion{}, nil); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("exchange while not ready: %v", err)
	}
	if _, err := o.FlowResource([]string{ConnectResource}); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("authorize while not ready: %v", err)
	}
}
