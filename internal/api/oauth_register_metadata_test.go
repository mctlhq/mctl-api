// Copyright 2025 MCTL Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package api

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func registrationBody(t *testing.T, name string, uris []string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"client_name": name, "redirect_uris": uris})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func loopbackURIs(n int) []string {
	uris := make([]string, n)
	for i := range uris {
		uris[i] = "http://127.0.0.1:9/callback/" + strconv.Itoa(i)
	}
	return uris
}

// loopbackURIOfLen is a loopback callback of exactly n bytes.
func loopbackURIOfLen(n int) string {
	const base = "http://127.0.0.1:9/"
	return base + strings.Repeat("a", n-len(base))
}

func TestOAuthRegister_MetadataBounds(t *testing.T) {
	one := loopbackURIs(1)
	for _, tc := range []struct {
		name   string
		client string
		uris   []string
		want   string // error_description; "" means registered
	}{
		{"name at the bound", strings.Repeat("n", 256), one, ""},
		{"name at the bound counts characters, not bytes", strings.Repeat("д", 256), one, ""},
		{"name over the bound", strings.Repeat("n", 257), one, "client_name is too long"},
		{"punctuation and non-ASCII", "Claude Code (mctl) — тест", one, ""},
		{"no name", "", one, ""},
		{"control character", "bad\nname", one, "client_name contains invalid characters"},
		{"C1 control character", "bad\u0085name", one, "client_name contains invalid characters"},
		{"bidi override", "cli\u202e", one, "client_name contains invalid characters"},
		{"zero width space", "Cla\u200bude", one, "client_name contains invalid characters"},
		{"ten callbacks", "cli", loopbackURIs(10), ""},
		{"eleven callbacks", "cli", loopbackURIs(11), "too many redirect_uris"},
		{"callback at the bound", "cli", []string{loopbackURIOfLen(2048)}, ""},
		{"callback over the bound", "cli", []string{loopbackURIOfLen(2049)}, "redirect_uri is too long"},
		{"second callback over the bound", "cli", []string{one[0], loopbackURIOfLen(2049)}, "redirect_uri is too long"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router := NewRouter(Options{OAuthServer: newTestOAuth()})
			rec := postRegister(router, registrationBody(t, tc.client, tc.uris), "")
			if tc.want == "" {
				if rec.Code != http.StatusCreated {
					t.Fatalf("status = %d, want 201 body=%s", rec.Code, rec.Body.String())
				}
				return
			}
			var body map[string]string
			if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if rec.Code != http.StatusBadRequest || body["error"] != "invalid_client_metadata" || body["error_description"] != tc.want {
				t.Fatalf("status = %d body = %v, want 400 invalid_client_metadata %q", rec.Code, body, tc.want)
			}
		})
	}
}

// Every registration log line says who sent the request, with the user agent
// stripped of format characters and clipped.
func TestOAuthRegister_LogsCaller(t *testing.T) {
	var out bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&out, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	router := NewRouter(Options{OAuthServer: newTestOAuth()})
	for _, tc := range []struct{ msg, body string }{
		{"OAuth client registered", registrationBody(t, "cli", loopbackURIs(1))},
		{"OAuth client registration rejected: redirect_uri not allowed", registrationBody(t, "cli", []string{"https://evil.com/cb"})},
		{"OAuth client registration rejected: metadata out of bounds", registrationBody(t, "cli", loopbackURIs(11))},
	} {
		out.Reset()
		req := httptest.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(tc.body))
		req.RemoteAddr = "192.0.2.1:1234"
		req.Header.Set("User-Agent", "probe\u202e/1.0 "+strings.Repeat("u", maxUserAgentLen*2))
		router.ServeHTTP(httptest.NewRecorder(), req)

		var found bool
		for _, line := range strings.Split(out.String(), "\n") {
			var rec map[string]any
			if json.Unmarshal([]byte(line), &rec) != nil || rec["msg"] != tc.msg {
				continue
			}
			found = true
			if rec["client_ip"] != "192.0.2.1" {
				t.Errorf("%s: client_ip = %v, want 192.0.2.1", tc.msg, rec["client_ip"])
			}
			ua, _ := rec["user_agent"].(string)
			if !strings.HasPrefix(ua, "probe/1.0 u") || len(ua) > maxUserAgentLen {
				t.Errorf("%s: user_agent = %q (len %d), want it sanitized and clipped", tc.msg, ua, len(ua))
			}
		}
		if !found {
			t.Errorf("no %q log line in %s", tc.msg, out.String())
		}
	}
}

// The client_ip of a registration log line is the address resolved through
// the ingress and the edge, not the transport peer or a forged entry.
func TestOAuthRegister_LogsTheProxyResolvedClient(t *testing.T) {
	var out bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&out, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	proxies, err := ParseTrustedProxyCIDRs("10.0.0.9")
	if err != nil {
		t.Fatal(err)
	}
	edge, err := ParseTrustedProxyCIDRs("198.18.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	router := NewRouter(Options{OAuthServer: newTestOAuth(), TrustedProxyCIDRs: proxies, TrustedEdgeCIDRs: edge})
	for _, tc := range []struct{ msg, body string }{
		{"OAuth client registered", registrationBody(t, "cli", loopbackURIs(1))},
		{"OAuth client registration rejected: redirect_uri not allowed", registrationBody(t, "cli", []string{"https://evil.com/cb"})},
		{"OAuth client registration rejected: metadata out of bounds", registrationBody(t, "cli", loopbackURIs(11))},
	} {
		out.Reset()
		req := httptest.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(tc.body))
		req.RemoteAddr = "10.0.0.9:1234"
		req.Header.Set("X-Forwarded-For", "203.0.113.5, 198.18.0.7")
		req.Header.Set("Cf-Connecting-Ip", "198.51.100.7")
		router.ServeHTTP(httptest.NewRecorder(), req)

		var found bool
		for _, line := range strings.Split(out.String(), "\n") {
			var rec map[string]any
			if json.Unmarshal([]byte(line), &rec) != nil || rec["msg"] != tc.msg {
				continue
			}
			found = true
			if rec["client_ip"] != "198.51.100.7" {
				t.Errorf("%s: client_ip = %v, want 198.51.100.7", tc.msg, rec["client_ip"])
			}
		}
		if !found {
			t.Errorf("no %q log line in %s", tc.msg, out.String())
		}
	}
}

func TestRedirectHosts(t *testing.T) {
	got := redirectHosts([]string{
		"https://ChatGPT.com/connector/oauth/x?secret=1",
		"http://[::1]:9/cb",
		"http://127.0.0.1:9/cb",
		"http://127.0.0.1:10/other",
		"cursor://anysphere.cursor-mcp/oauth/callback",
		"urn:ietf:wg:oauth:2.0:oob",
	})
	if want := "127.0.0.1,::1,anysphere.cursor-mcp,chatgpt.com,invalid"; got != want {
		t.Errorf("redirectHosts = %q, want %q", got, want)
	}
}
