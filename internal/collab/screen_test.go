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

package collab

import (
	"strings"
	"testing"
)

// Every credential here is synthetic and assembled at run time, so that no
// scanner of this repository sees one in the source.
var (
	alnum48        = strings.Repeat("a1B2c3D4", 6)
	syntheticSK    = "sk-" + alnum48
	syntheticProj  = "sk-" + "proj-" + "Ab1_-" + strings.Repeat("x9", 12)
	syntheticAnt   = "sk-" + "ant-" + "api03-" + strings.Repeat("Qw_-7", 8)
	syntheticAIza  = "AIza" + strings.Repeat("B_-4x", 7)
	syntheticVault = "hvs" + "." + strings.Repeat("CAESIJ", 6)
	dashes         = strings.Repeat("-", 5)
)

func keyHeader(kind string) string { return dashes + "BEGIN " + kind + dashes }

func TestScreenTextRefuses(t *testing.T) {
	for _, c := range []struct{ text, rule string }{
		{"a\x00b", RuleNULByte},
		{"\x00", RuleNULByte},
		// secretscan runs first and keeps its own names.
		{"ghp_" + strings.Repeat("a", 36), "github-pat"},
		{"AKIA" + strings.Repeat("A", 16), "aws-access-key-id"},
		{keyHeader("RSA PRIVATE KEY"), "private-key"},
		{"api_key: " + strings.Repeat("z", 16), "generic-credential-assignment"},

		{`password = "hunter2"`, RuleQuotedCredential},
		{`PASSWORD="x"`, RuleQuotedCredential},
		{`db_password := "pw"`, RuleQuotedCredential},
		{`client.Secret = 'abc'`, RuleQuotedCredential},
		{"token =\n\t\"short\"", RuleQuotedCredential},
		{`{"client_secret": "abc"}`, RuleJSONClientSecret},
		{`"CLIENT_SECRET":"abc"`, RuleJSONClientSecret},
		{"postgres://app:pw@db.internal:5432/x", RuleURLCredentials},
		{"redis://:pw@localhost:6379", RuleURLCredentials},
		{"see (https://user:p%40ss@example.com).", RuleURLCredentials},
		{"git+ssh://u:p@host/repo", RuleURLCredentials},
		// An apostrophe is legal in both parts, and "@" in the user.
		{"postgres://app:pa'ss@db/x", RuleURLCredentials},
		{"postgres://app:pa''ss@db/x", RuleURLCredentials},
		{"postgres://app:pass'@db/x", RuleURLCredentials},
		{"postgres://o'brien:pw@db/x", RuleURLCredentials},
		{"postgres://admin@srv:Pa55w0rd@srv.postgres.database.azure.com/db", RuleURLCredentials},
		{"https://me@example.com:hunter2@git.example.com/r", RuleURLCredentials},
		{"url = 'postgres://app:pw@db/x'", RuleURLCredentials},

		{syntheticSK, RuleSKAPIKey},
		{"key " + syntheticSK + " end", RuleSKAPIKey},
		{"sk-" + strings.Repeat("a", 32), RuleSKAPIKey},
		{syntheticProj, RuleSKAPIKey},
		{"sk-" + "proj-" + strings.Repeat("a", 20), RuleSKAPIKey},
		{"sk-" + "svcacct-" + strings.Repeat("a", 20), RuleSKAPIKey},
		{"sk-" + "admin-" + strings.Repeat("a", 20), RuleSKAPIKey},
		{syntheticAnt, RuleSKAPIKey},
		{"sk-" + "ant-" + strings.Repeat("a", 20), RuleSKAPIKey},
		{"KEY=" + syntheticProj, RuleSKAPIKey},
		{`("` + syntheticAnt + `")`, RuleSKAPIKey},
		{"line\n" + syntheticSK, RuleSKAPIKey},

		{syntheticVault, RuleVaultToken},
		{"hvs" + "." + strings.Repeat("a", 20), RuleVaultToken},
		{syntheticAIza, RuleGoogleAPIKey},
		{"k=" + syntheticAIza + "&v=1", RuleGoogleAPIKey},

		{keyHeader("ENCRYPTED PRIVATE KEY"), RulePrivateKeyHeading},
		{keyHeader("DSA PRIVATE KEY"), RulePrivateKeyHeading},
		{keyHeader("PGP PRIVATE KEY BLOCK"), RulePrivateKeyHeading},
		{"---- BEGIN SSH2 ENCRYPTED " + "PRIVATE KEY ----", RulePrivateKeyHeading},
	} {
		if rule, found := ScreenText(c.text); !found || rule != c.rule {
			t.Errorf("ScreenText(%q) = %q, %v, want %q", c.text, rule, found, c.rule)
		}
	}
}

func TestScreenTextAccepts(t *testing.T) {
	for _, text := range []string{
		"",
		"# ADR 1\nWe use PostgreSQL.\n",
		// Required by the contract: ordinary words that contain "sk-".
		"docs/task-breakdown-for-implementation.md",
		"risk-assessment-and-mitigation-plan",
		"disk-pressure-eviction-threshold",
		// The left boundary alone must keep these out.
		"task-" + alnum48,
		"a_sk-" + alnum48,
		"x-sk-" + "proj-" + strings.Repeat("a", 30),
		"9sk-" + "ant-" + strings.Repeat("a", 30),
		// One short of every length.
		"sk-" + strings.Repeat("a", 31),
		"sk-" + "proj-" + strings.Repeat("a", 19),
		"sk-" + "ant-" + strings.Repeat("a", 19),
		"sk-learn-is-a-python-library-for-machine-learning",
		"hvs" + "." + strings.Repeat("a", 19),
		"AIza" + strings.Repeat("a", 34),

		"password = os.Getenv(\"DB\")",
		`password = ""`,
		`if token == "" {`,
		`tokenizer = "bpe"`,
		"The secret of the design is simplicity.",
		`"client_secret": ""`,
		`"client_secret_ref": "vault/path"`,
		"https://example.com:8080/a@b",
		"https://user@example.com/",
		"postgres://app@db:5432/x",
		"mailto:a@example.com",
		`{"url":"http://localhost:80","mail":"a@b.example"}`,
		"see http://example.com: ask admin@example.com",
		// A closing quote ends the URL, in the password and in the user.
		"['http://localhost:80','a@example.com']",
		"{'url':'http://localhost:80','mail':'a@example.com'}",
		"{'http://example.com':'admin@example.com'}",
		"f('http://localhost:80');x='a@example.com'",
		"['http://localhost:80']:a@example.com",
		"{'u':'http://localhost:80'}a@example.com",
		"('http://localhost:80'):a@example.com",
		"'http://localhost:80':a@example.com",
		"{'http://example.com':'mailto:admin@example.com'}",
		"postgres://app:@db/x",
		"'http://localhost:80';a@example.com",
		"['http://example.com',x:'a@example.com']",
		"'http://example.com';x:a@example.com",
		"'http://example.com')x:a@example.com",
		"'http://example.com']x:a@example.com",
		"'http://example.com'}x:a@example.com",
		// The left boundary of "sk-" excludes uppercase letters too.
		"A" + "sk-" + alnum48,
		keyHeader("PUBLIC KEY"),
		keyHeader("CERTIFICATE"),
		"We BEGIN by rotating the PRIVATE KEY.",
	} {
		if rule, found := ScreenText(text); found || rule != "" {
			t.Errorf("ScreenText(%q) = %q, %v, want clean", text, rule, found)
		}
	}
}
