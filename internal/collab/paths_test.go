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

func TestValidateSourcePath(t *testing.T) {
	long := strings.Repeat("a", 255)
	for _, p := range []string{
		"a", "docs/adr-001.md", "a/b/c/d.go", "with space/and (parens).md", "unicode/\u00e9t\u00e9-\u65e5\u672c.md",
		long, strings.Repeat("\u00e9", 127) + "a",
		"a~/b", "docs/~draft.md", "docs/a:b.md", ".github/workflows/ci.yml", ".gitignore", "a/.gitkeep",
		".envrc", "env", "config.env", "docs/environment.md", "npmrc", "a.pem.md", "keys.go", "monkey", "turkey.md",
		"a/id_dsa", "my_id_rsa", ".ssh-notes/a", "aws/config", "a..b", "...", ".env/readme.md",
	} {
		if rule, ok := ValidateSourcePath(p); !ok || rule != "" {
			t.Errorf("ValidateSourcePath(%q) = %q, %v, want accepted", p, rule, ok)
		}
	}
	for _, c := range []struct{ path, rule string }{
		{"", RulePathEmpty},
		{long + "a", RuleLabelTooLong},
		{strings.Repeat("\u00e9", 128), RuleLabelTooLong},
		{"a/\xff", RuleLabelUTF8},
		{"a/\xed\xa0\x80", RuleLabelUTF8},
		{"a\x00b", RuleLabelControl},
		{"a\nb", RuleLabelControl},
		{"a\tb", RuleLabelControl},
		{"a\x7fb", RuleLabelControl},
		{"a\u0085b", RuleLabelControl},
		{"a\u200bb", RuleLabelFormat},
		{"a\u202eb", RuleLabelFormat},
		{"a\u2066b", RuleLabelFormat},
		{"a\ufeffb", RuleLabelFormat},
		{"a\u00adb", RuleLabelFormat},
		{"a\U000e0041b", RuleLabelFormat},
		{"a\u2028b", RuleLabelSeparator},
		{"a\u2029b", RuleLabelSeparator},
		{"/etc/passwd", RulePathAbsolute},
		{"/", RulePathAbsolute},
		{"docs/", RulePathTrailing},
		{`docs\a.md`, RulePathBackslash},
		{"~/a", RulePathHome},
		{"~user", RulePathHome},
		{"C:/a", RulePathColon},
		{"https://example.com/a", RulePathColon},
		{"a:b", RulePathColon},
		{"a//b", RulePathEmptySegment},
		{".", RulePathDotSegment},
		{"..", RulePathDotSegment},
		{"./a", RulePathDotSegment},
		{"a/../b", RulePathDotSegment},
		{"a/..", RulePathDotSegment},
		{".git/config", RulePathSecretDir},
		{"a/.ssh/known_hosts", RulePathSecretDir},
		{"a/.aws/credentials", RulePathSecretDir},
		{".GIT/config", RulePathSecretDir},
		{"a/.Ssh", RulePathSecretDir},
		{".env", RulePathSecretFile},
		{"a/.ENV", RulePathSecretFile},
		{".env.local", RulePathSecretFile},
		{"a/.Env.Production", RulePathSecretFile},
		{".npmrc", RulePathSecretFile},
		{"a/.NpmRc", RulePathSecretFile},
		{".netrc", RulePathSecretFile},
		{"id_rsa", RulePathSecretFile},
		{"a/ID_RSA.pub", RulePathSecretFile},
		{"id_ed25519", RulePathSecretFile},
		{"a/id_ed25519_work", RulePathSecretFile},
		{"server.pem", RulePathSecretFile},
		{"a/SERVER.PEM", RulePathSecretFile},
		{"a/tls.key", RulePathSecretFile},
		{"a/store.p12", RulePathSecretFile},
		{"a/store.PFX", RulePathSecretFile},
	} {
		if rule, ok := ValidateSourcePath(c.path); ok || rule != c.rule {
			t.Errorf("ValidateSourcePath(%q) = %q, %v, want %q", c.path, rule, ok, c.rule)
		}
	}
}

func TestValidateSectionAndRevision(t *testing.T) {
	for name, validate := range map[string]func(string) (string, bool){
		"section": ValidateSection, "revision": ValidateRevision,
	} {
		for _, s := range []string{
			"", "abc123", "## Decision / 2: why?", "/leading", `a\b`, "..", ".env", "~x:y",
			strings.Repeat("a", 200), strings.Repeat("\u00e9", 100), "\u00a0",
		} {
			if rule, ok := validate(s); !ok || rule != "" {
				t.Errorf("%s %q = %q, %v, want accepted", name, s, rule, ok)
			}
		}
		for _, c := range []struct{ value, rule string }{
			{strings.Repeat("a", 201), RuleLabelTooLong},
			{strings.Repeat("\u00e9", 100) + "a", RuleLabelTooLong},
			{"\xff", RuleLabelUTF8},
			{"a\x00", RuleLabelControl},
			{"a\r", RuleLabelControl},
			{"a\n", RuleLabelControl},
			{"a\u009f", RuleLabelControl},
			{"a\u200d", RuleLabelFormat},
			{"\u200fa", RuleLabelFormat},
			{"a\u2028", RuleLabelSeparator},
			{"a\u2029", RuleLabelSeparator},
		} {
			if rule, ok := validate(c.value); ok || rule != c.rule {
				t.Errorf("%s %q = %q, %v, want %q", name, c.value, rule, ok, c.rule)
			}
		}
	}
}
