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
	"regexp"
	"strings"

	"github.com/mctlhq/mctl-api/internal/secretscan"
)

// Screening of shared text (contract C6): the repository secret scan plus a
// profile of this package only. It is best effort; the human preview is the
// control.

// Rule names of the collaboration profile. A text refused by secretscan carries
// the secretscan pattern name instead.
const (
	RuleNULByte           = "nul-byte"
	RuleQuotedCredential  = "quoted-credential-assignment" //nolint:gosec // a rule name, not a credential
	RuleJSONClientSecret  = "json-client-secret"           //nolint:gosec // a rule name, not a credential
	RuleURLCredentials    = "url-credentials"
	RuleSKAPIKey          = "sk-api-key" //nolint:gosec // a rule name, not a credential
	RuleVaultToken        = "vault-token"
	RuleGoogleAPIKey      = "google-api-key"
	RulePrivateKeyHeading = "private-key-header"
)

// A URL with "user:password@". The user may itself hold "@" (an e-mail or a
// "user@server" login). Both parts may hold an apostrophe, but not one that
// closes a quoted string, that is one before , ; : ) ] or }: otherwise the list
// ['http://host:80','a@example.com'] would read as a credential.
const (
	urlUser        = `(?:[^\s/?#:"'<>]|'+[^\s/?#:"'<>,;)\]}])*`
	urlPassword    = `(?:[^\s/?#@"'<>]|'+[^\s/?#@"'<>,;:)\]}])+'*` //nolint:gosec // a pattern, not a credential
	urlCredentials = `[A-Za-z][A-Za-z0-9+.-]*://` + urlUser + `:` + urlPassword + `@`
)

var collabPatterns = []struct {
	rule string
	re   *regexp.Regexp
}{
	{RulePrivateKeyHeading, regexp.MustCompile(`-{4,5} ?BEGIN [^\r\n-]*PRIVATE KEY`)},
	// The left boundary keeps words such as "task-..." and "risk-..." out.
	{RuleSKAPIKey, regexp.MustCompile(`(^|[^A-Za-z0-9_-])sk-((proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|ant-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{32,})`)},
	{RuleVaultToken, regexp.MustCompile(`hvs\.[A-Za-z0-9_-]{20,}`)},
	{RuleGoogleAPIKey, regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`)},
	{RuleJSONClientSecret, regexp.MustCompile(`(?i)"client_secret"\s*:\s*"[^"\r\n]+"`)},
	{RuleURLCredentials, regexp.MustCompile(urlCredentials)},
	{RuleQuotedCredential, regexp.MustCompile(`(?i)(password|secret|token)\s*:?=\s*("[^"\r\n]+"|'[^'\r\n]+')`)},
}

// ScreenText reports whether text appears to carry a credential or a NUL byte.
// It returns the rule name only, never any part of the text.
func ScreenText(text string) (rule string, found bool) {
	if strings.IndexByte(text, 0) >= 0 {
		return RuleNULByte, true
	}
	if name, found := secretscan.Scan([]byte(text)); found {
		return name, true
	}
	for _, p := range collabPatterns {
		if p.re.MatchString(text) {
			return p.rule, true
		}
	}
	return "", false
}
