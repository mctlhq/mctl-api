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
	"unicode"
	"unicode/utf8"
)

// Rules for the labels of a document (contract C6). A path is a label the
// server never opens. Each check returns the name of the broken rule, never the
// value.

// Byte limits of the labels.
const (
	MaxSourcePathBytes     = 255
	MaxSourceSectionBytes  = 200
	MaxSourceRevisionBytes = 200
)

// Rule names of label refusals.
const (
	RuleLabelUTF8        = "label-not-utf8"
	RuleLabelTooLong     = "label-too-long"
	RuleLabelControl     = "label-control-character"
	RuleLabelFormat      = "label-format-character"
	RuleLabelSeparator   = "label-line-separator"
	RulePathEmpty        = "path-empty"
	RulePathAbsolute     = "path-leading-slash"
	RulePathTrailing     = "path-trailing-slash"
	RulePathBackslash    = "path-backslash"
	RulePathEmptySegment = "path-empty-segment"
	RulePathDotSegment   = "path-dot-segment"
	RulePathHome         = "path-leading-tilde"
	RulePathColon        = "path-colon-in-first-segment"
	RulePathSecretDir    = "path-secret-directory"
	RulePathSecretFile   = "path-secret-file"
)

var (
	secretDirs         = []string{".git", ".ssh", ".aws"}
	secretFiles        = []string{".env", ".npmrc", ".netrc"}
	secretFilePrefixes = []string{".env.", "id_rsa", "id_ed25519"}
	secretFileSuffixes = []string{".pem", ".key", ".p12", ".pfx"}
)

// ValidateSourcePath checks a document path. ok is false when it is refused,
// and rule then names why. Secret directory and file names are matched without
// regard to case: a case-insensitive file system makes them the same names.
func ValidateSourcePath(path string) (rule string, ok bool) {
	if path == "" {
		return RulePathEmpty, false
	}
	if rule, ok := validateLabel(path, MaxSourcePathBytes); !ok {
		return rule, false
	}
	switch {
	case strings.HasPrefix(path, "/"):
		return RulePathAbsolute, false
	case strings.HasSuffix(path, "/"):
		return RulePathTrailing, false
	case strings.Contains(path, `\`):
		return RulePathBackslash, false
	case strings.HasPrefix(path, "~"):
		return RulePathHome, false
	}
	segments := strings.Split(path, "/")
	if strings.Contains(segments[0], ":") {
		return RulePathColon, false
	}
	for _, seg := range segments {
		switch seg {
		case "":
			return RulePathEmptySegment, false
		case ".", "..":
			return RulePathDotSegment, false
		}
		for _, d := range secretDirs {
			if strings.EqualFold(seg, d) {
				return RulePathSecretDir, false
			}
		}
	}
	if isSecretFile(strings.ToLower(segments[len(segments)-1])) {
		return RulePathSecretFile, false
	}
	return "", true
}

// isSecretFile reports whether the lowercased basename is a refused one.
func isSecretFile(base string) bool {
	if contains(secretFiles, base) {
		return true
	}
	for _, p := range secretFilePrefixes {
		if strings.HasPrefix(base, p) {
			return true
		}
	}
	for _, s := range secretFileSuffixes {
		if strings.HasSuffix(base, s) {
			return true
		}
	}
	return false
}

// ValidateSection checks a section label; it may be empty.
func ValidateSection(section string) (rule string, ok bool) {
	return validateLabel(section, MaxSourceSectionBytes)
}

// ValidateRevision checks a revision label; it may be empty.
func ValidateRevision(revision string) (rule string, ok bool) {
	return validateLabel(revision, MaxSourceRevisionBytes)
}

// validateLabel applies the rules every label shares: UTF-8, a byte limit, and
// no character that is invisible or reorders or breaks the line it is shown on.
func validateLabel(s string, maxBytes int) (rule string, ok bool) {
	if len(s) > maxBytes {
		return RuleLabelTooLong, false
	}
	if !utf8.ValidString(s) {
		return RuleLabelUTF8, false
	}
	for _, r := range s {
		switch {
		case unicode.IsControl(r):
			return RuleLabelControl, false
		case unicode.Is(unicode.Cf, r):
			return RuleLabelFormat, false
		case r == '\u2028' || r == '\u2029':
			return RuleLabelSeparator, false
		}
	}
	return "", true
}
