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
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/mctlhq/mctl-api/internal/jcs"
)

// Digests of published snapshots and replies (contract C4 and C10). Everything
// here is a pure function of its arguments except NewSalt.

const (
	digestPrefix = "sha256:"

	sourceIDPrefix = "src_"
	sourceIDDomain = "mctl.collab.source.v1"
	sourceIDHexLen = 32

	manifestSchema = "mctl.collab.snapshot.v1"
	replySchema    = "mctl.collab.reply.v1"

	saltBytes = 16

	// maxExactInteger is the largest integer RFC 8785 renders exactly. A
	// larger one would be rounded, so two values could share a digest.
	maxExactInteger = 1<<53 - 1
)

var saltRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ContentSHA256 is the digest of exactly these bytes, with no normalization.
func ContentSHA256(content []byte) string {
	sum := sha256.Sum256(content)
	return digestPrefix + hex.EncodeToString(sum[:])
}

// LineCount is the number of "\n" in content, plus one for a last line without
// it. "\r" is an ordinary byte. Empty content has no line.
func LineCount(content []byte) int {
	n := 0
	for _, b := range content {
		if b == '\n' {
			n++
		}
	}
	if len(content) > 0 && content[len(content)-1] != '\n' {
		n++
	}
	return n
}

// SourceID is the stable id of the (path, section) of a project. The NUL
// separator cannot occur in a valid path or section.
func SourceID(projectID, path, section string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{sourceIDDomain, projectID, path, section}, "\x00")))
	return sourceIDPrefix + hex.EncodeToString(sum[:])[:sourceIDHexLen]
}

// NewSalt returns 32 lowercase hex characters of 16 random bytes.
func NewSalt() (string, error) {
	var b [saltBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("collab: random: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// ManifestInput is what a manifest digest covers. Audience and Documents may
// be in any order; every field of every document is covered as given.
type ManifestInput struct {
	ProjectID   string
	Salt        string
	BaseVersion int64
	RetainDays  int
	Audience    []string
	Documents   []Source
}

type manifestDocument struct {
	SourceID       string `json:"source_id"`
	Path           string `json:"path"`
	Section        string `json:"section"`
	Revision       string `json:"revision"`
	Kind           string `json:"kind"`
	Classification string `json:"classification"`
	Size           int    `json:"size"`
	Lines          int    `json:"lines"`
	ContentSHA256  string `json:"content_sha256"`
}

type manifest struct {
	Schema      string             `json:"schema"`
	ProjectID   string             `json:"project_id"`
	Salt        string             `json:"salt"`
	BaseVersion int64              `json:"base_version"`
	RetainDays  int                `json:"retain_days"`
	Audience    []string           `json:"audience"`
	Documents   []manifestDocument `json:"documents"`
}

// ManifestDigest is the digest of the canonical manifest. It refuses an input
// that has no single faithful manifest: a malformed salt, a string that is not
// UTF-8, an integer outside the exact range, or a repeated audience principal
// or source id.
func ManifestDigest(in ManifestInput) (string, error) {
	canon, err := canonicalManifest(in)
	if err != nil {
		return "", err
	}
	return ContentSHA256(canon), nil
}

// canonicalManifest is the exact bytes ManifestDigest hashes.
func canonicalManifest(in ManifestInput) ([]byte, error) {
	if !saltRe.MatchString(in.Salt) {
		return nil, digestRefusal("salt")
	}
	if !exactInteger(in.BaseVersion) {
		return nil, digestRefusal("base_version")
	}
	if !exactInteger(int64(in.RetainDays)) {
		return nil, digestRefusal("retain_days")
	}
	audience := append([]string{}, in.Audience...)
	slices.Sort(audience)
	if len(slices.Compact(slices.Clone(audience))) != len(audience) {
		return nil, digestRefusal("duplicate_audience")
	}
	m := manifest{
		Schema: manifestSchema, ProjectID: in.ProjectID, Salt: in.Salt,
		BaseVersion: in.BaseVersion, RetainDays: in.RetainDays,
		Audience: audience, Documents: make([]manifestDocument, 0, len(in.Documents)),
	}
	texts := append([]string{in.ProjectID}, audience...)
	for i := range in.Documents {
		d := in.Documents[i]
		if !exactInteger(int64(d.Size)) {
			return nil, digestRefusal("size")
		}
		if !exactInteger(int64(d.Lines)) {
			return nil, digestRefusal("lines")
		}
		texts = append(texts, d.SourceID, d.Path, d.Section, d.Revision, d.Kind, d.Classification, d.ContentSHA256)
		m.Documents = append(m.Documents, manifestDocument(d))
	}
	if !allUTF8(texts...) {
		return nil, digestRefusal("utf8")
	}
	slices.SortFunc(m.Documents, func(a, b manifestDocument) int { return strings.Compare(a.SourceID, b.SourceID) })
	for i := 1; i < len(m.Documents); i++ {
		if m.Documents[i].SourceID == m.Documents[i-1].SourceID {
			return nil, digestRefusal("duplicate_source")
		}
	}
	return canonicalJSON(m)
}

// ReplyDigestInput is what a reply digest covers. Citations keep the submitted
// order.
type ReplyDigestInput struct {
	RequestID  string
	ProjectID  string
	Sender     string
	Recipient  string
	Snapshot   SnapshotRef
	ClaimFence int64
	Outcome    string
	Text       string
	Citations  []Citation
}

type replyCitation struct {
	SourceID      string `json:"source_id"`
	ContentSHA256 string `json:"content_sha256"`
	StartLine     int    `json:"start_line"`
	EndLine       int    `json:"end_line"`
}

type replyManifest struct {
	Schema          string          `json:"schema"`
	RequestID       string          `json:"request_id"`
	ProjectID       string          `json:"project_id"`
	Sender          string          `json:"sender"`
	Recipient       string          `json:"recipient"`
	SnapshotID      string          `json:"snapshot_id"`
	SnapshotVersion int64           `json:"snapshot_version"`
	ManifestDigest  string          `json:"manifest_digest"`
	ClaimFence      int64           `json:"claim_fence"`
	Outcome         string          `json:"outcome"`
	TextSHA256      string          `json:"text_sha256"`
	Citations       []replyCitation `json:"citations"`
}

// ReplyDigest is the digest a recipient approves. It refuses a string that is
// not UTF-8 and an integer outside the exact range.
func ReplyDigest(in ReplyDigestInput) (string, error) {
	canon, err := canonicalReply(in)
	if err != nil {
		return "", err
	}
	return ContentSHA256(canon), nil
}

// canonicalReply is the exact bytes ReplyDigest hashes.
func canonicalReply(in ReplyDigestInput) ([]byte, error) {
	if !exactInteger(in.Snapshot.Version) {
		return nil, digestRefusal("snapshot_version")
	}
	if !exactInteger(in.ClaimFence) {
		return nil, digestRefusal("claim_fence")
	}
	m := replyManifest{
		Schema: replySchema, RequestID: in.RequestID, ProjectID: in.ProjectID,
		Sender: in.Sender, Recipient: in.Recipient,
		SnapshotID: in.Snapshot.SnapshotID, SnapshotVersion: in.Snapshot.Version, ManifestDigest: in.Snapshot.ManifestDigest,
		ClaimFence: in.ClaimFence, Outcome: in.Outcome, TextSHA256: ContentSHA256([]byte(in.Text)),
		Citations: make([]replyCitation, 0, len(in.Citations)),
	}
	texts := []string{in.RequestID, in.ProjectID, in.Sender, in.Recipient,
		in.Snapshot.SnapshotID, in.Snapshot.ManifestDigest, in.Outcome, in.Text}
	for _, c := range in.Citations {
		if !exactInteger(int64(c.StartLine)) {
			return nil, digestRefusal("start_line")
		}
		if !exactInteger(int64(c.EndLine)) {
			return nil, digestRefusal("end_line")
		}
		texts = append(texts, c.SourceID, c.ContentSHA256)
		m.Citations = append(m.Citations, replyCitation(c))
	}
	if !allUTF8(texts...) {
		return nil, digestRefusal("utf8")
	}
	return canonicalJSON(m)
}

// canonicalJSON is the RFC 8785 form of v. The caller has checked that every
// string is UTF-8: json.Marshal would silently replace invalid bytes.
func canonicalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("collab: digest: %w", err)
	}
	canon, err := jcs.Canonicalize(raw)
	if err != nil {
		return nil, fmt.Errorf("collab: digest: %w", err)
	}
	return canon, nil
}

// digestRefusal names the rule only, never the value.
func digestRefusal(rule string) error {
	return fmt.Errorf("%w: digest input, rule %s", ErrInvalid, rule)
}

func exactInteger(n int64) bool { return n >= 0 && n <= maxExactInteger }

func allUTF8(texts ...string) bool {
	return !slices.ContainsFunc(texts, func(s string) bool { return !utf8.ValidString(s) })
}
