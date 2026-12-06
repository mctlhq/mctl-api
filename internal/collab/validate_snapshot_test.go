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
	"errors"
	"fmt"
	"strings"
	"testing"
)

func validStage() StageInput {
	return StageInput{
		ProjectID: goldenProject, Actor: "prn_01ARZ3NDEKTSV4RRFFQ69G5FAY",
		Audience: []string{goldenPrincipal}, RetainDays: 30, IdempotencyKey: "k",
		Documents: []SourceInput{
			{Path: "a.md", Kind: SourceKindOriginal, Classification: ClassificationInternal, Content: "a\n"},
			{Path: "b.md", Section: "s", Revision: "r", Kind: SourceKindExcerpt, Classification: ClassificationPublic, Content: "b"},
		},
	}
}

func principals(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("prn_%026d", i)
	}
	return out
}

func documents(n, size int) []SourceInput {
	out := make([]SourceInput, n)
	for i := range out {
		out[i] = SourceInput{Path: fmt.Sprintf("d%d.md", i), Kind: SourceKindSummary,
			Classification: ClassificationInternal, Content: strings.Repeat("a", size)}
	}
	return out
}

func TestValidateStageInputAccepts(t *testing.T) {
	for name, change := range map[string]func(*StageInput){
		"as is": func(*StageInput) {},
		"same path, other section": func(in *StageInput) {
			in.Documents[1].Path = in.Documents[0].Path
		},
		"same section, other path": func(in *StageInput) { in.Documents[0].Section = "s" },
		"equal path+section, other pair": func(in *StageInput) {
			in.Documents[0].Path, in.Documents[0].Section = "ab", ""
			in.Documents[1].Path, in.Documents[1].Section = "a", "b"
		},
		"crlf and nul-free binary-ish": func(in *StageInput) {
			in.Documents[0].Content = "a\r\n\x01\u202e\u2028"
		},
		"one audience":     func(in *StageInput) { in.Audience = principals(MinSnapshotAudience) },
		"ten audience":     func(in *StageInput) { in.Audience = principals(10) },
		"one document":     func(in *StageInput) { in.Documents = documents(1, 1) },
		"twenty documents": func(in *StageInput) { in.Documents = documents(20, 1) },
		"document at limit": func(in *StageInput) {
			in.Documents = documents(1, 65536)
		},
		"document at limit in bytes": func(in *StageInput) {
			in.Documents = documents(1, 1)
			in.Documents[0].Content = strings.Repeat("\u00e9", 32768)
		},
		"snapshot at limit": func(in *StageInput) { in.Documents = documents(4, 65536) },
		"retain one day":    func(in *StageInput) { in.RetainDays = 1 },
		"retain thirty":     func(in *StageInput) { in.RetainDays = 30 },
		"key at limit":      func(in *StageInput) { in.IdempotencyKey = strings.Repeat("k", 200) },
		"path at limit":     func(in *StageInput) { in.Documents[0].Path = strings.Repeat("p", 255) },
		"section at limit":  func(in *StageInput) { in.Documents[0].Section = strings.Repeat("s", 200) },
		"revision at limit": func(in *StageInput) { in.Documents[0].Revision = strings.Repeat("r", 200) },
	} {
		in := validStage()
		change(&in)
		if err := ValidateStageInput(in); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The limits above are the contract's numbers.
	if MaxDocumentsPerSnapshot != 20 || MaxDocumentBytes != 65536 || MaxSnapshotBytes != 262144 ||
		MinSnapshotAudience != 1 || MaxSnapshotAudience != 10 || MinSnapshotRetainDays != 1 || MaxSnapshotRetainDays != 30 ||
		MaxSourcePathBytes != 255 || MaxSourceSectionBytes != 200 || MaxSourceRevisionBytes != 200 {
		t.Fatal("limits differ from the contract")
	}
}

func TestValidateStageInputRefusesShapes(t *testing.T) {
	const bad = sentinel + "\xff"
	for name, c := range map[string]struct {
		change func(*StageInput)
		want   error
		text   string
	}{
		"project":        {func(in *StageInput) { in.ProjectID = sentinel }, ErrInvalid, "stage, rule project_id"},
		"actor":          {func(in *StageInput) { in.Actor = sentinel }, ErrInvalid, "stage, rule actor"},
		"empty key":      {func(in *StageInput) { in.IdempotencyKey = "" }, ErrInvalid, "stage, rule idempotency_key"},
		"long key":       {func(in *StageInput) { in.IdempotencyKey = sentinel + strings.Repeat("k", 193) }, ErrInvalid, "stage, rule idempotency_key"},
		"utf8 key":       {func(in *StageInput) { in.IdempotencyKey = bad }, ErrInvalid, "stage, rule idempotency_key"},
		"nul key":        {func(in *StageInput) { in.IdempotencyKey = sentinel + "\x00b" }, ErrInvalid, "stage, rule idempotency_key"},
		"newline key":    {func(in *StageInput) { in.IdempotencyKey = sentinel + "\n" }, ErrInvalid, "stage, rule idempotency_key"},
		"c1 control key": {func(in *StageInput) { in.IdempotencyKey = sentinel + "\u0085" }, ErrInvalid, "stage, rule idempotency_key"},
		"retain zero":    {func(in *StageInput) { in.RetainDays = 0 }, ErrInvalid, "stage, rule retain_days"},
		"retain 31":      {func(in *StageInput) { in.RetainDays = 31 }, ErrInvalid, "stage, rule retain_days"},
		"no audience":    {func(in *StageInput) { in.Audience = nil }, ErrInvalid, "stage, rule audience_count"},
		"eleven":         {func(in *StageInput) { in.Audience = principals(11) }, ErrInvalid, "stage, rule audience_count"},
		"audience shape": {func(in *StageInput) { in.Audience = []string{goldenPrincipal, sentinel} }, ErrInvalid, "stage, rule audience_principal"},
		"audience utf8":  {func(in *StageInput) { in.Audience = []string{bad} }, ErrInvalid, "stage, rule audience_principal"},
		"audience twice": {func(in *StageInput) { in.Audience = []string{goldenPrincipal, goldenPrincipal} }, ErrInvalid, "stage, rule audience_duplicate"},
		"no documents":   {func(in *StageInput) { in.Documents = nil }, ErrInvalid, "stage, rule document_count"},
		"21 documents":   {func(in *StageInput) { in.Documents = documents(21, 1) }, ErrInvalid, "stage, rule document_count"},
		"utf8 path":      {func(in *StageInput) { in.Documents[1].Path = bad }, ErrInvalid, "document 1, rule utf8"},
		"utf8 section":   {func(in *StageInput) { in.Documents[1].Section = bad }, ErrInvalid, "document 1, rule utf8"},
		"utf8 revision":  {func(in *StageInput) { in.Documents[1].Revision = bad }, ErrInvalid, "document 1, rule utf8"},
		"utf8 content":   {func(in *StageInput) { in.Documents[1].Content = bad }, ErrInvalid, "document 1, rule utf8"},
		"kind":           {func(in *StageInput) { in.Documents[1].Kind = sentinel }, ErrInvalid, "document 1, rule kind"},
		"empty kind":     {func(in *StageInput) { in.Documents[1].Kind = "" }, ErrInvalid, "document 1, rule kind"},
		"utf8 kind":      {func(in *StageInput) { in.Documents[1].Kind = bad }, ErrInvalid, "document 1, rule kind"},
		"classification": {func(in *StageInput) { in.Documents[1].Classification = "secret" + sentinel }, ErrInvalid, "document 1, rule classification"},
		"utf8 class":     {func(in *StageInput) { in.Documents[1].Classification = bad }, ErrInvalid, "document 1, rule classification"},
		"empty content":  {func(in *StageInput) { in.Documents[1].Content = "" }, ErrInvalid, "document 1, rule content_empty"},
		"document over": {func(in *StageInput) {
			in.Documents[1].Content = sentinel + strings.Repeat("a", 65537-len(sentinel))
		}, ErrContentTooLarge, "document 1, rule document_bytes"},
		"snapshot over": {func(in *StageInput) {
			in.Documents = append(documents(4, 65536), documents(5, 1)[4])
		}, ErrContentTooLarge, "document 4, rule snapshot_bytes"},
		"same path and section": {func(in *StageInput) {
			in.Documents[1].Path, in.Documents[1].Section = in.Documents[0].Path, in.Documents[0].Section
			in.Documents[1].Content = sentinel
		}, ErrInvalid, "document 1, rule duplicate_path_section"},
		// Every shape is checked before any path or content.
		"shape before content": {func(in *StageInput) {
			in.Documents[0].Path, in.Documents[0].Content = "/"+sentinel, syntheticSK
			in.Documents[1].Kind = sentinel
		}, ErrInvalid, "document 1, rule kind"},
	} {
		in := validStage()
		c.change(&in)
		err := ValidateStageInput(in)
		var ce *ContentError
		if !errors.Is(err, c.want) || errors.As(err, &ce) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
			continue
		}
		if want := c.want.Error() + ": " + c.text; err.Error() != want {
			t.Errorf("%s: error %q, want %q", name, err, want)
		}
	}
}

func TestValidateStageInputRefusesLabelsAndContent(t *testing.T) {
	secret := syntheticSK
	for name, c := range map[string]struct {
		change func(*SourceInput)
		kind   error
		rule   string
	}{
		"path":              {func(d *SourceInput) { d.Path = "../" + sentinel }, ErrUnsafePath, RulePathDotSegment},
		"empty path":        {func(d *SourceInput) { d.Path = "" }, ErrUnsafePath, RulePathEmpty},
		"long path":         {func(d *SourceInput) { d.Path = sentinel + strings.Repeat("p", 248) }, ErrUnsafePath, RuleLabelTooLong},
		"section":           {func(d *SourceInput) { d.Section = sentinel + "\u200b" }, ErrUnsafePath, RuleLabelFormat},
		"long section":      {func(d *SourceInput) { d.Section = sentinel + strings.Repeat("s", 193) }, ErrUnsafePath, RuleLabelTooLong},
		"revision":          {func(d *SourceInput) { d.Revision = sentinel + "\u2028" }, ErrUnsafePath, RuleLabelSeparator},
		"long revision":     {func(d *SourceInput) { d.Revision = sentinel + strings.Repeat("r", 193) }, ErrUnsafePath, RuleLabelTooLong},
		"secret in path":    {func(d *SourceInput) { d.Path = "docs/" + secret }, ErrProhibitedContent, RuleSKAPIKey},
		"secret in section": {func(d *SourceInput) { d.Section = secret }, ErrProhibitedContent, RuleSKAPIKey},
		"secret in rev":     {func(d *SourceInput) { d.Revision = secret }, ErrProhibitedContent, RuleSKAPIKey},
		"secret in content": {func(d *SourceInput) { d.Content = sentinel + " " + secret }, ErrProhibitedContent, RuleSKAPIKey},
		"scan in content":   {func(d *SourceInput) { d.Content = "ghp_" + strings.Repeat("a", 36) }, ErrProhibitedContent, "github-pat"},
		"nul in content":    {func(d *SourceInput) { d.Content = sentinel + "\x00" }, ErrProhibitedContent, RuleNULByte},
	} {
		in := validStage()
		c.change(&in.Documents[1])
		err := ValidateStageInput(in)
		var ce *ContentError
		if !errors.As(err, &ce) || !errors.Is(err, c.kind) || ce.Index != 1 || ce.Rule != c.rule {
			t.Errorf("%s: %v, want %v document 1 rule %s", name, err, c.kind, c.rule)
			continue
		}
		if want := fmt.Sprintf("%s: document 1, rule %s", c.kind, c.rule); err.Error() != want {
			t.Errorf("%s: error %q, want %q", name, err, want)
		}
	}
}
