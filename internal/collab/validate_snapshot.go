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
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ValidateStageInput checks everything about a stage that needs no database:
// first the shape of the whole input, then the paths and the content of its
// documents.
//
// A shape refusal is ErrInvalid or ErrContentTooLarge and names a rule and, for
// a document, its zero-based index. A label or content refusal is a
// *ContentError. No error carries any part of the input.
//
// RetainDays has no default here: a caller that offers one applies it first.
// Whether audience principals are active members is the store's to check.
func ValidateStageInput(in StageInput) error {
	if err := validateStageShape(in); err != nil {
		return err
	}
	return validateStageContent(in.Documents)
}

func validateStageShape(in StageInput) error {
	// The patterns of the ids and principals admit ASCII only, so they refuse
	// anything that is not UTF-8 as well.
	switch {
	case !projectRe.MatchString(in.ProjectID):
		return stageRefusal("project_id")
	case !validPrincipal(in.Actor):
		return stageRefusal("actor")
	// A key is stored as TEXT, which cannot hold NUL; refuse it here rather
	// than let the database fail.
	case !validKey(in.IdempotencyKey) || !utf8.ValidString(in.IdempotencyKey) ||
		strings.ContainsFunc(in.IdempotencyKey, unicode.IsControl):
		return stageRefusal("idempotency_key")
	case in.RetainDays < MinSnapshotRetainDays || in.RetainDays > MaxSnapshotRetainDays:
		return stageRefusal("retain_days")
	case len(in.Audience) < MinSnapshotAudience || len(in.Audience) > MaxSnapshotAudience:
		return stageRefusal("audience_count")
	case len(in.Documents) == 0 || len(in.Documents) > MaxDocumentsPerSnapshot:
		return stageRefusal("document_count")
	}
	seenAudience := make(map[string]bool, len(in.Audience))
	for _, prn := range in.Audience {
		if !validPrincipal(prn) {
			return stageRefusal("audience_principal")
		}
		if seenAudience[prn] {
			return stageRefusal("audience_duplicate")
		}
		seenAudience[prn] = true
	}
	type label struct{ path, section string }
	seen := make(map[label]bool, len(in.Documents))
	total := 0
	for i, d := range in.Documents {
		switch {
		case !utf8.ValidString(d.Path) || !utf8.ValidString(d.Section) || !utf8.ValidString(d.Revision) || !utf8.ValidString(d.Content):
			return documentRefusal(ErrInvalid, i, "utf8")
		case d.Kind != SourceKindOriginal && d.Kind != SourceKindExcerpt && d.Kind != SourceKindSummary:
			return documentRefusal(ErrInvalid, i, "kind")
		case d.Classification != ClassificationPublic && d.Classification != ClassificationInternal:
			return documentRefusal(ErrInvalid, i, "classification")
		case d.Content == "":
			return documentRefusal(ErrInvalid, i, "content_empty")
		case len(d.Content) > MaxDocumentBytes:
			return documentRefusal(ErrContentTooLarge, i, "document_bytes")
		}
		total += len(d.Content)
		if total > MaxSnapshotBytes {
			return documentRefusal(ErrContentTooLarge, i, "snapshot_bytes")
		}
		l := label{d.Path, d.Section}
		if seen[l] {
			return documentRefusal(ErrInvalid, i, "duplicate_path_section")
		}
		seen[l] = true
	}
	return nil
}

func validateStageContent(docs []SourceInput) error {
	for i, d := range docs {
		for _, check := range []struct {
			validate func(string) (string, bool)
			value    string
		}{
			{ValidateSourcePath, d.Path},
			{ValidateSection, d.Section},
			{ValidateRevision, d.Revision},
		} {
			if rule, ok := check.validate(check.value); !ok {
				return &ContentError{Index: i, Rule: rule, Kind: ErrUnsafePath}
			}
		}
		for _, text := range []string{d.Path, d.Section, d.Revision, d.Content} {
			if rule, found := ScreenText(text); found {
				return &ContentError{Index: i, Rule: rule, Kind: ErrProhibitedContent}
			}
		}
	}
	return nil
}

func stageRefusal(rule string) error { return fmt.Errorf("%w: stage, rule %s", ErrInvalid, rule) }

func documentRefusal(sentinel error, index int, rule string) error {
	return fmt.Errorf("%w: document %d, rule %s", sentinel, index, rule)
}
