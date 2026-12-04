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

package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/bidi"
)

// collabPageKind is one sort of record the decide pages show and decide.
type collabPageKind struct {
	// Kind names the record in forms, flow entries, page titles and audit
	// operations. PathPrefix is where its pages are linked, ending in "/".
	Kind       string
	PathPrefix string
	ValidID    func(id string) bool
	// Read reads the record as signer. Everyone not bound to it is answered
	// with collabReadNotFound; a read that failed is collabReadUnavailable,
	// never an empty record.
	Read func(ctx context.Context, id, signer string) (collabPageRecord, *collabRefusal)
	// Identify names the record in an audit entry, which is written even when
	// the record was never read.
	Identify func(f *collabAuditFields, id string)
	// Withdraw, if set, applies a decision that only takes content away when
	// the record can no longer be read at confirmation, or no longer digests as
	// shown: one the offered record
	// named in its Withdraw, on the token stored with the page. The service
	// binds it to signer and token. The record returned is for the audit row
	// and, on an error, names it.
	Withdraw func(ctx context.Context, id, signer, decision, token string) (collabPageRecord, error)
	// Large marks a kind whose record holds whole documents in memory. The
	// work on such a page is admitted per process, see admit.
	Large bool
}

// collabPageRecord is one record as read for one signer.
type collabPageRecord struct {
	// View and, for every kind but invitation and grant, Lines and Blocks are
	// what the shown digest covers: a decision applies only to a record that
	// still digests as shown, those of Withdraw apart. Lines do not greet the
	// signer; the page does.
	View   any
	Title  string // of the page that offers the decision
	Lines  []string
	Blocks []collabPageBlock
	Wide   bool
	// Archived refuses the page as one of an archived project.
	Archived bool
	// Allowed are the decisions offered now, each the Value of a button. For
	// every kind but invitation and grant a decision is applied only if the
	// record as read for it is not Archived and still allows it. Apply still
	// decides under the store's own lock.
	Allowed []string
	Buttons []collabButton
	// Audit adds the facts of the record to an audit entry.
	Audit func(f *collabAuditFields)
	// Withdraw holds, for each decision the Withdraw of the kind may take, the
	// token that binds it to what is shown.
	Withdraw map[string]string
	// Apply takes one decision on the record as read.
	Apply func(ctx context.Context, decision string) error
	// Failure names a refusal of Apply. False means err is not one, and the
	// page answers it as a store failure.
	Failure func(err error) (collabPageFailure, bool)

	// Apart is a part of one line that holds stored free text and is drawn
	// isolated, so that its direction cannot move the rest of the line. It is
	// display only.
	Apart collabApart

	// viewDigestOnly is set for invitations and grants, whose shown digest
	// predates Lines and Blocks and stays that of the View.
	viewDigestOnly bool
}

// collabPageFailure is how a refused decision is answered and audited.
// NotFound answers the one not-found page, without Status and Message.
type collabPageFailure struct {
	Status   int
	Code     string
	Message  string
	NotFound bool
}

// collabRefusal is a page answer instead of a record.
type collabRefusal struct {
	status   int
	notFound bool
	msg      string
	audit    string
}

// collabReadNotFound answers a record that is unknown or not the signer's.
// A caller can read the audit rows that name them, so a kind passes one code
// for both: its own not-found code, never one that says the record exists.
func collabReadNotFound(audit string) *collabRefusal {
	return &collabRefusal{status: http.StatusNotFound, notFound: true, audit: audit}
}

// collabReadUnavailable answers a record that could not be read.
func collabReadUnavailable(kind string, err error) *collabRefusal {
	slog.Error("collab page: read failed", "kind", kind, "error", err)
	return &collabRefusal{status: http.StatusServiceUnavailable, msg: "This cannot be read right now; nothing was decided. Try again later.", audit: collabCodeStoreUnavail}
}

// errCollabNoSuchDecision is Apply's answer to a decision it does not have.
var errCollabNoSuchDecision = errors.New("collab page: no such decision")

// offered are the buttons of the allowed decisions, in the order allowed.
func (rec collabPageRecord) offered() ([]collabButton, error) {
	out := make([]collabButton, 0, len(rec.Allowed))
	for _, a := range rec.Allowed {
		i := slices.IndexFunc(rec.Buttons, func(b collabButton) bool { return b.Value == a })
		if i < 0 {
			return nil, fmt.Errorf("collab page: decision %q has no button", a)
		}
		out = append(out, rec.Buttons[i])
	}
	return out, nil
}

// shownDigest binds a decision to what was shown.
func (rec collabPageRecord) shownDigest() (string, error) {
	var shown any = struct {
		View   any
		Lines  []string
		Blocks []collabPageBlock
	}{rec.View, rec.Lines, rec.Blocks}
	if rec.viewDigestOnly {
		shown = rec.View
	}
	b, err := json.Marshal(shown)
	if err != nil {
		return "", fmt.Errorf("collab page: digest: %w", err)
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// collabPageBlock is a text the signer must see exactly: content, a question,
// a reply. Build it with newCollabPageBlock.
type collabPageBlock struct {
	Heading  string
	Segments []collabSegment

	// heading and text say how Heading and the text of Segments are drawn:
	// which parts are isolated from what stands beside them. Nil draws one
	// run. They are not part of the shown digest, which holds the same text.
	heading, text []collabPart
}

// collabPart is a part of the text of a block. An isolated one is a stored
// label standing next to other text.
type collabPart struct {
	s        string
	isolated bool
}

func collabPlain(s string) []collabPart { return []collabPart{{s: s}} }

// collabLabel is a stored label, drawn so that its letters cannot move the
// text beside it.
func collabLabel(s string) []collabPart {
	if s == "" {
		return nil
	}
	return []collabPart{{s: s, isolated: true}}
}

// collabPath is a stored path with every component isolated, so that the
// components and the separators between them are drawn in the order they are
// stored in: two right-to-left names beside each other would otherwise change
// places.
func collabPath(path string) []collabPart {
	var out []collabPart
	for i, component := range strings.Split(path, "/") {
		if i > 0 {
			out = append(out, collabPart{s: "/"})
		}
		out = append(out, collabLabel(component)...)
	}
	return out
}

func collabJoin(parts []collabPart) string {
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(p.s)
	}
	return b.String()
}

// collabSourceLabels are the metadata lines of a source that hold its stored
// labels.
func collabSourceLabels(path, section, revision string) []collabPart {
	return slices.Concat(collabPlain("path: "), collabPath(path), collabPlain("\nsection: "), collabLabel(section),
		collabPlain("\nrevision: "), collabLabel(revision))
}

// newCollabHeadedBlock is newCollabPageBlock for a heading that holds a stored
// label.
func newCollabHeadedBlock(heading []collabPart, text string) collabPageBlock {
	b := newCollabPageBlock(collabJoin(heading), text)
	b.heading = heading
	return b
}

// newCollabPartsBlock is newCollabHeadedBlock for a text that holds stored
// labels too.
func newCollabPartsBlock(heading, text []collabPart) collabPageBlock {
	b := newCollabHeadedBlock(heading, collabJoin(text))
	b.text = text
	return b
}

// collabPiece is a part of a block as it is drawn.
type collabPiece struct {
	Isolated bool
	Segments []collabSegment
}

func collabPieces(parts []collabPart) []collabPiece {
	out := make([]collabPiece, 0, len(parts))
	for _, p := range parts {
		out = append(out, collabPiece{Isolated: p.isolated, Segments: collabSegments(p.s)})
	}
	return out
}

// HeadingPieces is the heading as it is drawn. A heading may carry stored
// data, such as the path of a document, so it hides nothing either.
func (b collabPageBlock) HeadingPieces() []collabPiece {
	if b.heading == nil {
		return []collabPiece{{Segments: collabSegments(b.Heading)}}
	}
	return collabPieces(b.heading)
}

// TextPieces is the text of the block as it is drawn.
func (b collabPageBlock) TextPieces() []collabPiece {
	if b.text == nil {
		return []collabPiece{{Segments: b.Segments}}
	}
	return collabPieces(b.text)
}

// collabSegment is a run of text as it is, or the marker of one character
// that a page would hide, reorder or alter. A marker is drawn as an element,
// which no text can imitate.
type collabSegment struct {
	Text   string
	Marker bool
}

// collabMarked reports whether r is shown as a marker, because a page would
// hide, reorder or alter it: every C0 control but newline and tab (carriage
// return included), DEL, every C1 control, every format character
// (bidirectional and zero-width ones among them), the line and paragraph
// separators, and whatever can draw as nothing or as blank: the default
// ignorable code points (the Hangul fillers, U+034F and the variation
// selectors among them), the blank braille pattern U+2800, the Khitan small
// script filler, the Egyptian hieroglyph blanks and the null notehead, private
// use code points, and unassigned code points and noncharacters. A space
// separator (U+00A0 and U+3000 among them) is not marked: it is drawn as the
// space it is, and ordinary text uses it.
func collabMarked(r rune) bool {
	switch r {
	case '\n', '\t':
		return false
	case '\u2028', '\u2029':
		return true
	case '\u2800', '\U00016FE4', '\U00013441', '\U00013442', '\U0001D159':
		// Assigned, in none of the classes below, and designed to be blank.
		return true
	}
	// Default_Ignorable_Code_Point is Cf, which is marked whole, together
	// with the two properties below.
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Co, unicode.Cn,
		unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// newCollabPageBlock holds text as runs and markers. The heading is marked by
// the same rule when the page is drawn.
func newCollabPageBlock(heading, text string) collabPageBlock {
	return collabPageBlock{Heading: heading, Segments: collabSegments(text)}
}

// collabSegments splits text into runs and markers. A byte that is not valid
// UTF-8 is marked as itself, not replaced.
func collabSegments(text string) []collabSegment {
	var out []collabSegment
	var run strings.Builder
	flush := func() {
		if run.Len() > 0 {
			out = append(out, collabSegment{Text: run.String()})
			run.Reset()
		}
	}
	mark := func(s string) {
		flush()
		out = append(out, collabSegment{Text: s, Marker: true})
	}
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			mark(fmt.Sprintf("byte 0x%02X", text[i]))
		case collabMarked(r):
			mark(fmt.Sprintf("U+%04X", r))
		default:
			run.WriteString(text[i : i+size])
		}
		i += size
	}
	flush()
	return out
}

// Lines are the text of a run split at its newlines: one more part than there
// are newlines. The page draws a sign before each of them.
func (s collabSegment) Lines() []string { return strings.Split(s.Text, "\n") }

// CountLine says how many characters of the block, its heading included, are
// shown as markers.
func (b collabPageBlock) CountLine() string {
	n := 0
	for _, segments := range [][]collabSegment{collabSegments(b.Heading), b.Segments} {
		for _, s := range segments {
			if s.Marker {
				n++
			}
		}
	}
	return "Characters shown as markers in this block: " + strconv.Itoa(n) + "."
}

// collabRightToLeft reports whether r makes a browser draw text out of the
// order it is stored in: a right-to-left letter or an Arabic number. The
// controls that do the same are all marked.
func collabRightToLeft(r rune) bool {
	p, _ := bidi.LookupRune(r)
	switch p.Class() {
	case bidi.R, bidi.AL, bidi.AN:
		return true
	}
	return false
}

// DirectionLine warns that the block, its heading included, holds right-to-left
// text, which is drawn as such: reordering it would make it unreadable. Empty
// when the block holds none.
func (b collabPageBlock) DirectionLine() string {
	n := 0
	for _, segments := range [][]collabSegment{collabSegments(b.Heading), b.Segments} {
		for _, s := range segments {
			if s.Marker {
				continue
			}
			for _, r := range s.Text {
				if collabRightToLeft(r) {
					n++
				}
			}
		}
	}
	if n == 0 {
		return ""
	}
	return "Right-to-left characters in this block: " + strconv.Itoa(n) + ". They, and the digits, spaces and punctuation among them, are drawn from right to left, so what stands side by side on screen may be stored in another order."
}
