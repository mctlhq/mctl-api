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
	"bytes"
	"context"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Search over the current snapshot (mctl-api#1231, contract C5, C11): one
// literal piece of text, matched without regard to case against the content of
// the documents. There is no index, ranking or model, and no label is
// searched.

// SearchSnapshot finds in.Query in the current snapshot, which in.SnapshotID,
// if given, must name. A match is the lines an occurrence spans, with a snippet
// cut from them; there is at most one match per first line. Matches are in
// document order, at most MaxSearchMatches, and Truncated says there is at
// least one more. No match is InsufficientEvidence, which only a search that
// read and verified every document reports.
//
// Refusals are those of GetSnapshot and ErrSnapshotSuperseded for another
// snapshot id.
func (s *Store) SearchSnapshot(ctx context.Context, in SearchInput) (SearchResult, error) {
	switch {
	case !projectRe.MatchString(in.ProjectID):
		return SearchResult{}, readRefusal("project_id")
	case !validPrincipal(in.Caller):
		return SearchResult{}, readRefusal("caller")
	case in.SnapshotID != "" && !csnRe.MatchString(in.SnapshotID):
		return SearchResult{}, readRefusal("snapshot_id")
	case len(in.Query) < MinSearchQueryBytes || len(in.Query) > MaxSearchQueryBytes || !utf8.ValidString(in.Query):
		return SearchResult{}, readRefusal("query")
	}
	read, err := s.releaseContent(ctx, in.ProjectID, in.Caller, in.SnapshotID)
	if err != nil {
		return SearchResult{}, err
	}
	matches, truncated := searchDocuments(read.docs, in.Query)
	return SearchResult{Ref: read.ref(), Evidence: read.evidence, OwnerPrincipal: read.owner, Matches: matches,
		Truncated: truncated, InsufficientEvidence: len(matches) == 0}, nil
}

// searchDocuments returns the first MaxSearchMatches matches of query, and
// whether there are more. The slice is never nil.
func searchDocuments(docs []storedDocument, query string) ([]SearchMatch, bool) {
	needle := foldCase(query)
	runes := utf8.RuneCountInString(needle)
	matches := []SearchMatch{}
	for i := range docs {
		doc := &docs[i]
		text := string(doc.Content)
		folded := foldCase(text)
		// f and t are the same place, the start of line number line, in the
		// folded and the original text. Folding keeps the number of runes, not
		// of bytes.
		f, t, line := 0, 0, 1
		for {
			at := strings.Index(folded[f:], needle)
			if at < 0 {
				break
			}
			before := folded[f : f+at]
			start := t + runeBytes(text[t:], utf8.RuneCountInString(before))
			end := start + runeBytes(text[start:], runes)
			first := line + strings.Count(before, "\n")
			if len(matches) == MaxSearchMatches {
				return matches, true
			}
			matches = append(matches, SearchMatch{Source: doc.Source, StartLine: first,
				EndLine: first + strings.Count(text[start:end-1], "\n"), Snippet: snippetOf(text, start, end)})
			next := strings.IndexByte(folded[f+at:], '\n')
			if next < 0 {
				break
			}
			f += at + next + 1
			t = start + strings.IndexByte(text[start:], '\n') + 1
			line = first + 1
		}
	}
	return matches, false
}

// foldCase replaces every rune by the smallest of its Unicode simple case
// folding class, so that two strings strings.EqualFold takes for equal become
// the same.
func foldCase(s string) string {
	return strings.Map(func(r rune) rune {
		least := r
		for other := unicode.SimpleFold(r); other != r; other = unicode.SimpleFold(other) {
			least = min(least, other)
		}
		return least
	}, s)
}

// runeBytes is the length in bytes of the first n runes of s.
func runeBytes(s string, n int) int {
	size := 0
	for ; n > 0 && size < len(s); n-- {
		_, width := utf8.DecodeRuneInString(s[size:])
		size += width
	}
	return size
}

// snippetOf cuts the lines of the occurrence text[start:end] out of text,
// without the final line break. Lines longer than MaxSearchSnippetBytes are cut
// down to a window around the occurrence, on rune boundaries. The snippet is
// always a piece of the content as stored.
func snippetOf(text string, start, end int) string {
	from := strings.LastIndexByte(text[:start], '\n') + 1
	to := len(text)
	if i := strings.IndexByte(text[end-1:], '\n'); i >= 0 {
		to = end - 1 + i
	}
	if to-from <= MaxSearchSnippetBytes {
		return text[from:to]
	}
	lineStart, lineEnd := from, to
	// Half of the room the occurrence leaves goes before it, and whatever the
	// end of the lines does not use as well.
	from = max(lineStart, start-max(0, MaxSearchSnippetBytes-(end-start))/2)
	to = min(lineEnd, from+MaxSearchSnippetBytes)
	from = max(lineStart, min(from, to-MaxSearchSnippetBytes))
	for from < to && !utf8.RuneStart(text[from]) {
		from++
	}
	for to > from && to < len(text) && !utf8.RuneStart(text[to]) {
		to--
	}
	return text[from:to]
}

// linesOf is lines start to end of content, counted from 1, with their line
// breaks. The range must lie within the content.
func linesOf(content []byte, start, end int) []byte {
	offset := func(from, lines int) int {
		for ; lines > 0; lines-- {
			i := bytes.IndexByte(content[from:], '\n')
			if i < 0 {
				return len(content)
			}
			from += i + 1
		}
		return from
	}
	first := offset(0, start-1)
	return content[first:offset(first, end-start+1)]
}
