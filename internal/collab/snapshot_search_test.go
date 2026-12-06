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
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func searchDoc(path, content string) storedDocument {
	return storedDocument{Source: Source{SourceID: path, Path: path, Section: "SECTIONLABEL", Revision: "REVISIONLABEL",
		Kind: SourceKindSummary, Lines: LineCount([]byte(content))}, Content: []byte(content)}
}

// hits renders matches as path:first-last:snippet.
func hits(matches []SearchMatch) []string {
	out := []string{}
	for i := range matches {
		m := &matches[i]
		out = append(out, fmt.Sprintf("%s:%d-%d:%s", m.Source.Path, m.StartLine, m.EndLine, m.Snippet))
	}
	return out
}

func TestSearchDocuments(t *testing.T) {
	docs := []storedDocument{
		searchDoc("a.md", "We use PostgreSQL.\r\nnothing\npostgresql and POSTGRESQL twice\n"),
		searchDoc("b.md", "Решение: ПОСТГРЕС\nпостгрес\n\u212a-\u212a elvin kilo\nlast line POSTGRESQL"),
		searchDoc("d.md", "\u212a\u212a\u212a\u212a\nzulu one\n\u212a\u212a\u212a\u212a\u212a\u212a zulu two"),
		searchDoc("c.md", "a.b( literal\naXb( other\nfoo\nbar\nfoo\nbar"),
	}
	for _, c := range []struct {
		query string
		want  []string
	}{
		// Every line once, in document order, whatever the case.
		{"postgresql", []string{"a.md:1-1:We use PostgreSQL.\r", "a.md:3-3:postgresql and POSTGRESQL twice", "b.md:4-4:last line POSTGRESQL"}},
		{"Постгрес", []string{"b.md:1-1:Решение: ПОСТГРЕС", "b.md:2-2:постгрес"}},
		// A letter whose folding class has members of other lengths: the
		// offsets of the original text are still right.
		{"k-k elvin", []string{"b.md:3-3:\u212a-\u212a elvin kilo"}},
		{"kilo", []string{"b.md:3-3:\u212a-\u212a elvin kilo"}},
		// Longer letters ahead of the occurrence move neither its line nor
		// its snippet.
		{"zulu", []string{"d.md:2-2:zulu one", "d.md:3-3:\u212a\u212a\u212a\u212a\u212a\u212a zulu two"}},
		// One literal piece of text: no pattern syntax, no word splitting.
		{"a.b(", []string{"c.md:1-1:a.b( literal"}},
		{"we PostgreSQL", []string{}},
		{"nothing\r", []string{}},
		// An occurrence may span lines; it is at most one match per first line.
		{"foo\nBAR", []string{"c.md:3-4:foo\nbar", "c.md:5-6:foo\nbar"}},
		{"\nbar\n", []string{"c.md:3-4:foo\nbar"}},
		{"nothing\n", []string{"a.md:2-2:nothing"}},
		// Labels are not searched.
		{"SECTIONLABEL", []string{}},
		{"REVISIONLABEL", []string{}},
		{"b.md", []string{}},
	} {
		matches, truncated := searchDocuments(docs, c.query)
		if matches == nil || truncated || !slices.Equal(hits(matches), c.want) {
			t.Errorf("%q: %q truncated=%v, want %q", c.query, hits(matches), truncated, c.want)
		}
		for _, m := range matches {
			if m.Source.Kind != SourceKindSummary {
				t.Errorf("%q: provenance lost: %+v", c.query, m.Source)
			}
		}
	}
}

func TestSearchDocumentsLimit(t *testing.T) {
	lines := func(n int) string { return strings.Repeat("needle needle\n", n) }
	for _, c := range []struct {
		first, second, want int
		truncated           bool
	}{
		{MaxSearchMatches, 0, MaxSearchMatches, false},
		{MaxSearchMatches + 1, 0, MaxSearchMatches, true},
		{MaxSearchMatches - 1, 1, MaxSearchMatches, false},
		{MaxSearchMatches, 1, MaxSearchMatches, true},
	} {
		matches, truncated := searchDocuments([]storedDocument{searchDoc("a", lines(c.first)), searchDoc("b", lines(c.second)+"x")}, "needle")
		if len(matches) != c.want || truncated != c.truncated {
			t.Errorf("%d+%d: %d matches, truncated %v", c.first, c.second, len(matches), truncated)
		}
	}
}

func TestSearchSnippetBounds(t *testing.T) {
	// Two-byte runes on both sides, so that a cut by bytes alone would split one.
	pad := func(n int) string { return strings.Repeat("ж", n) }
	long := strings.Repeat("k", MaxSearchQueryBytes)
	kelvins := strings.Repeat("\u212a", MaxSearchQueryBytes) // 600 bytes
	for _, c := range []struct {
		name, line, query, holds string
		atLeast                  int
	}{
		{"middle", pad(4000) + "x NEEDLE y" + pad(4000), "needle", "NEEDLE", 490},
		{"odd offset", "x" + pad(4000) + "NEEDLE" + pad(4000), "needle", "NEEDLE", 490},
		{"start", "NEEDLE" + pad(4000), "needle", "NEEDLE", 490},
		{"end", pad(4000) + "NEEDLE", "needle", "NEEDLE", 490},
		{"near the end", pad(4000) + "NEEDLE" + pad(3), "needle", "NEEDLE" + pad(3), 490},
		{"occurrence longer than a snippet", pad(10) + kelvins + pad(10), long, strings.Repeat("\u212a", 166), 490},
		{"exactly the limit", strings.Repeat("a", MaxSearchSnippetBytes-6) + "NEEDLE", "needle", "NEEDLE", MaxSearchSnippetBytes},
	} {
		t.Run(c.name, func(t *testing.T) {
			content := "before\n" + c.line + "\nafter\n"
			matches, _ := searchDocuments([]storedDocument{searchDoc("a", content)}, c.query)
			if len(matches) != 1 || matches[0].StartLine != 2 || matches[0].EndLine != 2 {
				t.Fatalf("matches: %d", len(matches))
			}
			s := matches[0].Snippet
			if len(s) > MaxSearchSnippetBytes || len(s) < c.atLeast || !utf8.ValidString(s) ||
				!strings.Contains(c.line, s) || !strings.Contains(s, c.holds) {
				t.Fatalf("snippet of %d bytes, valid %v: %q", len(s), utf8.ValidString(s), s)
			}
			// The occurrence has text before it whenever the line has.
			if c.name == "middle" && (strings.Index(s, "NEEDLE") < 200 || len(s)-strings.Index(s, "NEEDLE") < 200) {
				t.Fatalf("not around the occurrence: %d of %d", strings.Index(s, "NEEDLE"), len(s))
			}
		})
	}
}

func TestLinesOf(t *testing.T) {
	for _, content := range []string{"one", "one\n", "one\r\ntwo\n\nfour", "\n\n", "a\nb\nc\n"} {
		n := LineCount([]byte(content))
		var all strings.Builder
		for i := 1; i <= n; i++ {
			line := string(linesOf([]byte(content), i, i))
			if line == "" || strings.Count(strings.TrimSuffix(line, "\n"), "\n") != 0 || (i < n && !strings.HasSuffix(line, "\n")) {
				t.Fatalf("%q line %d: %q", content, i, line)
			}
			all.WriteString(line)
		}
		if all.String() != content || string(linesOf([]byte(content), 1, n)) != content {
			t.Fatalf("%q: lines %q", content, all.String())
		}
	}
	if got := string(linesOf([]byte("one\r\ntwo\n\nfour"), 2, 3)); got != "two\n\n" {
		t.Fatalf("range: %q", got)
	}
}
