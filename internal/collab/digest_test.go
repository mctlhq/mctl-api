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
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The C4 golden vector of the frozen contract, copied byte for byte.
const (
	goldenProject    = "cprj_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	goldenPrincipal  = "prn_01ARZ3NDEKTSV4RRFFQ69G5FAW"
	goldenSalt       = "000102030405060708090a0b0c0d0e0f"
	goldenContent    = "# ADR 1\nWe use PostgreSQL.\n"
	goldenSourceID   = "src_db837eec4bf9b1c360d4a56c12cd6ca0"
	goldenContentSHA = "sha256:56ff3a76d86452b785bc8b35b0250a9a158333aabb4b0dafdc811ceb0957416f"
	goldenCanonical  = `{"audience":["prn_01ARZ3NDEKTSV4RRFFQ69G5FAW"],"base_version":0,"documents":[{"classification":"internal","content_sha256":"sha256:56ff3a76d86452b785bc8b35b0250a9a158333aabb4b0dafdc811ceb0957416f","kind":"original","lines":2,"path":"docs/adr-001.md","revision":"abc123","section":"","size":27,"source_id":"src_db837eec4bf9b1c360d4a56c12cd6ca0"}],"project_id":"cprj_01ARZ3NDEKTSV4RRFFQ69G5FAV","retain_days":30,"salt":"000102030405060708090a0b0c0d0e0f","schema":"mctl.collab.snapshot.v1"}`
	goldenManifest   = "sha256:cf735e9fc57d27b4b0da41d4a18598007a00e7fb40ac69c6bb82b9a71478d7b3"
)

func goldenInput() ManifestInput {
	return ManifestInput{
		ProjectID: goldenProject, Salt: goldenSalt, BaseVersion: 0, RetainDays: 30,
		Audience: []string{goldenPrincipal},
		Documents: []Source{{
			SourceID: SourceID(goldenProject, "docs/adr-001.md", ""),
			Path:     "docs/adr-001.md", Revision: "abc123",
			Kind: SourceKindOriginal, Classification: ClassificationInternal,
			Size: len(goldenContent), Lines: LineCount([]byte(goldenContent)),
			ContentSHA256: ContentSHA256([]byte(goldenContent)),
		}},
	}
}

func TestGoldenManifestVector(t *testing.T) {
	in := goldenInput()
	d := in.Documents[0]
	if d.SourceID != goldenSourceID || d.ContentSHA256 != goldenContentSHA || d.Size != 27 || d.Lines != 2 {
		t.Fatalf("document = %+v", d)
	}
	canon, err := canonicalManifest(in)
	if err != nil {
		t.Fatal(err)
	}
	if string(canon) != goldenCanonical {
		t.Fatalf("canonical\n got %s\nwant %s", canon, goldenCanonical)
	}
	got, err := ManifestDigest(in)
	if err != nil || got != goldenManifest {
		t.Fatalf("manifest digest = %q, %v", got, err)
	}
}

// A second vector with several principals and documents, whose path order
// (a, b, c) differs from their source id order (b, c, a). The expected bytes
// and digests were computed outside this package, with Python's json (sorted
// keys, no spaces) and hashlib.
func TestManifestOrderVector(t *testing.T) {
	const (
		w = goldenPrincipal
		y = "prn_01ARZ3NDEKTSV4RRFFQ69G5FAY"
		z = "prn_01ARZ3NDEKTSV4RRFFQ69G5FAZ"

		idA = "src_b7fd85540728b927ddd2df9e3fda9ac6"
		idB = "src_52e6ccf01649a8f9858dd72d46f037f7"
		idC = "src_59850de9f5c297aef823293c9f341ce1"

		shaA = "sha256:b6a98d9ce9a2d9149288fa3df42d377c3e42737afdcdaf714e33c0a100b51060"
		shaB = "sha256:5b65a8162f2d2f6962a81f9e798cb1ec0d6d4744755e51b96551389a02aa0bcf"
		shaC = "sha256:673953e0ad7fc53247f4feadc2c2d4506396840d1f8796526f48d47333ac7652"

		want = `{"audience":["` + w + `","` + y + `","` + z + `"],"base_version":7,"documents":[` +
			`{"classification":"public","content_sha256":"` + shaB + `","kind":"summary","lines":2,"path":"docs/b.md","revision":"","section":"intro","size":10,"source_id":"` + idB + `"},` +
			`{"classification":"internal","content_sha256":"` + shaC + `","kind":"excerpt","lines":1,"path":"docs/c.md","revision":"r3","section":"","size":6,"source_id":"` + idC + `"},` +
			`{"classification":"internal","content_sha256":"` + shaA + `","kind":"original","lines":1,"path":"docs/a.md","revision":"abc123","section":"","size":6,"source_id":"` + idA + `"}` +
			`],"project_id":"` + goldenProject + `","retain_days":14,"salt":"f0e0d0c0b0a090807060504030201000","schema":"mctl.collab.snapshot.v1"}`
	)
	in := ManifestInput{
		ProjectID: goldenProject, Salt: "f0e0d0c0b0a090807060504030201000", BaseVersion: 7, RetainDays: 14,
		Audience: []string{y, w, z},
		Documents: []Source{
			{SourceID: SourceID(goldenProject, "docs/a.md", ""), Path: "docs/a.md", Revision: "abc123",
				Kind: SourceKindOriginal, Classification: ClassificationInternal, Size: 6, Lines: 1, ContentSHA256: shaA},
			{SourceID: SourceID(goldenProject, "docs/b.md", "intro"), Path: "docs/b.md", Section: "intro",
				Kind: SourceKindSummary, Classification: ClassificationPublic, Size: 10, Lines: 2, ContentSHA256: shaB},
			{SourceID: SourceID(goldenProject, "docs/c.md", ""), Path: "docs/c.md", Revision: "r3",
				Kind: SourceKindExcerpt, Classification: ClassificationInternal, Size: 6, Lines: 1, ContentSHA256: shaC},
		},
	}
	canon, err := canonicalManifest(in)
	if err != nil || string(canon) != want {
		t.Fatalf("canonical\n got %s\nwant %s\n%v", canon, want, err)
	}
	if got := mustManifestDigest(t, in); got != "sha256:1004c085b1879001258a79d3597d3a0fc1b99d8cab41389d7d9cb6308231df01" {
		t.Fatalf("manifest digest = %q", got)
	}
}

func threeDocumentInput() ManifestInput {
	in := goldenInput()
	in.Audience = []string{"prn_01ARZ3NDEKTSV4RRFFQ69G5FAZ", goldenPrincipal, "prn_01ARZ3NDEKTSV4RRFFQ69G5FAY"}
	for _, p := range []string{"b.md", "a.md"} {
		d := in.Documents[0]
		d.Path, d.SourceID = p, SourceID(goldenProject, p, "")
		in.Documents = append(in.Documents, d)
	}
	return in
}

func mustManifestDigest(t *testing.T, in ManifestInput) string {
	t.Helper()
	d, err := ManifestDigest(in)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestManifestDigestIgnoresInputOrder(t *testing.T) {
	want := mustManifestDigest(t, threeDocumentInput())
	for _, order := range [][]int{{0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
		base := threeDocumentInput()
		in := base
		in.Audience, in.Documents = nil, nil
		for _, i := range order {
			in.Audience = append(in.Audience, base.Audience[i])
			in.Documents = append(in.Documents, base.Documents[i])
		}
		audience, documents := slices.Clone(in.Audience), slices.Clone(in.Documents)
		if got := mustManifestDigest(t, in); got != want {
			t.Fatalf("order %v: %s, want %s", order, got, want)
		}
		if !reflect.DeepEqual(audience, in.Audience) || !reflect.DeepEqual(documents, in.Documents) {
			t.Fatalf("order %v: the input was reordered", order)
		}
	}
}

func TestManifestDigestCoversEveryField(t *testing.T) {
	want := mustManifestDigest(t, goldenInput())
	changes := map[string]func(*ManifestInput){
		"project":        func(in *ManifestInput) { in.ProjectID = "cprj_01ARZ3NDEKTSV4RRFFQ69G5FAW" },
		"salt":           func(in *ManifestInput) { in.Salt = strings.Repeat("f", 32) },
		"base_version":   func(in *ManifestInput) { in.BaseVersion = 1 },
		"retain_days":    func(in *ManifestInput) { in.RetainDays = 29 },
		"audience":       func(in *ManifestInput) { in.Audience = []string{"prn_01ARZ3NDEKTSV4RRFFQ69G5FAY"} },
		"audience added": func(in *ManifestInput) { in.Audience = append(in.Audience, "prn_01ARZ3NDEKTSV4RRFFQ69G5FAY") },
		"source_id":      func(in *ManifestInput) { in.Documents[0].SourceID = "src_" + strings.Repeat("0", 32) },
		"path":           func(in *ManifestInput) { in.Documents[0].Path = "docs/adr-002.md" },
		"section":        func(in *ManifestInput) { in.Documents[0].Section = "s" },
		"revision":       func(in *ManifestInput) { in.Documents[0].Revision = "abc124" },
		"kind":           func(in *ManifestInput) { in.Documents[0].Kind = SourceKindSummary },
		"classification": func(in *ManifestInput) { in.Documents[0].Classification = ClassificationPublic },
		"size":           func(in *ManifestInput) { in.Documents[0].Size++ },
		"lines":          func(in *ManifestInput) { in.Documents[0].Lines++ },
		"content_sha256": func(in *ManifestInput) { in.Documents[0].ContentSHA256 = ContentSHA256(nil) },
		"documents":      func(in *ManifestInput) { in.Documents = nil },
	}
	for name, change := range changes {
		in := goldenInput()
		change(&in)
		if got := mustManifestDigest(t, in); got == want {
			t.Errorf("%s is not covered", name)
		}
	}
}

func TestManifestKeepsEmptyKeys(t *testing.T) {
	in := goldenInput()
	in.Audience, in.Documents = nil, nil
	canon, err := canonicalManifest(in)
	if err != nil || !strings.Contains(string(canon), `"audience":[],"base_version":0,"documents":[]`) {
		t.Fatalf("%s, %v", canon, err)
	}
	in = goldenInput()
	in.Documents[0].Revision = ""
	canon, err = canonicalManifest(in)
	if err != nil || !strings.Contains(string(canon), `"revision":"","section":""`) {
		t.Fatalf("%s, %v", canon, err)
	}
}

const sentinel = "SENTINEL"

func refusedDigest(t *testing.T, name, got string, err error) {
	t.Helper()
	if got != "" || !errors.Is(err, ErrInvalid) {
		t.Errorf("%s: digest %q, error %v", name, got, err)
		return
	}
	if strings.Contains(err.Error(), sentinel) || strings.Contains(err.Error(), "prn_") {
		t.Errorf("%s: error carries input: %q", name, err)
	}
}

func TestManifestDigestRefusesUnfaithfulInput(t *testing.T) {
	const bad = sentinel + "\xff"
	changes := map[string]func(*ManifestInput){
		"empty salt":        func(in *ManifestInput) { in.Salt = "" },
		"short salt":        func(in *ManifestInput) { in.Salt = goldenSalt[:31] },
		"long salt":         func(in *ManifestInput) { in.Salt = goldenSalt + "0" },
		"uppercase salt":    func(in *ManifestInput) { in.Salt = strings.ToUpper(goldenSalt) },
		"negative version":  func(in *ManifestInput) { in.BaseVersion = -1 },
		"inexact version":   func(in *ManifestInput) { in.BaseVersion = 1 << 53 },
		"repeated audience": func(in *ManifestInput) { in.Audience = []string{goldenPrincipal, goldenPrincipal} },
		"repeated source":   func(in *ManifestInput) { in.Documents = append(in.Documents, in.Documents[0]) },
		// The repeated id is found by id, whatever the paths in between.
		"repeated source id, other path": func(in *ManifestInput) {
			between, again := in.Documents[0], in.Documents[0]
			between.Path, between.SourceID = "m.md", SourceID(goldenProject, "m.md", "")
			again.Path = "z.md"
			in.Documents = append(in.Documents, between, again)
		},
		"negative retain":     func(in *ManifestInput) { in.RetainDays = -1 },
		"inexact retain":      func(in *ManifestInput) { in.RetainDays = 1 << 53 },
		"negative size":       func(in *ManifestInput) { in.Documents[0].Size = -1 },
		"inexact size":        func(in *ManifestInput) { in.Documents[0].Size = 1 << 53 },
		"negative lines":      func(in *ManifestInput) { in.Documents[0].Lines = -1 },
		"inexact lines":       func(in *ManifestInput) { in.Documents[0].Lines = 1 << 53 },
		"utf8 project":        func(in *ManifestInput) { in.ProjectID = bad },
		"utf8 audience":       func(in *ManifestInput) { in.Audience = []string{bad} },
		"utf8 source_id":      func(in *ManifestInput) { in.Documents[0].SourceID = bad },
		"utf8 path":           func(in *ManifestInput) { in.Documents[0].Path = bad },
		"utf8 section":        func(in *ManifestInput) { in.Documents[0].Section = bad },
		"utf8 revision":       func(in *ManifestInput) { in.Documents[0].Revision = bad },
		"utf8 kind":           func(in *ManifestInput) { in.Documents[0].Kind = bad },
		"utf8 classification": func(in *ManifestInput) { in.Documents[0].Classification = bad },
		"utf8 content_sha256": func(in *ManifestInput) { in.Documents[0].ContentSHA256 = bad },
	}
	for name, change := range changes {
		in := goldenInput()
		change(&in)
		got, err := ManifestDigest(in)
		refusedDigest(t, name, got, err)
	}
	in := goldenInput()
	in.BaseVersion, in.RetainDays = 1<<53-1, 1<<53-1
	in.Documents[0].Size, in.Documents[0].Lines = 1<<53-1, 1<<53-1
	mustManifestDigest(t, in)
}

func TestContentSHA256AndLineCount(t *testing.T) {
	if got := ContentSHA256([]byte("abc")); got != "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("sha256 = %s", got)
	}
	if ContentSHA256([]byte("a\r\n")) == ContentSHA256([]byte("a\n")) {
		t.Fatal("content was normalized")
	}
	for content, want := range map[string]int{
		"":           0,
		"a":          1,
		"a\n":        1,
		"\n":         1,
		"\n\n":       2,
		"a\nb":       2,
		"a\nb\n":     2,
		"a\r\n":      1,
		"a\r\nb":     2,
		"a\r\nb\r\n": 2,
		"a\r":        1,
		"a\rb\rc":    1,
		"a\u2028b":   1,
	} {
		if got := LineCount([]byte(content)); got != want {
			t.Errorf("LineCount(%q) = %d, want %d", content, got, want)
		}
	}
}

func TestSourceID(t *testing.T) {
	base := SourceID(goldenProject, "a.md", "s")
	for name, other := range map[string]string{
		"project": SourceID("cprj_01ARZ3NDEKTSV4RRFFQ69G5FAW", "a.md", "s"),
		"path":    SourceID(goldenProject, "b.md", "s"),
		"section": SourceID(goldenProject, "a.md", "t"),
		// The separator keeps the boundary between path and section.
		"boundary": SourceID(goldenProject, "a.mds", ""),
	} {
		if other == base {
			t.Errorf("%s does not change the id", name)
		}
	}
	if len(base) != len("src_")+32 || !strings.HasPrefix(base, "src_") {
		t.Fatalf("id = %q", base)
	}
}

func TestNewSalt(t *testing.T) {
	seen := map[string]bool{}
	var used [32]map[byte]bool
	for i := range used {
		used[i] = map[byte]bool{}
	}
	for range 200 {
		s, err := NewSalt()
		if err != nil {
			t.Fatal(err)
		}
		if !saltRe.MatchString(s) || seen[s] {
			t.Fatalf("bad or repeated salt %q", s)
		}
		seen[s] = true
		for i := range used {
			used[i][s[i]] = true
		}
	}
	// Every position is random: no part of the salt is a constant.
	for i, set := range used {
		if len(set) < 8 {
			t.Fatalf("position %d took only %d values", i, len(set))
		}
	}
}

// The expected bytes and digests were computed outside this package, with
// Python's json (sorted keys, no spaces) and hashlib.
func goldenReply() ReplyDigestInput {
	return ReplyDigestInput{
		RequestID: "creq_01ARZ3NDEKTSV4RRFFQ69G5FAX", ProjectID: goldenProject,
		Sender: goldenPrincipal, Recipient: "prn_01ARZ3NDEKTSV4RRFFQ69G5FAY",
		Snapshot:   SnapshotRef{SnapshotID: "csn_01ARZ3NDEKTSV4RRFFQ69G5FAZ", Version: 2, ManifestDigest: "sha256:" + strings.Repeat("ab", 32)},
		ClaimFence: 3, Outcome: OutcomeAnswered, Text: "PostgreSQL <16> & more.\u2028\n",
		Citations: []Citation{
			{SourceID: "src_" + strings.Repeat("f", 32), ContentSHA256: goldenContentSHA, StartLine: 2, EndLine: 2},
			{SourceID: goldenSourceID, ContentSHA256: goldenContentSHA},
		},
	}
}

func TestGoldenReplyDigest(t *testing.T) {
	const want = `{"citations":[{"content_sha256":"` + goldenContentSHA + `","end_line":2,"source_id":"src_ffffffffffffffffffffffffffffffff","start_line":2},{"content_sha256":"` + goldenContentSHA + `","end_line":0,"source_id":"` + goldenSourceID + `","start_line":0}],"claim_fence":3,"manifest_digest":"sha256:abababababababababababababababababababababababababababababababab","outcome":"answered","project_id":"` + goldenProject + `","recipient":"prn_01ARZ3NDEKTSV4RRFFQ69G5FAY","request_id":"creq_01ARZ3NDEKTSV4RRFFQ69G5FAX","schema":"mctl.collab.reply.v1","sender":"` + goldenPrincipal + `","snapshot_id":"csn_01ARZ3NDEKTSV4RRFFQ69G5FAZ","snapshot_version":2,"text_sha256":"sha256:8d63956c1ee52106af80650be19b9ffa1a4434c72efe9b0d7d05865d8ad4968b"}`
	canon, err := canonicalReply(goldenReply())
	if err != nil || string(canon) != want {
		t.Fatalf("canonical\n got %s\nwant %s\n%v", canon, want, err)
	}
	got, err := ReplyDigest(goldenReply())
	if err != nil || got != "sha256:a4f458e0167de18d5e2861baefd90486b882be49915119bf757eb237a7fc6f5e" {
		t.Fatalf("reply digest = %q, %v", got, err)
	}
	empty := goldenReply()
	empty.Citations, empty.Outcome = nil, OutcomeInsufficientEvidence
	got, err = ReplyDigest(empty)
	if err != nil || got != "sha256:3073e0305c069acde1522da8eba1563e0c51a9b9615ff0dba8e92baa6ce012a2" {
		t.Fatalf("empty reply digest = %q, %v", got, err)
	}
}

func TestReplyDigestCoversEveryFieldAndCitationOrder(t *testing.T) {
	want, err := ReplyDigest(goldenReply())
	if err != nil {
		t.Fatal(err)
	}
	changes := map[string]func(*ReplyDigestInput){
		"request":          func(in *ReplyDigestInput) { in.RequestID += "x" },
		"project":          func(in *ReplyDigestInput) { in.ProjectID += "x" },
		"sender":           func(in *ReplyDigestInput) { in.Sender += "x" },
		"recipient":        func(in *ReplyDigestInput) { in.Recipient += "x" },
		"snapshot_id":      func(in *ReplyDigestInput) { in.Snapshot.SnapshotID += "x" },
		"snapshot_version": func(in *ReplyDigestInput) { in.Snapshot.Version++ },
		"manifest_digest":  func(in *ReplyDigestInput) { in.Snapshot.ManifestDigest += "x" },
		"claim_fence":      func(in *ReplyDigestInput) { in.ClaimFence++ },
		"outcome":          func(in *ReplyDigestInput) { in.Outcome = OutcomeInsufficientEvidence },
		"text":             func(in *ReplyDigestInput) { in.Text += " " },
		"citation source":  func(in *ReplyDigestInput) { in.Citations[0].SourceID += "x" },
		"citation digest":  func(in *ReplyDigestInput) { in.Citations[0].ContentSHA256 += "x" },
		"citation start":   func(in *ReplyDigestInput) { in.Citations[0].StartLine = 1 },
		"citation end":     func(in *ReplyDigestInput) { in.Citations[0].EndLine = 3 },
		"citation order":   func(in *ReplyDigestInput) { slices.Reverse(in.Citations) },
		"citation dropped": func(in *ReplyDigestInput) { in.Citations = in.Citations[:1] },
	}
	for name, change := range changes {
		in := goldenReply()
		change(&in)
		got, err := ReplyDigest(in)
		if err != nil || got == want {
			t.Errorf("%s is not covered: %v", name, err)
		}
	}
}

func TestReplyDigestRefusesUnfaithfulInput(t *testing.T) {
	const bad = sentinel + "\xff"
	changes := map[string]func(*ReplyDigestInput){
		"negative version":     func(in *ReplyDigestInput) { in.Snapshot.Version = -1 },
		"inexact version":      func(in *ReplyDigestInput) { in.Snapshot.Version = 1 << 53 },
		"negative fence":       func(in *ReplyDigestInput) { in.ClaimFence = -1 },
		"inexact fence":        func(in *ReplyDigestInput) { in.ClaimFence = 1 << 53 },
		"negative start":       func(in *ReplyDigestInput) { in.Citations[1].StartLine = -1 },
		"inexact start":        func(in *ReplyDigestInput) { in.Citations[1].StartLine = 1 << 53 },
		"negative end":         func(in *ReplyDigestInput) { in.Citations[1].EndLine = -1 },
		"inexact end":          func(in *ReplyDigestInput) { in.Citations[1].EndLine = 1 << 53 },
		"utf8 request":         func(in *ReplyDigestInput) { in.RequestID = bad },
		"utf8 project":         func(in *ReplyDigestInput) { in.ProjectID = bad },
		"utf8 sender":          func(in *ReplyDigestInput) { in.Sender = bad },
		"utf8 recipient":       func(in *ReplyDigestInput) { in.Recipient = bad },
		"utf8 snapshot":        func(in *ReplyDigestInput) { in.Snapshot.SnapshotID = bad },
		"utf8 manifest":        func(in *ReplyDigestInput) { in.Snapshot.ManifestDigest = bad },
		"utf8 outcome":         func(in *ReplyDigestInput) { in.Outcome = bad },
		"utf8 text":            func(in *ReplyDigestInput) { in.Text = bad },
		"utf8 citation source": func(in *ReplyDigestInput) { in.Citations[1].SourceID = bad },
		"utf8 citation digest": func(in *ReplyDigestInput) { in.Citations[1].ContentSHA256 = bad },
	}
	for name, change := range changes {
		in := goldenReply()
		change(&in)
		got, err := ReplyDigest(in)
		refusedDigest(t, name, got, err)
	}
	in := goldenReply()
	in.Snapshot.Version, in.ClaimFence = 1<<53-1, 1<<53-1
	in.Citations[0].StartLine, in.Citations[0].EndLine = 1<<53-1, 1<<53-1
	if _, err := ReplyDigest(in); err != nil {
		t.Fatalf("largest exact integers: %v", err)
	}
}
