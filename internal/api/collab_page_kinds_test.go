package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"

	"github.com/mctlhq/mctl-api/internal/audit"
	"github.com/mctlhq/mctl-api/internal/collab"
)

// OperationAllowed allows every operation; the operation tests wrap pageStore
// to answer otherwise.
func (s *pageStore) OperationAllowed(string) bool { return true }

func (e *collabPageEnv) shownDigest() string {
	e.t.Helper()
	e.flow.mu.Lock()
	defer e.flow.mu.Unlock()
	var found []string
	for k, b := range e.flow.m {
		if !strings.HasPrefix(k, collabKindDecide+"|") {
			continue
		}
		var c collabDecideEntry
		if err := json.Unmarshal(b, &c); err != nil {
			e.t.Fatal(err)
		}
		found = append(found, c.ShownDigest)
	}
	if len(found) != 1 {
		e.t.Fatalf("decide entries = %d", len(found))
	}
	return found[0]
}

// The M1 decide pages are live: the shown digest of an invitation and of a
// grant stays the sha256 of the JSON of the view. These values were recorded
// from the pages as they were before page kinds existed.
func TestCollabPageGoldenDigests(t *testing.T) {
	expires := time.Date(2099, 1, 2, 3, 4, 5, 6000, time.UTC)
	for _, c := range []struct{ kind, id, want string }{
		{"invitation", cpInvID, "sha256:ef1cb3ed283875af887d14f970d8dad49207def4d519f24ed0805b02d95e74a2"},
		{"grant", cpGrantID, "sha256:131b30d215b10e0ca8f982576ffee758e49d5739fc4ab70b265658b0228c3f78"},
	} {
		e := newCollabPageEnv(t)
		e.store.inv.ExpiresAt, e.store.grant.ExpiresAt = expires, expires
		e.store.grant.Operation = collab.OperationQuery
		rec, _, form := e.signIn(c.kind, c.id, "z-owner")
		if form.Get("challenge") == "" {
			t.Fatalf("%s: no decision offered: %d", c.kind, rec.Code)
		}
		if got := e.shownDigest(); got != c.want {
			t.Errorf("%s: shown digest %s, want %s", c.kind, got, c.want)
		}
	}
}

const (
	cpNoteKind = "note"
	cpNoteID   = "note_1"
	cpNotePath = "/collab/notes/"
)

var errNoteStale = errors.New("note stale")

// noteKind is a page kind that exists only here: what a later slice builds on
// the page record.
type noteKind struct {
	mu       sync.Mutex
	view     any
	lines    []string
	blocks   []collabPageBlock
	allowed  []string
	archived bool
	applyErr error
	noApply  bool
	applied  []string
}

func newNoteKind(text string) *noteKind {
	return &noteKind{view: map[string]string{"id": cpNoteID}, lines: []string{"A note."},
		blocks: []collabPageBlock{newCollabPageBlock("Text", text)}, allowed: []string{"publish"}}
}

func (n *noteKind) kind() collabPageKind {
	return collabPageKind{
		Kind: cpNoteKind, PathPrefix: cpNotePath,
		ValidID:  func(id string) bool { return id == cpNoteID },
		Identify: func(f *collabAuditFields, id string) { f.Extra["note_id"] = id },
		Read: func(_ context.Context, id, signer string) (collabPageRecord, *collabRefusal) {
			n.mu.Lock()
			defer n.mu.Unlock()
			if signer != cpOwner {
				return collabPageRecord{}, collabReadNotFound("note_not_yours")
			}
			rec := collabPageRecord{
				View: n.view, Title: "Decide this note", Lines: slices.Clone(n.lines), Blocks: slices.Clone(n.blocks),
				Wide: true, Archived: n.archived, Allowed: slices.Clone(n.allowed),
				Buttons: []collabButton{{Value: "publish", Label: "Publish"}, {Value: "discard", Label: "Discard", Secondary: true}},
				Audit:   func(f *collabAuditFields) { f.ProjectID = "cprj_note" },
				Failure: func(err error) (collabPageFailure, bool) {
					switch {
					case errors.Is(err, errNoteStale):
						return collabPageFailure{Status: http.StatusConflict, Code: "note_stale", Message: "The note went stale."}, true
					case errors.Is(err, collab.ErrWrongSigner):
						return collabPageFailure{Code: "note_not_yours", NotFound: true}, true
					}
					return collabPageFailure{}, false
				},
			}
			if !n.noApply {
				rec.Apply = func(_ context.Context, decision string) error {
					n.mu.Lock()
					defer n.mu.Unlock()
					n.applied = append(n.applied, decision)
					return n.applyErr
				}
			}
			return rec, nil
		},
	}
}

func newNoteEnv(t *testing.T, n *noteKind) (*collabPageEnv, *audit.Logger) {
	t.Helper()
	e := newCollabPageEnv(t)
	log := audit.NewLogger()
	e.h.opts.AuditLog = log
	e.opts.kinds = []collabPageKind{n.kind()}
	e.page = e.h.collabPageRoutes()
	return e, log
}

// defaultIgnorable is Default_Ignorable_Code_Point of the Unicode
// DerivedCoreProperties.txt, written out.
var defaultIgnorable = [][2]rune{
	{0x00ad, 0x00ad}, {0x034f, 0x034f}, {0x061c, 0x061c}, {0x115f, 0x1160}, {0x17b4, 0x17b5}, {0x180b, 0x180f},
	{0x200b, 0x200f}, {0x202a, 0x202e}, {0x2060, 0x206f}, {0x3164, 0x3164}, {0xfe00, 0xfe0f}, {0xfeff, 0xfeff},
	{0xffa0, 0xffa0}, {0xfff0, 0xfff8}, {0x1bca0, 0x1bca3}, {0x1d173, 0x1d17a}, {0xe0000, 0xe0fff},
}

// mustMark is the rule of the contract written out on its own, so that the
// tests do not take the page's word for it.
func mustMark(r rune) bool {
	switch {
	case r == '\n' || r == '\t':
		return false
	case r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r):
		return true
	case r == 0x2800 || r == 0x16fe4 || r == 0x13441 || r == 0x13442 || r == 0x1d159: // designed blank
		return true
	case (r >= 0xe000 && r <= 0xf8ff) || (r >= 0xf0000 && r <= 0xffffd) || (r >= 0x100000 && r <= 0x10fffd): // private use
		return true
	case (r >= 0xfdd0 && r <= 0xfdef) || r&0xfffe == 0xfffe: // noncharacters
		return true
	}
	for _, d := range defaultIgnorable {
		if r >= d[0] && r <= d[1] {
			return true
		}
	}
	// Unassigned: in no other general category.
	return !unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z, unicode.Cc, unicode.Cf, unicode.Co)
}

// showNote signs in and returns the decide page of a note holding text.
func showNote(t *testing.T, text string) string {
	t.Helper()
	e, _ := newNoteEnv(t, newNoteKind(text))
	rec, _, form := e.signIn(cpNoteKind, cpNoteID, "z-owner")
	if rec.Code != http.StatusOK || form.Get("challenge") == "" {
		t.Fatalf("callback = %d", rec.Code)
	}
	return rec.Body.String()
}

func TestCollabPageBlockFidelity(t *testing.T) {
	cases := []struct {
		name, text string
		markers    int
	}{
		{"script", "<script>alert(1)</script>", 0},
		{"closing pre", "</pre><form action=x>", 0},
		{"literal mark", "<mark>U+202E</mark> U+000D &lt;", 0},
		{"leading newline", "\nfirst line\n", 0},
		{"two leading newlines", "\n\nthird line", 0},
		{"only a newline", "\n", 0},
		{"tab and spaces", "\ta  b \n ", 0},
		{"crlf", "a\r\nb\r\n", 2},
		{"leading cr", "\r\nx", 1},
		{"bidi", "a \u202e b \u2066 c \u200f d \u061c", 4},
		{"zero width", "a\u200bb\u200cc\u200dd\u2060e\ufefff\u00adg\U000e0001", 7},
		{"separators", "a\u2028b\u2029c", 2},
		{"c0", "\x00\x01\x08\x0b\x0c\x1b\x1f", 7},
		{"del and c1", "\x7f\u0080\u0085\u009f", 4},
		{"neighbours", " ~\u00a0\u2027\u202f\ufffd", 0},
		{"invalid utf-8", "a\xffb\xc3", 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			body := showNote(t, c.text)
			texts, markers := preBlocks(t, body)
			if len(texts) != 1 || texts[0] != c.text || markers[0] != c.markers {
				t.Fatalf("shown %q with %v markers, want %q with %d", texts, markers, c.text, c.markers)
			}
			if !strings.Contains(body, fmt.Sprintf("Characters shown as markers in this block: %d.", c.markers)) {
				t.Fatal("count line")
			}
			if strings.Contains(body, "<script") || strings.Contains(body, "<form action=x") {
				t.Fatalf("content became markup:\n%s", body)
			}
		})
	}
}

// Every character there is reads back from the parsed page: none is dropped,
// replaced or left unmarked when it should be marked. One page per plane keeps
// the parsed document small enough to hold.
func TestCollabPageBlockEveryRune(t *testing.T) {
	e := newCollabPageEnv(t)
	d := newCollabDecider(e.h, e.opts)
	for plane := rune(0); plane <= utf8.MaxRune>>16; plane++ {
		var b strings.Builder
		want := 0
		for r := plane << 16; r <= plane<<16|0xffff; r++ {
			if !utf8.ValidRune(r) {
				continue
			}
			b.WriteRune(r)
			if mustMark(r) {
				want++
			}
			if got := collabMarked(r); got != mustMark(r) {
				t.Fatalf("U+%04X: marked = %v", r, got)
			}
		}
		w := httptest.NewRecorder()
		d.render(w, http.StatusOK, "All", nil, collabPageData{Blocks: []collabPageBlock{newCollabPageBlock("All", b.String())}})
		texts, markers := preBlocks(t, w.Body.String())
		if len(texts) != 1 || texts[0] != b.String() || markers[0] != want {
			t.Fatalf("plane %d: %d blocks, %v markers (want %d), equal %v", plane, len(texts), markers, want, len(texts) == 1 && texts[0] == b.String())
		}
	}
}

// Contract amendment v2.4: code points that can draw as nothing or as blank
// are marked, in the text of a block and in its heading; ordinary text, its
// neighbours included, is not.
func TestCollabPageBlockBlankRunes(t *testing.T) {
	marked := map[string][]rune{
		"combining grapheme joiner": {0x034f},
		"hangul fillers":            {0x115f, 0x1160, 0x3164, 0xffa0},
		"khmer inherent vowels":     {0x17b4, 0x17b5},
		"variation selectors":       {0x180b, 0x180d, 0x180f, 0xfe00, 0xfe0f, 0xe0100, 0xe01ef},
		"reserved ignorable":        {0x2065, 0xfff0, 0xfff8, 0xe0000, 0xe0080, 0xe0fff},
		"blank braille":             {0x2800},
		"other designed blanks":     {0x16fe4, 0x13441, 0x13442, 0x1d159},
		"private use":               {0xe000, 0xf8ff, 0xf0000, 0xffffd, 0x100000, 0x10fffd},
		"unassigned":                {0x0378, 0x0e00, 0xffef, 0xe1000},
		"noncharacters":             {0xfdd0, 0xfdef, 0xfffe, 0xffff, 0x1fffe, 0x10ffff},
	}
	ordinary := map[string]string{
		"latin":              "A plain sentence, with punctuation: 0-9!",
		"accents":            "\u00e9 e\u0301 \u00fc",
		"cyrillic and greek": "\u043f\u0440\u0438\u043c\u0435\u0440 \u03bb",
		"cjk":                "\u4e2d\u6587 \u3000 \uf900",
		"hangul":             "\ud55c\uae00 \u1100\u1161 \u3131 \u3163 \u3165 \uffa1",
		"khmer":              "\u1780\u17b6",
		"mongolian":          "\u1820",
		"braille":            "\u2801\u28ff",
		"emoji":              "\U0001f600",
		"spaces":             "a \u00a0 \u1680 \u2003 \u2009 \u202f b",
		"beside blanks":      "\U00016fe3 \U00013443 \U0001d158 \U0001d15a",
		"neighbours":         "\u034e \u0350 \u115e \ufe10 \ufffc \ufffd \u27ff",
		"newline and tab":    "a\n\tb",
	}
	e := newCollabPageEnv(t)
	d := newCollabDecider(e.h, e.opts)
	show := func(heading, text string) (body string) {
		w := httptest.NewRecorder()
		d.render(w, http.StatusOK, "Blocks", nil, collabPageData{Blocks: []collabPageBlock{newCollabPageBlock(heading, text)}})
		return w.Body.String()
	}
	check := func(t *testing.T, text string, want int) {
		t.Helper()
		// The text of a heading is one line.
		heading := "h:" + strings.NewReplacer("\n", " ", "\t", " ").Replace(text)
		body := show(heading, text)
		blocks := pageBlocks(t, body)
		if len(blocks) != 1 || blocks[0].heading != heading || blocks[0].text != text ||
			blocks[0].headingMarkers != want || blocks[0].textMarkers != want {
			t.Fatalf("shown %#v, want %q with %d markers in each", blocks, text, want)
		}
		if !strings.Contains(body, fmt.Sprintf("Characters shown as markers in this block: %d.", 2*want)) {
			t.Fatal("count line")
		}
	}
	for name, runes := range marked {
		for _, r := range runes {
			t.Run(fmt.Sprintf("%s/U+%04X", name, r), func(t *testing.T) { check(t, "a"+string(r)+"b", 1) })
		}
	}
	for name, text := range ordinary {
		t.Run("ordinary/"+name, func(t *testing.T) { check(t, text, 0) })
	}
}

// pageBlock is one block as a browser shows it, markers turned back into what
// they stand for.
type pageBlock struct {
	heading, text               string
	headingMarkers, textMarkers int
}

// isBreakSign reports whether n is the empty element the style draws before a
// newline.
func isBreakSign(n *html.Node) bool {
	return n.Type == html.ElementNode && n.Data == "i" && len(n.Attr) == 0 && n.FirstChild == nil
}

// isIsolate reports whether n is a left-to-right isolate of a stored label.
func isIsolate(n *html.Node) bool {
	return n.Type == html.ElementNode && n.Data == "bdi" && len(n.Attr) == 1 && n.Attr[0].Key == "dir" && n.Attr[0].Val == "ltr"
}

// shownRun reads the text of an element that holds only text, markers and, in a
// <pre>, line break signs: one before every newline and nowhere else.
func shownRun(t *testing.T, n *html.Node) (string, int) {
	t.Helper()
	var b strings.Builder
	count := 0
	signed := false // the node before is a line break sign
	var nodes []*html.Node
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if !isIsolate(c) {
			nodes = append(nodes, c)
			continue
		}
		// What is isolated reads as what stands there; it holds no newline.
		if c.FirstChild == nil {
			t.Fatal("an empty isolate")
		}
		for g := c.FirstChild; g != nil; g = g.NextSibling {
			if g.Type == html.TextNode && strings.Contains(g.Data, "\n") {
				t.Fatalf("a newline inside an isolate: %q", g.Data)
			}
			nodes = append(nodes, g)
		}
	}
	for _, c := range nodes {
		if signed && (c.Type != html.TextNode || !strings.HasPrefix(c.Data, "\n")) {
			t.Fatalf("a line break sign before %q", c.Data)
		}
		switch {
		case n.Data == "pre" && isBreakSign(c):
			signed = true
		case c.Type == html.TextNode:
			rest := c.Data
			if signed {
				rest, signed = rest[1:], false
			}
			if n.Data == "pre" && strings.Contains(rest, "\n") {
				t.Fatalf("a newline without its sign in %q", c.Data)
			}
			for _, r := range c.Data {
				if mustMark(r) {
					t.Fatalf("U+%04X is in the page as it is", r)
				}
			}
			b.WriteString(c.Data)
		case c.Type == html.ElementNode && c.Data == "mark" && c.FirstChild != nil &&
			c.FirstChild == c.LastChild && c.FirstChild.Type == html.TextNode:
			count++
			label := c.FirstChild.Data
			if hexa, ok := strings.CutPrefix(label, "byte 0x"); ok {
				v, err := strconv.ParseUint(hexa, 16, 8)
				if err != nil {
					t.Fatalf("marker %q", label)
				}
				b.WriteByte(byte(v))
				continue
			}
			hexa, ok := strings.CutPrefix(label, "U+")
			v, err := strconv.ParseUint(hexa, 16, 32)
			if !ok || err != nil || len(hexa) < 4 || v > utf8.MaxRune {
				t.Fatalf("marker %q", label)
			}
			b.WriteRune(rune(v)) //nolint:gosec // G115: bounded by utf8.MaxRune above
		default:
			t.Fatalf("unexpected node in <%s>: %q", n.Data, c.Data)
		}
	}
	if signed {
		t.Fatal("a line break sign at the end")
	}
	return b.String(), count
}

// elements are the elements of body, parsed as a browser does, with one of the
// names, in document order.
func elements(t *testing.T, body string, names ...string) []*html.Node {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var out []*html.Node
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && slices.Contains(names, n.Data) {
			out = append(out, n)
			return
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return out
}

// pageBlocks are the blocks of a page.
func pageBlocks(t *testing.T, body string) []pageBlock {
	t.Helper()
	var out []pageBlock
	for _, section := range elements(t, body, "section") {
		var b pageBlock
		seen := map[string]int{}
		for c := section.FirstChild; c != nil; c = c.NextSibling {
			if c.Type != html.ElementNode {
				continue
			}
			seen[c.Data]++
			switch c.Data {
			case "h2":
				b.heading, b.headingMarkers = shownRun(t, c)
			case "pre":
				b.text, b.textMarkers = shownRun(t, c)
			}
		}
		if seen["h2"] != 1 || seen["pre"] != 1 {
			t.Fatalf("section holds %v", seen)
		}
		out = append(out, b)
	}
	return out
}

// preBlocks returns, for each <pre> of body, the text it shows with every
// marker turned back into what it stands for, and the number of markers.
// Anything but text, <mark> and line break signs inside a <pre> fails.
func preBlocks(t *testing.T, body string) (texts []string, markers []int) {
	t.Helper()
	for _, pre := range elements(t, body, "pre") {
		text, count := shownRun(t, pre)
		texts, markers = append(texts, text), append(markers, count)
	}
	return texts, markers
}

func TestCollabPageKindDecides(t *testing.T) {
	n := newNoteKind("body")
	e, log := newNoteEnv(t, n)
	link := e.send(http.MethodGet, cpNotePath+cpNoteID, nil, nil)
	if link.Code != http.StatusOK || !strings.Contains(link.Body.String(), `value="note"`) {
		t.Fatalf("link = %d", link.Code)
	}
	if got := e.send(http.MethodGet, cpNotePath+"other", nil, nil); got.Code != http.StatusBadRequest {
		t.Fatalf("malformed link = %d", got.Code)
	}
	rec, ck, form := e.signIn(cpNoteKind, cpNoteID, "z-owner")
	body := rec.Body.String()
	if !strings.Contains(body, "Decide this note") || !strings.Contains(body, `class="card wide"`) ||
		!strings.Contains(body, `value="publish">Publish<`) || strings.Contains(body, `value="discard"`) {
		t.Fatalf("decide page:\n%s", body)
	}
	wantCSP := "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
	if got := rec.Header().Get("Content-Security-Policy"); got != wantCSP {
		t.Fatalf("csp = %q", got)
	}
	// The digest covers view, lines and blocks, and not the greeting.
	sum := sha256.Sum256([]byte(`{"View":{"id":"note_1"},"Lines":["A note."],"Blocks":[{"Heading":"Text","Segments":[{"Text":"body","Marker":false}]}]}`))
	if got, want := e.shownDigest(), "sha256:"+hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("digest %s, want %s", got, want)
	}
	if got := e.confirm(ck, form, "publish"); got.Code != http.StatusOK || !slices.Equal(n.applied, []string{"publish"}) {
		t.Fatalf("confirm = %d %v", got.Code, n.applied)
	}
	last := log.List(1)[0]
	if last.Operation != "collab.page.note.publish" || last.Status != "succeeded" ||
		last.Parameters["note_id"] != cpNoteID || last.Parameters["project_id"] != "cprj_note" {
		t.Fatalf("audit = %+v", last)
	}
	// A record that is not the signer's is the not-found page, audited by id.
	unknown := e.send(http.MethodGet, "/collab/unknown/x", nil, nil)
	other, _, _ := e.signIn(cpNoteKind, cpNoteID, "z-stranger")
	if other.Code != http.StatusNotFound || other.Body.String() != unknown.Body.String() {
		t.Fatalf("stranger = %d", other.Code)
	}
	last = log.List(1)[0]
	if last.Status != "denied" || last.RefusalCode != "note_not_yours" || last.Parameters["note_id"] != cpNoteID || last.Parameters["project_id"] != "" {
		t.Fatalf("audit = %+v", last)
	}
}

func TestCollabPageKindDigestBinding(t *testing.T) {
	changes := map[string]func(*noteKind){
		"only the view": func(n *noteKind) { n.view = map[string]string{"id": cpNoteID, "state": "other"} },
		"only a line":   func(n *noteKind) { n.lines = []string{"Another note."} },
		"only a block":  func(n *noteKind) { n.blocks = []collabPageBlock{newCollabPageBlock("Text", "other")} },
		"only a heading": func(n *noteKind) {
			n.blocks = []collabPageBlock{newCollabPageBlock("Other", "body")}
		},
		// The same text, now a character instead of a marker's label.
		"only a marker": func(n *noteKind) {
			n.blocks = []collabPageBlock{{Heading: "Text", Segments: []collabSegment{{Text: "body", Marker: true}}}}
		},
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			n := newNoteKind("body")
			e, log := newNoteEnv(t, n)
			_, ck, form := e.signIn(cpNoteKind, cpNoteID, "z-owner")
			change(n)
			if got := e.confirm(ck, form, "publish"); got.Code != http.StatusConflict {
				t.Fatalf("confirm = %d", got.Code)
			}
			if len(n.applied) != 0 {
				t.Fatalf("applied %v", n.applied)
			}
			if last := log.List(1)[0]; last.RefusalCode != "collab_changed_since_shown" {
				t.Fatalf("audit = %+v", last)
			}
		})
	}
}

func TestCollabPageKindRefusals(t *testing.T) {
	cases := []struct {
		name        string
		set         func(*noteKind)
		status      int
		body        string
		audit, code string
	}{
		{"named", func(n *noteKind) { n.applyErr = errNoteStale }, http.StatusConflict, "The note went stale.", "failed", "note_stale"},
		{"not yours", func(n *noteKind) { n.applyErr = collab.ErrWrongSigner }, http.StatusNotFound, collabNotFoundMessage, "denied", "note_not_yours"},
		{"unnamed", func(n *noteKind) { n.applyErr = context.DeadlineExceeded }, http.StatusServiceUnavailable, collabOutcomeUnknown, "error", collabCodeStoreUnavail},
		{"no apply", func(n *noteKind) { n.noApply = true }, http.StatusBadRequest, "not available here", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n := newNoteKind("body")
			e, log := newNoteEnv(t, n)
			c.set(n)
			_, ck, form := e.signIn(cpNoteKind, cpNoteID, "z-owner")
			got := e.confirm(ck, form, "publish")
			if got.Code != c.status || !strings.Contains(got.Body.String(), c.body) || strings.Contains(got.Body.String(), "was recorded") {
				t.Fatalf("confirm = %d %s", got.Code, got.Body.String())
			}
			if c.audit == "" {
				return
			}
			if last := log.List(1)[0]; last.Status != c.audit || last.RefusalCode != c.code {
				t.Fatalf("audit = %+v", last)
			}
		})
	}
}

func TestCollabPageKindOffersNothing(t *testing.T) {
	cases := []struct {
		name   string
		set    func(*noteKind)
		status int
	}{
		{"nothing allowed", func(n *noteKind) { n.allowed = nil }, http.StatusOK},
		{"archived", func(n *noteKind) { n.archived = true }, http.StatusConflict},
		{"decision without a button", func(n *noteKind) { n.allowed = []string{"publish", "burn"} }, http.StatusInternalServerError},
		{"view that cannot be digested", func(n *noteKind) { n.view = func() {} }, http.StatusInternalServerError},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n := newNoteKind("body")
			c.set(n)
			e, _ := newNoteEnv(t, n)
			rec, _, form := e.signIn(cpNoteKind, cpNoteID, "z-owner")
			if rec.Code != c.status || form.Get("challenge") != "" {
				t.Fatalf("callback = %d %s", rec.Code, rec.Body.String())
			}
			for k := range e.flow.m {
				if strings.HasPrefix(k, collabKindDecide+"|") {
					t.Fatal("a decision was stored")
				}
			}
			if c.status < http.StatusInternalServerError {
				if texts, _ := preBlocks(t, rec.Body.String()); !slices.Equal(texts, []string{"body"}) {
					t.Fatalf("blocks = %q", texts)
				}
			}
		})
	}
}

// A view that can no longer be digested at the decision applies nothing.
func TestCollabPageKindUndigestableAtDecision(t *testing.T) {
	n := newNoteKind("body")
	e, _ := newNoteEnv(t, n)
	_, ck, form := e.signIn(cpNoteKind, cpNoteID, "z-owner")
	n.view = func() {}
	if got := e.confirm(ck, form, "publish"); got.Code != http.StatusInternalServerError || len(n.applied) != 0 {
		t.Fatalf("confirm = %d %v", got.Code, n.applied)
	}
}

// Without a publication or reply service, and for any other kind the server
// does not have, every step is the one not-found page.
func TestCollabPageUnknownKind(t *testing.T) {
	e := newCollabPageEnv(t)
	want, _, _ := e.signIn("invitation", "cinv_01ARZ3NDEKTSV4RRFFQ69G5FAW", "z-owner")
	if want.Code != http.StatusNotFound {
		t.Fatalf("unknown id = %d", want.Code)
	}
	same := func(name string, got *httptest.ResponseRecorder) {
		t.Helper()
		if got.Code != http.StatusNotFound || got.Body.String() != want.Body.String() {
			t.Errorf("%s = %d %s", name, got.Code, got.Body.String())
		}
	}
	for _, path := range []string{"/collab/publications/csn_01ARZ3NDEKTSV4RRFFQ69G5FAV", "/collab/replies/creq_01ARZ3NDEKTSV4RRFFQ69G5FAV", cpNotePath + cpNoteID} {
		same(path, e.send(http.MethodGet, path, nil, nil))
	}
	for _, kind := range []string{"publication", "reply", cpNoteKind, ""} {
		same("start "+kind, e.send(http.MethodPost, collabStartPath, nil, url.Values{"kind": {kind}, "id": {cpNoteID}}))
	}
	// A flow entry stored by a server that has the kind.
	with := func() (*collabPageEnv, *noteKind) {
		n := newNoteKind("body")
		e, _ := newNoteEnv(t, n)
		return e, n
	}
	without := func(e *collabPageEnv) {
		e.opts.kinds = nil
		e.page = e.h.collabPageRoutes()
	}
	old, n := with()
	_, ck, form := old.signIn(cpNoteKind, cpNoteID, "z-owner")
	without(old)
	same("confirm", old.confirm(ck, form, "publish"))
	if len(n.applied) != 0 {
		t.Fatal("applied")
	}
	old, _ = with()
	start := old.send(http.MethodPost, collabStartPath, nil, url.Values{"kind": {cpNoteKind}, "id": {cpNoteID}})
	u, err := url.Parse(start.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	without(old)
	same("callback", old.send(http.MethodGet, collabCallbackPath+"?code=z-code&state="+url.QueryEscape(u.Query().Get("state")), start.Result().Cookies()[0], nil))

	e.h.opts.TenantAuthzMode = TenantAuthzShadow
	if got := e.send(http.MethodGet, "/collab/publications/x", nil, nil); got.Code != http.StatusServiceUnavailable {
		t.Errorf("dark = %d", got.Code)
	}
}

// The audit of a page event names the record by its kind's own field, read or
// not.
func TestCollabPageM1Audit(t *testing.T) {
	cases := []struct {
		kind, id, idKey, stranger, recipient, notFound string
	}{
		{"invitation", cpInvID, "invitation_id", "z-stranger", cpRecipient, "collab_invitation_not_found"},
		{"grant", cpGrantID, "grant_id", "z-recipient", cpRecipient, "collab_grant_not_found"},
	}
	for _, c := range cases {
		t.Run(c.kind, func(t *testing.T) {
			e := newCollabPageEnv(t)
			log := audit.NewLogger()
			e.h.opts.AuditLog = log
			e.signIn(c.kind, c.id, c.stranger)
			last := log.List(1)[0]
			if last.RefusalCode != c.notFound || last.Parameters[c.idKey] != c.id || last.Parameters["recipient_principal"] != "" {
				t.Fatalf("stranger audit = %+v", last)
			}
			e.signIn(c.kind, c.id[:len(c.id)-1]+"W", "z-owner")
			if last = log.List(1)[0]; last.RefusalCode != c.notFound {
				t.Fatalf("unknown audit = %+v", last)
			}
			for _, w := range []struct {
				err          error
				status, code string
			}{
				{nil, "succeeded", ""},
				{collab.ErrNotFound, "denied", c.notFound},
				{collab.ErrWrongSigner, "denied", c.notFound},
			} {
				e.store.writeErr = w.err
				_, ck, form := e.signIn(c.kind, c.id, "z-owner")
				e.confirm(ck, form, "confirm")
				last = log.List(1)[0]
				if last.Operation != "collab.page."+c.kind+".confirm" || last.Status != w.status || last.RefusalCode != w.code ||
					last.Parameters[c.idKey] != c.id || last.Parameters["recipient_principal"] != c.recipient ||
					last.Parameters["owner_principal"] != cpOwner || last.Parameters["project_id"] == "" {
					t.Fatalf("%v: audit = %+v", w.err, last)
				}
			}
		})
	}
}

// operationStore is pageStore with an answer to the grant page's question.
type operationStore struct {
	*pageStore
	allowed bool
	asked   []string
}

func (s *operationStore) OperationAllowed(operation string) bool {
	s.asked = append(s.asked, operation)
	return s.allowed
}

func TestCollabPageGrantSentence(t *testing.T) {
	sentences := map[string]string{
		collab.OperationQuery: "list, search and read the project&#39;s current published snapshot",
		collab.OperationAsk:   "ask the project owner questions; asking also needs a live agent.context.query grant",
	}
	for op, want := range sentences {
		e := newCollabPageEnv(t)
		e.store.grant.Operation = op
		rec, _, _ := e.signIn("grant", cpGrantID, "z-owner")
		body := rec.Body.String()
		if !strings.Contains(body, want) || strings.Count(body, "This operation lets the grantee") != 1 {
			t.Errorf("%s: %s", op, body)
		}
	}
}

func TestCollabPageGrantOperationOffer(t *testing.T) {
	env := func(s *operationStore) *collabPageEnv {
		e := newCollabPageEnv(t)
		e.store.grant.Operation = collab.OperationAsk
		s.pageStore = e.store
		e.opts.Store = s
		return e
	}
	s := &operationStore{}
	e := env(s)
	rec, _, form := e.signIn("grant", cpGrantID, "z-owner")
	if rec.Code != http.StatusOK || form.Get("challenge") != "" || strings.Contains(rec.Body.String(), `value="confirm"`) ||
		!strings.Contains(rec.Body.String(), "not available on this server, so the grant cannot be confirmed here") {
		t.Fatalf("not allowed: %d %s", rec.Code, rec.Body.String())
	}
	if !slices.Equal(s.asked, []string{collab.OperationAsk}) {
		t.Fatalf("asked %q", s.asked)
	}

	s = &operationStore{allowed: true}
	rec, _, form = env(s).signIn("grant", cpGrantID, "z-owner")
	if rec.Code != http.StatusOK || form.Get("challenge") == "" {
		t.Fatalf("allowed: %d %s", rec.Code, rec.Body.String())
	}

	// A grant with nothing to offer does not ask.
	s = &operationStore{}
	e = env(s)
	e.store.grant.State, e.store.grant.EffectiveState = collab.StateActive, collab.StateActive
	rec, _, _ = e.signIn("grant", cpGrantID, "z-owner")
	if rec.Code != http.StatusOK || len(s.asked) != 0 || strings.Contains(rec.Body.String(), "not available on this server") {
		t.Fatalf("active: %d %q", rec.Code, s.asked)
	}
}

// What was offered at sign-in must still be offered by the record as read for
// the decision, also when nothing that is digested changed.
func TestCollabPageKindOfferWithdrawn(t *testing.T) {
	cases := []struct {
		name       string
		set        func(*noteKind)
		code, body string
	}{
		{"nothing allowed", func(n *noteKind) { n.allowed = nil }, "collab_state_conflict", "no longer offered"},
		{"only another decision", func(n *noteKind) { n.allowed = []string{"discard"} }, "collab_state_conflict", "no longer offered"},
		{"archived", func(n *noteKind) { n.archived = true }, "collab_project_archived", "This project is archived"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n := newNoteKind("body")
			e, log := newNoteEnv(t, n)
			_, ck, form := e.signIn(cpNoteKind, cpNoteID, "z-owner")
			shown := e.shownDigest()
			c.set(n)
			rec, ref := n.kind().Read(context.Background(), cpNoteID, cpOwner)
			if ref != nil {
				t.Fatal("read refused")
			}
			if now, err := rec.shownDigest(); err != nil || now != shown {
				t.Fatalf("the digest moved: %s %v", now, err)
			}
			got := e.confirm(ck, form, "publish")
			if got.Code != http.StatusConflict || !strings.Contains(got.Body.String(), c.body) || len(n.applied) != 0 {
				t.Fatalf("confirm = %d %v %s", got.Code, n.applied, got.Body.String())
			}
			if last := log.List(1)[0]; last.Operation != "collab.page.note.publish" || last.Status != "denied" ||
				last.RefusalCode != c.code || last.Parameters["note_id"] != cpNoteID || last.Parameters["project_id"] != "cprj_note" {
				t.Fatalf("audit = %+v", last)
			}
		})
	}
	// Withdrawing some other decision leaves the one taken.
	n := newNoteKind("body")
	n.allowed = []string{"publish", "discard"}
	e, _ := newNoteEnv(t, n)
	_, ck, form := e.signIn(cpNoteKind, cpNoteID, "z-owner")
	n.allowed = []string{"publish"}
	if got := e.confirm(ck, form, "publish"); got.Code != http.StatusOK || !slices.Equal(n.applied, []string{"publish"}) {
		t.Fatalf("still offered: %d %v", got.Code, n.applied)
	}
}

// A line that wraps and a real line break are drawn differently: only the
// latter follows a sign, which is generated by the style and holds no text.
func TestCollabPageBlockLineBreaks(t *testing.T) {
	spaces := "alpha" + strings.Repeat(" ", 120) + "beta"
	for _, c := range []struct {
		name, text string
		signs      int
	}{
		{"one line", spaces, 0},
		{"two lines", "alpha\nbeta", 1},
		{"leading and trailing", "\n\nalpha \n", 3},
		{"around markers", "a\r\n\u200b\nb", 2},
		{"a literal sign", "a\u21b5 b", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			body := showNote(t, c.text)
			// preBlocks also fails on a newline without a sign and on a sign
			// without a newline.
			if texts, _ := preBlocks(t, body); !slices.Equal(texts, []string{c.text}) {
				t.Fatalf("shown %q, want %q", texts, c.text)
			}
			signs := 0
			for _, pre := range elements(t, body, "pre") {
				for n := pre.FirstChild; n != nil; n = n.NextSibling {
					if isBreakSign(n) {
						signs++
					}
				}
			}
			if signs != c.signs {
				t.Fatalf("signs = %d, want %d", signs, c.signs)
			}
			for _, rule := range []string{
				`.block pre i::after{content:"\21B5"}`,
				".block pre i{font-style:normal;border:1px solid var(--muted);",
				".block h2,.block pre{white-space:break-spaces}",
				"a boxed return sign marks a real line break",
			} {
				if !strings.Contains(body, rule) {
					t.Fatalf("no %q in the page", rule)
				}
			}
			// The rules of the blocks win over those of the shell.
			if strings.Index(body, "white-space:break-spaces") < strings.Index(body, "white-space:pre-wrap") {
				t.Fatal("the shell style overrides the block style")
			}
		})
	}
	// A page without blocks carries none of it.
	e := newCollabPageEnv(t)
	rec, _, _ := e.signIn("grant", cpGrantID, "z-owner")
	if body := rec.Body.String(); rec.Code != http.StatusOK || strings.Count(body, "<style>") != 1 || strings.Contains(body, "return sign") {
		t.Fatalf("grant page = %d %s", rec.Code, body)
	}
}

// The signer sees which text each block is: its heading, as text, directly
// above it.
func TestCollabPageBlockHeadings(t *testing.T) {
	headings := []string{"docs/adr-001.md", "<script>alert(1)</script> & </h2>", "Reply"}
	n := newNoteKind("")
	n.blocks = nil
	for i, h := range headings {
		n.blocks = append(n.blocks, newCollabPageBlock(h, "text "+strconv.Itoa(i)))
	}
	e, _ := newNoteEnv(t, n)
	rec, _, _ := e.signIn(cpNoteKind, cpNoteID, "z-owner")
	doc, err := html.Parse(strings.NewReader(rec.Body.String()))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "script" {
			t.Fatal("a heading became markup")
		}
		if node.Type == html.ElementNode && node.Data == "section" {
			var heading, text string
			for c := node.FirstChild; c != nil; c = c.NextSibling {
				if c.Type != html.ElementNode || (c.Data != "h2" && c.Data != "pre") {
					continue
				}
				if c.FirstChild == nil || c.FirstChild != c.LastChild || c.FirstChild.Type != html.TextNode {
					t.Fatalf("<%s> is not one run of text", c.Data)
				}
				if c.Data == "h2" {
					heading = c.FirstChild.Data
				} else {
					text = c.FirstChild.Data
				}
			}
			got = append(got, heading+" | "+text)
		}
		for c := node.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	want := []string{headings[0] + " | text 0", headings[1] + " | text 1", headings[2] + " | text 2"}
	if !slices.Equal(got, want) {
		t.Fatalf("sections = %q, want %q", got, want)
	}
}

// grantReadStore is pageStore with a grant read that fails.
type grantReadStore struct {
	*pageStore
	err error
}

func (s grantReadStore) GetGrantFor(context.Context, string, string) (collab.GrantDetail, error) {
	return collab.GrantDetail{}, s.err
}

// A refused invitation or grant read is the not-found page; a read that failed
// is not.
func TestCollabPageM1ReadRefusals(t *testing.T) {
	unknownEnv := newCollabPageEnv(t)
	unknown, _, _ := unknownEnv.signIn("invitation", "cinv_01ARZ3NDEKTSV4RRFFQ69G5FAW", "z-owner")
	if unknown.Code != http.StatusNotFound {
		t.Fatalf("unknown = %d", unknown.Code)
	}
	for _, k := range []struct{ kind, id string }{{"invitation", cpInvID}, {"grant", cpGrantID}} {
		for _, c := range []struct {
			name        string
			err         error
			status      int
			audit, code string
		}{
			{"not found", collab.ErrNotFound, http.StatusNotFound, "denied", "collab_" + k.kind + "_not_found"},
			{"wrong signer", collab.ErrWrongSigner, http.StatusNotFound, "denied", "collab_" + k.kind + "_not_found"},
			{"not owner", collab.ErrNotOwner, http.StatusNotFound, "denied", "collab_" + k.kind + "_not_found"},
			{"unread", context.DeadlineExceeded, http.StatusServiceUnavailable, "error", "collab_store_unavailable"},
		} {
			t.Run(k.kind+"/"+c.name, func(t *testing.T) {
				e := newCollabPageEnv(t)
				log := audit.NewLogger()
				e.h.opts.AuditLog = log
				failure := fmt.Errorf("read: %w", c.err)
				if k.kind == "grant" {
					e.opts.Store = grantReadStore{pageStore: e.store, err: failure}
				} else {
					e.store.readErr = failure
				}
				rec, _, form := e.signIn(k.kind, k.id, "z-owner")
				body := rec.Body.String()
				if rec.Code != c.status || form.Get("challenge") != "" {
					t.Fatalf("callback = %d %s", rec.Code, body)
				}
				if c.status == http.StatusNotFound && body != unknown.Body.String() {
					t.Fatalf("not the not-found page: %s", body)
				}
				if c.status != http.StatusNotFound && !strings.Contains(body, "cannot be read right now") {
					t.Fatalf("body: %s", body)
				}
				if last := log.List(1)[0]; last.Operation != "collab.page.signin" || last.Status != c.audit || last.RefusalCode != c.code {
					t.Fatalf("audit = %+v", last)
				}
			})
		}
	}
}

// Every refusal of an invitation or grant decision keeps its status, sentence
// and audit code; only an error without a name asks to try again.
func TestCollabPageM1DecisionRefusals(t *testing.T) {
	const decided = "This was already decided or has expired; nothing was decided."
	for _, k := range []struct{ kind, id string }{{"invitation", cpInvID}, {"grant", cpGrantID}} {
		for _, c := range []struct {
			err         error
			status      int
			message     string
			audit, code string
		}{
			{collab.ErrNotFound, http.StatusNotFound, collabNotFoundMessage, "denied", "collab_" + k.kind + "_not_found"},
			{collab.ErrWrongSigner, http.StatusNotFound, collabNotFoundMessage, "denied", "collab_" + k.kind + "_not_found"},
			{collab.ErrNotOwner, http.StatusNotFound, collabNotFoundMessage, "denied", "collab_" + k.kind + "_not_found"},
			{collab.ErrStateConflict, http.StatusConflict, decided, "failed", "collab_state_conflict"},
			{collab.ErrExpired, http.StatusConflict, decided, "failed", "collab_expired"},
			{collab.ErrLimitMembers, http.StatusConflict, "The project already has the maximum number of members; nothing was decided.", "failed", "collab_limit_members"},
			{collab.ErrArchived, http.StatusConflict, "This project is archived; nothing was decided.", "failed", "collab_project_archived"},
			{collab.ErrAlreadyMember, http.StatusConflict, "You are already a member of this project; nothing was decided.", "failed", "collab_already_member"},
			{collab.ErrNotMember, http.StatusConflict, "The grantee is no longer a member of the project; nothing was decided.", "failed", "collab_not_member"},
			{collab.ErrOperationNotAllowed, http.StatusUnprocessableEntity, "This operation is not available on this server; nothing was decided.", "failed", "collab_operation_not_allowed"},
			{context.DeadlineExceeded, http.StatusServiceUnavailable, "Nothing was decided. Try again later.", "error", "collab_store_unavailable"},
		} {
			t.Run(k.kind+"/"+c.err.Error(), func(t *testing.T) {
				e := newCollabPageEnv(t)
				log := audit.NewLogger()
				e.h.opts.AuditLog = log
				e.store.writeErr = fmt.Errorf("write: %w", c.err)
				_, ck, form := e.signIn(k.kind, k.id, "z-owner")
				got := e.confirm(ck, form, "confirm")
				if got.Code != c.status || !strings.Contains(got.Body.String(), c.message) || e.store.count() != 1 {
					t.Fatalf("confirm = %d %s", got.Code, got.Body.String())
				}
				if last := log.List(1)[0]; last.Operation != "collab.page."+k.kind+".confirm" || last.Status != c.audit || last.RefusalCode != c.code {
					t.Fatalf("audit = %+v", last)
				}
			})
		}
	}
}

// A query grant opens published snapshots only. Where they are not enabled the
// grant page says so, beside the fixed sentence of the operation.
func TestCollabPageGrantSaysWhenSnapshotsAreOff(t *testing.T) {
	const off = "Published snapshots are not enabled on this server"
	page := func(op string, snapshots bool) string {
		e := newCollabPageEnv(t)
		e.store.grant.Operation = op
		if snapshots {
			e.opts.Publications = &fakePublications{}
			e.page = e.h.collabPageRoutes()
		}
		rec, _, _ := e.signIn("grant", cpGrantID, "z-owner")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s page = %d %s", op, rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	if body := page(collab.OperationQuery, false); !strings.Contains(body, off) || !strings.Contains(body, "This operation lets the grantee") {
		t.Errorf("snapshots off: %s", body)
	}
	if body := page(collab.OperationQuery, true); strings.Contains(body, off) {
		t.Errorf("snapshots on: %s", body)
	}
	if body := page(collab.OperationAsk, false); strings.Contains(body, off) {
		t.Errorf("ask grant: %s", body)
	}
}
