package portalallowlist

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestVendoredReadsEveryFileAtOneCommit(t *testing.T) {
	commit := strings.Repeat("6", 40)
	files := map[string]string{VendoredPath: "allowlist", sourcesPath: "sources", baselinePath: "baseline"}
	missing := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/mctlhq/mctl-gitops/commits/main" {
			writeJSON(w, http.StatusOK, map[string]string{"sha": commit})
			return
		}
		path := strings.TrimPrefix(r.URL.Path, "/repos/mctlhq/mctl-gitops/contents/")
		content, ok := files[path]
		if !ok || path == missing || r.URL.Query().Get("ref") != commit {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte(content))})
	}))
	defer srv.Close()
	c := &Client{Token: func() (string, error) { return "tok", nil }, BaseURL: srv.URL, HTTP: srv.Client()}
	got, err := c.Vendored(context.Background())
	if err != nil || got.Commit != commit || string(got.Content) != "allowlist" || string(got.Sources) != "sources" || string(got.Baseline) != "baseline" {
		t.Fatalf("vendored %+v %v", got, err)
	}
	for path := range files {
		missing = path
		if _, err := c.Vendored(context.Background()); !errors.Is(err, ErrGitUnavailable) {
			t.Errorf("missing %s: %v", path, err)
		}
	}
}

func TestSourceAtReadsTheNamedCommit(t *testing.T) {
	commit := strings.Repeat("5", 40)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/mctlhq/mctl-api/contents/docs/portal-allowlist.json" || r.URL.Query().Get("ref") != commit {
			t.Errorf("unexpected %s", r.URL)
		}
		writeJSON(w, http.StatusOK, map[string]string{"encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte("x"))})
	}))
	defer srv.Close()
	c := &Client{Token: func() (string, error) { return "tok", nil }, BaseURL: srv.URL, HTTP: srv.Client()}
	if got, err := c.SourceAt(context.Background(), commit); err != nil || string(got) != "x" {
		t.Fatalf("source %q %v", got, err)
	}
	if _, err := c.SourceAt(context.Background(), "main"); !errors.Is(err, ErrGitUnavailable) {
		t.Fatalf("a branch name: %v", err)
	}
}

func TestProducingCommit(t *testing.T) {
	sha := strings.Repeat("5", 40)
	entry := func(repo, path, ref, sha string) string {
		return `{"servers":{"api":{"repo":"` + repo + `","path":"` + path + `","ref":"` + ref + `","sha":"` + sha + `"}}}`
	}
	if got, err := (Vendored{Sources: []byte(entry(SourceRepository, SourcePath, "main", sha))}).ProducingCommit(); err != nil || got != sha {
		t.Fatalf("producing commit %q %v", got, err)
	}
	for name, doc := range map[string]string{
		"unreadable":   `{`,
		"no servers":   `{}`,
		"other server": `{"servers":{"tg":{}}}`,
		"other repo":   entry("mctlhq/mctl-telegram", SourcePath, "main", sha),
		"other path":   entry(SourceRepository, "docs/other.json", "main", sha),
		"other ref":    entry(SourceRepository, SourcePath, "feat/x", sha),
		"short sha":    entry(SourceRepository, SourcePath, "main", sha[:7]),
	} {
		if got, err := (Vendored{Sources: []byte(doc)}).ProducingCommit(); !errors.Is(err, ErrProvenance) || got != "" {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
}

func TestCheckBaseline(t *testing.T) {
	const file = `{"tools":[{"name":"mctl_a","enabled":true},{"name":"mctl_b","enabled":false}]}`
	base := func(entry string) string { return `{"servers":{"api":` + entry + `}}` }
	// A narrowing leaves names in the baseline that the file turned off.
	for name, entry := range map[string]string{
		"exact":     `{"tools_enabled":1,"enabled_tools":["mctl_a"]}`,
		"narrowing": `{"tools_enabled":2,"enabled_tools":["mctl_a","mctl_b"]}`,
	} {
		if err := (Vendored{Content: []byte(file), Baseline: []byte(base(entry))}).CheckBaseline(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, v := range map[string]Vendored{
		"unreadable":       {Content: []byte(file), Baseline: []byte(`{`)},
		"no entry":         {Content: []byte(file), Baseline: []byte(`{"servers":{"tg":{}}}`)},
		"no count":         {Content: []byte(file), Baseline: []byte(base(`{"enabled_tools":["mctl_a"]}`))},
		"no names":         {Content: []byte(file), Baseline: []byte(base(`{"tools_enabled":0}`))},
		"swapped name":     {Content: []byte(file), Baseline: []byte(base(`{"tools_enabled":1,"enabled_tools":["mctl_b"]}`))},
		"count disagrees":  {Content: []byte(file), Baseline: []byte(base(`{"tools_enabled":2,"enabled_tools":["mctl_a"]}`))},
		"duplicate name":   {Content: []byte(file), Baseline: []byte(base(`{"tools_enabled":1,"enabled_tools":["mctl_a","mctl_a"]}`))},
		"file unreadable":  {Content: []byte(`[]`), Baseline: []byte(base(`{"tools_enabled":1,"enabled_tools":["mctl_a"]}`))},
		"file without any": {Content: []byte(`{}`), Baseline: []byte(base(`{"tools_enabled":1,"enabled_tools":["mctl_a"]}`))},
		"no enabled flag":  {Content: []byte(`{"tools":[{"name":"mctl_a"}]}`), Baseline: []byte(base(`{"tools_enabled":1,"enabled_tools":["mctl_a"]}`))},
	} {
		if err := v.CheckBaseline(); !errors.Is(err, ErrBaseline) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
