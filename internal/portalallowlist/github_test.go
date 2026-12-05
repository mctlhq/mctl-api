package portalallowlist

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOpenPullRequestCreatesThenReuses(t *testing.T) {
	content := []byte("{\n  \"portal\": \"mcp\"\n}\n")
	base := strings.Repeat("d", 40)
	branch := allowlistBranch(content, base)
	var pulls int
	var blobs, trees, commits, refs int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("auth %q", r.Header.Get("Authorization"))
		}
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/contents/") && r.URL.Query().Get("ref") == branch:
			http.NotFound(w, r)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/blobs"):
			blobs++
			writeJSON(w, http.StatusCreated, map[string]string{"sha": strings.Repeat("a", 40)})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/trees"):
			trees++
			writeJSON(w, http.StatusCreated, map[string]string{"sha": strings.Repeat("b", 40)})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/commits"):
			commits++
			writeJSON(w, http.StatusCreated, map[string]string{"sha": strings.Repeat("c", 40)})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/refs"):
			refs++
			writeJSON(w, http.StatusCreated, map[string]string{"ref": "refs/heads/" + branch})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pulls"):
			pulls++
			if pulls == 1 {
				writeJSON(w, http.StatusCreated, map[string]string{"html_url": "https://github.com/mctlhq/mctl-api/pull/42"})
				return
			}
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"message":"A pull request already exists"}`))
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/pulls"):
			if r.URL.Query().Get("head") != "mctlhq:"+branch {
				t.Errorf("head filter %q", r.URL.Query().Get("head"))
			}
			writeJSON(w, http.StatusOK, []map[string]any{{
				"html_url": "https://github.com/mctlhq/mctl-api/pull/42",
				"head":     map[string]string{"ref": branch},
			}})
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	// The second contents read must return the committed bytes. Swap the
	// handler's not-found after the first OpenPullRequest by counting refs.
	c := &Client{Token: func() (string, error) { return "tok", nil }, BaseURL: srv.URL, HTTP: srv.Client()}
	snap := Snapshot{Commit: base, Tree: strings.Repeat("e", 40)}
	url, err := c.OpenPullRequest(context.Background(), snap, content, "portal(api): allowlist", "body")
	if err != nil || url != "https://github.com/mctlhq/mctl-api/pull/42" {
		t.Fatalf("create: %q %v", url, err)
	}
	if blobs != 1 || trees != 1 || commits != 1 || refs != 1 {
		t.Fatalf("writes blobs=%d trees=%d commits=%d refs=%d", blobs, trees, commits, refs)
	}

	// The branch now exists with the same bytes. Rebuild the server behavior
	// by wrapping: replace the client HTTP with one that serves the file.
	c.HTTP = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/contents/") && r.URL.Query().Get("ref") == branch {
			rec := httptest.NewRecorder()
			writeJSON(rec, http.StatusOK, map[string]string{
				"encoding": "base64",
				"content":  base64.StdEncoding.EncodeToString(content),
			})
			return rec.Result(), nil
		}
		return srv.Client().Transport.RoundTrip(r)
	})}
	url, err = c.OpenPullRequest(context.Background(), snap, content, "portal(api): allowlist", "body")
	if err != nil || url != "https://github.com/mctlhq/mctl-api/pull/42" {
		t.Fatalf("reuse: %q %v", url, err)
	}
	if blobs != 1 {
		t.Fatalf("reuse created another blob (%d)", blobs)
	}
}

func TestOpenPullRequestRefusesADifferentBranch(t *testing.T) {
	content := []byte("one")
	base := strings.Repeat("a", 40)
	branch := allowlistBranch(content, base)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte("other")),
		})
	}))
	defer srv.Close()
	c := &Client{Token: func() (string, error) { return "tok", nil }, BaseURL: srv.URL, HTTP: srv.Client()}
	_, err := c.OpenPullRequest(context.Background(), Snapshot{Commit: base, Tree: strings.Repeat("b", 40)}, content, "t", "b")
	if err == nil || !strings.Contains(err.Error(), branch) {
		t.Fatalf("err %v, want conflict on %s", err, branch)
	}
}

func TestOpenPullRequestUsesABranchCreatedByARace(t *testing.T) {
	content := []byte("{\n  \"portal\": \"mcp\"\n}\n")
	base := strings.Repeat("c", 40)
	branch := allowlistBranch(content, base)
	var reads int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/contents/"):
			reads++
			if reads == 1 {
				http.NotFound(w, r)
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{
				"encoding": "base64", "content": base64.StdEncoding.EncodeToString(content),
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/blobs"):
			writeJSON(w, http.StatusCreated, map[string]string{"sha": strings.Repeat("a", 40)})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/trees"):
			writeJSON(w, http.StatusCreated, map[string]string{"sha": strings.Repeat("b", 40)})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/commits"):
			writeJSON(w, http.StatusCreated, map[string]string{"sha": strings.Repeat("d", 40)})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/refs"):
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"message":"Reference already exists"}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pulls"):
			writeJSON(w, http.StatusCreated, map[string]string{"html_url": "https://github.com/mctlhq/mctl-api/pull/43"})
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := &Client{Token: func() (string, error) { return "tok", nil }, BaseURL: srv.URL, HTTP: srv.Client()}
	url, err := c.OpenPullRequest(context.Background(), Snapshot{Commit: base, Tree: strings.Repeat("e", 40)}, content, "portal(api): allowlist", "body")
	if err != nil || url != "https://github.com/mctlhq/mctl-api/pull/43" {
		t.Fatalf("race: %q %v (branch %s)", url, err, branch)
	}
}

func TestCurrentRepoOutsideTheTokenIsAPermissionError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/commits/main") {
			t.Errorf("path %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"Not Found"}`))
	}))
	defer srv.Close()
	c := &Client{Token: func() (string, error) { return "tok", nil }, BaseURL: srv.URL, HTTP: srv.Client()}
	_, err := c.Current(context.Background())
	if !errors.Is(err, ErrAppPermission) || !strings.Contains(err.Error(), "404") ||
		!strings.Contains(err.Error(), "contents:write") || !strings.Contains(err.Error(), "pull-requests:write") {
		t.Fatalf("current: %v", err)
	}
}

func TestOpenPullRequestNamesAMissingAppPermission(t *testing.T) {
	content := []byte("{\n}\n")
	base := strings.Repeat("a", 40)
	for _, status := range []int{http.StatusForbidden, http.StatusNotFound} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/contents/"):
				http.NotFound(w, r)
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/blobs"):
				writeJSON(w, http.StatusCreated, map[string]string{"sha": strings.Repeat("b", 40)})
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/trees"):
				writeJSON(w, http.StatusCreated, map[string]string{"sha": strings.Repeat("c", 40)})
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/commits"):
				writeJSON(w, http.StatusCreated, map[string]string{"sha": strings.Repeat("d", 40)})
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/git/refs"):
				writeJSON(w, http.StatusCreated, map[string]string{"ref": "refs/heads/x"})
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pulls"):
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"message":"Resource not accessible by integration"}`))
			default:
				t.Errorf("unexpected %s %s", r.Method, r.URL)
				http.NotFound(w, r)
			}
		}))
		c := &Client{Token: func() (string, error) { return "tok", nil }, BaseURL: srv.URL, HTTP: srv.Client()}
		_, err := c.OpenPullRequest(context.Background(), Snapshot{Commit: base, Tree: strings.Repeat("e", 40)}, content, "portal(api): allowlist", "body")
		srv.Close()
		if !errors.Is(err, ErrAppPermission) || !strings.Contains(err.Error(), "contents:write") || !strings.Contains(err.Error(), "pull-requests:write") {
			t.Fatalf("status %d: %v", status, err)
		}
	}
}

func TestVendoredReadsTheGitOpsFile(t *testing.T) {
	want := []byte("{}\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/mctl-gitops/contents/infrastructure/cloudflare/portal/allowlists/api.json") {
			t.Errorf("path %s", r.URL.Path)
		}
		if r.URL.Query().Get("ref") != "main" {
			t.Errorf("ref %q", r.URL.Query().Get("ref"))
		}
		writeJSON(w, http.StatusOK, map[string]string{"encoding": "base64", "content": base64.StdEncoding.EncodeToString(want)})
	}))
	defer srv.Close()
	c := &Client{Token: func() (string, error) { return "tok", nil }, BaseURL: srv.URL, HTTP: srv.Client()}
	got, err := c.Vendored(context.Background())
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("vendored %q %v", got, err)
	}
}

func TestCurrentReadsTheFileAtMain(t *testing.T) {
	commit := strings.Repeat("a", 40)
	tree := strings.Repeat("b", 40)
	file := []byte("{\n}\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/commits/main"):
			writeJSON(w, http.StatusOK, map[string]any{
				"sha":    commit,
				"commit": map[string]any{"tree": map[string]string{"sha": tree}},
			})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/contents/docs/portal-allowlist.json"):
			if r.URL.Query().Get("ref") != commit {
				t.Errorf("file ref %q, want the main commit", r.URL.Query().Get("ref"))
			}
			writeJSON(w, http.StatusOK, map[string]string{
				"encoding": "base64", "content": base64.StdEncoding.EncodeToString(file),
			})
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := &Client{Token: func() (string, error) { return "tok", nil }, BaseURL: srv.URL, HTTP: srv.Client()}
	got, err := c.Current(context.Background())
	if err != nil || got.Commit != commit || got.Tree != tree || !bytes.Equal(got.Content, file) {
		t.Fatalf("current %+v %v", got, err)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
