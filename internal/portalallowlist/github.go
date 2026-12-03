package portalallowlist

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/mctlhq/mctl-api/internal/ghtoken"
)

const (
	defaultGitHubAPI = "https://api.github.com"
	maxGitHubBody    = 2 << 20
)

var (
	// ErrGitUnavailable: GitHub could not be read or written. Nothing was
	// assumed about a pull request that might exist.
	ErrGitUnavailable = errors.New("github is unavailable")
	// ErrBranchConflict: the deterministic branch already exists and does not
	// carry this content. It is left as it is.
	ErrBranchConflict = errors.New("allowlist branch exists with different content")

	// errRefExists: creating the branch lost a race with another caller who
	// created it first. The caller reads the branch again instead of failing.
	errRefExists = errors.New("allowlist branch was created by someone else")

	// ErrAppPermission: GitHub answered 403 or 404 on mctl-api itself.
	// A repository outside the installation token's repository list is 404,
	// not 403. A missing branch is also 404 and is not this error: that
	// read is handled before any of these calls. Opening the allowlist
	// pull request needs contents:write and pull-requests:write on
	// mctlhq/mctl-api.
	ErrAppPermission = errors.New("github app is missing contents:write or pull-requests:write on mctlhq/mctl-api")
)

// Client reads and proposes docs/portal-allowlist.json, and reads the
// vendored copy on mctl-gitops main. It holds no Cloudflare credential.
type Client struct {
	Token   ghtoken.Source
	BaseURL string
	HTTP    *http.Client
}

func (c *Client) httpClient() *http.Client {
	if c != nil && c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 20 * time.Second}
}

func (c *Client) base() string {
	if c != nil && c.BaseURL != "" {
		return strings.TrimRight(c.BaseURL, "/")
	}
	return defaultGitHubAPI
}

func (c *Client) token() (string, error) {
	if c == nil || c.Token == nil {
		return "", fmt.Errorf("%w: no GitHub credential", ErrGitUnavailable)
	}
	tok, err := c.Token()
	if err != nil || tok == "" {
		return "", fmt.Errorf("%w: the GitHub credential could not be read", ErrGitUnavailable)
	}
	return tok, nil
}

func (c *Client) do(ctx context.Context, method, path string, payload any) (int, []byte, error) {
	tok, err := c.token()
	if err != nil {
		return 0, nil, err
	}
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base()+path, body)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %v", ErrGitUnavailable, err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %v", ErrGitUnavailable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxGitHubBody+1))
	if err != nil || len(raw) > maxGitHubBody {
		return resp.StatusCode, nil, fmt.Errorf("%w: response unreadable", ErrGitUnavailable)
	}
	return resp.StatusCode, raw, nil
}

// Current reads docs/portal-allowlist.json at the current main commit.
func (c *Client) Current(ctx context.Context) (Snapshot, error) {
	status, raw, err := c.do(ctx, http.MethodGet, "/repos/"+SourceRepository+"/commits/main", nil)
	if err != nil {
		return Snapshot{}, err
	}
	if err := appPermission(status, "reading "+SourceRepository+" main", raw); err != nil {
		return Snapshot{}, err
	}
	if status != http.StatusOK {
		return Snapshot{}, fmt.Errorf("%w: reading main: %s", ErrGitUnavailable, trim(raw))
	}
	var head struct {
		SHA    string `json:"sha"`
		Commit struct {
			Tree struct {
				SHA string `json:"sha"`
			} `json:"tree"`
		} `json:"commit"`
	}
	if err := json.Unmarshal(raw, &head); err != nil || !shaRe.MatchString(head.SHA) || !shaRe.MatchString(head.Commit.Tree.SHA) {
		return Snapshot{}, fmt.Errorf("%w: main did not name a commit and a tree", ErrGitUnavailable)
	}
	content, err := c.fileAt(ctx, SourceRepository, SourcePath, head.SHA)
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{Content: content, Commit: head.SHA, Tree: head.Commit.Tree.SHA}, nil
}

// Vendored reads the copy on mctl-gitops main. A missing file is an error,
// not an empty allowlist: dispatch must not treat "unreadable" as "matches".
func (c *Client) Vendored(ctx context.Context) ([]byte, error) {
	return c.fileAt(ctx, GitOpsRepository, VendoredPath, "main")
}

func (c *Client) fileAt(ctx context.Context, repo, path, ref string) ([]byte, error) {
	if strings.Contains(path, "..") || strings.HasPrefix(path, "/") {
		return nil, fmt.Errorf("%w: path %q", ErrGitUnavailable, path)
	}
	u := "/repos/" + repo + "/contents/" + path + "?ref=" + url.QueryEscape(ref)
	status, raw, err := c.do(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("%w: reading %s@%s: %s", ErrGitUnavailable, path, ref, trim(raw))
	}
	var body struct {
		Encoding string `json:"encoding"`
		Content  string `json:"content"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || body.Encoding != "base64" || body.Content == "" {
		return nil, fmt.Errorf("%w: %s was not returned inline", ErrGitUnavailable, path)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(body.Content, "\n", ""))
	if err != nil {
		return nil, fmt.Errorf("%w: %s content is not base64", ErrGitUnavailable, path)
	}
	return decoded, nil
}

// allowlistBranch names the head branch. The content hash alone is not
// enough: a merged pull request can leave portal-allowlist/<hash> behind,
// and proposing the same bytes from a later main would then 422 with no
// open pull request. The base commit makes that a different branch.
func allowlistBranch(content []byte, base string) string {
	return "portal-allowlist/" + ContentSHA256(content)[:12] + "-" + base[:7]
}

// OpenPullRequest commits content on portal-allowlist/<hash>-<base> and
// opens the pull request, or returns the open one when that branch already
// carries these exact bytes. A branch with different bytes is refused.
func (c *Client) OpenPullRequest(ctx context.Context, snap Snapshot, content []byte, title, body string) (string, error) {
	if !shaRe.MatchString(snap.Commit) || !shaRe.MatchString(snap.Tree) {
		return "", fmt.Errorf("%w: the base commit is not a full SHA", ErrGitUnavailable)
	}
	if strings.Contains(title, "\n") || strings.Contains(body, "\r") || title == "" {
		return "", fmt.Errorf("%w: the pull request title or body is not acceptable", ErrGitUnavailable)
	}
	branch := allowlistBranch(content, snap.Commit)
	existing, status, err := c.branchFile(ctx, branch)
	if err != nil {
		return "", err
	}
	switch status {
	case http.StatusOK:
		if !bytes.Equal(existing, content) {
			return "", fmt.Errorf("%w: %s", ErrBranchConflict, branch)
		}
		return c.pull(ctx, branch, title, body)
	case http.StatusNotFound:
		if err := c.commit(ctx, snap, branch, content, title); err != nil {
			if !errors.Is(err, errRefExists) {
				return "", err
			}
			// Another caller created the branch between the read and the
			// create. Use it when it carries these bytes; otherwise stop.
			existing, status, rerr := c.branchFile(ctx, branch)
			if rerr != nil {
				return "", rerr
			}
			if status != http.StatusOK || !bytes.Equal(existing, content) {
				return "", fmt.Errorf("%w: %s", ErrBranchConflict, branch)
			}
		}
		return c.pull(ctx, branch, title, body)
	default:
		return "", fmt.Errorf("%w: reading %s answered %d", ErrGitUnavailable, branch, status)
	}
}

func (c *Client) branchFile(ctx context.Context, branch string) ([]byte, int, error) {
	u := "/repos/" + SourceRepository + "/contents/" + SourcePath + "?ref=" + url.QueryEscape(branch)
	status, raw, err := c.do(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, 0, err
	}
	if status == http.StatusNotFound {
		return nil, http.StatusNotFound, nil
	}
	if status != http.StatusOK {
		return nil, status, nil
	}
	var body struct {
		Encoding string `json:"encoding"`
		Content  string `json:"content"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || body.Encoding != "base64" {
		return nil, 0, fmt.Errorf("%w: branch file unreadable", ErrGitUnavailable)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(body.Content, "\n", ""))
	if err != nil {
		return nil, 0, fmt.Errorf("%w: branch file is not base64", ErrGitUnavailable)
	}
	return decoded, http.StatusOK, nil
}

func (c *Client) commit(ctx context.Context, snap Snapshot, branch string, content []byte, message string) error {
	status, raw, err := c.do(ctx, http.MethodPost, "/repos/"+SourceRepository+"/git/blobs", map[string]string{
		"content": string(content), "encoding": "utf-8",
	})
	if err != nil {
		return err
	}
	if err := appPermission(status, "creating a blob on "+SourceRepository, raw); err != nil {
		return err
	}
	if status != http.StatusCreated {
		return fmt.Errorf("%w: creating the blob: %s", ErrGitUnavailable, trim(raw))
	}
	var blob struct {
		SHA string `json:"sha"`
	}
	if err := json.Unmarshal(raw, &blob); err != nil || !shaRe.MatchString(blob.SHA) {
		return fmt.Errorf("%w: the blob sha was not returned", ErrGitUnavailable)
	}
	status, raw, err = c.do(ctx, http.MethodPost, "/repos/"+SourceRepository+"/git/trees", map[string]any{
		"base_tree": snap.Tree,
		"tree": []map[string]string{{
			"path": SourcePath, "mode": "100644", "type": "blob", "sha": blob.SHA,
		}},
	})
	if err != nil {
		return err
	}
	if err := appPermission(status, "creating a tree on "+SourceRepository, raw); err != nil {
		return err
	}
	if status != http.StatusCreated {
		return fmt.Errorf("%w: creating the tree: %s", ErrGitUnavailable, trim(raw))
	}
	var tree struct {
		SHA string `json:"sha"`
	}
	if err := json.Unmarshal(raw, &tree); err != nil || !shaRe.MatchString(tree.SHA) {
		return fmt.Errorf("%w: the tree sha was not returned", ErrGitUnavailable)
	}
	status, raw, err = c.do(ctx, http.MethodPost, "/repos/"+SourceRepository+"/git/commits", map[string]any{
		"message": message, "tree": tree.SHA, "parents": []string{snap.Commit},
	})
	if err != nil {
		return err
	}
	if err := appPermission(status, "creating a commit on "+SourceRepository, raw); err != nil {
		return err
	}
	if status != http.StatusCreated {
		return fmt.Errorf("%w: creating the commit: %s", ErrGitUnavailable, trim(raw))
	}
	var commit struct {
		SHA string `json:"sha"`
	}
	if err := json.Unmarshal(raw, &commit); err != nil || !shaRe.MatchString(commit.SHA) {
		return fmt.Errorf("%w: the commit sha was not returned", ErrGitUnavailable)
	}
	status, raw, err = c.do(ctx, http.MethodPost, "/repos/"+SourceRepository+"/git/refs", map[string]string{
		"ref": "refs/heads/" + branch, "sha": commit.SHA,
	})
	if err != nil {
		return err
	}
	if status == http.StatusUnprocessableEntity {
		return fmt.Errorf("%w: %s", errRefExists, branch)
	}
	if err := appPermission(status, "creating "+branch, raw); err != nil {
		return err
	}
	if status != http.StatusCreated {
		return fmt.Errorf("%w: creating %s: %s", ErrGitUnavailable, branch, trim(raw))
	}
	return nil
}

func (c *Client) pull(ctx context.Context, branch, title, body string) (string, error) {
	status, raw, err := c.do(ctx, http.MethodPost, "/repos/"+SourceRepository+"/pulls", map[string]string{
		"title": title, "head": branch, "base": "main", "body": body,
	})
	if err != nil {
		return "", err
	}
	if status == http.StatusCreated || status == http.StatusOK {
		return pullURL(raw)
	}
	// A pull request for this head may already be open. Look it up instead
	// of guessing from a list of unrelated ones: the head filter is the branch.
	if status == http.StatusUnprocessableEntity {
		return c.existingPull(ctx, branch)
	}
	if err := appPermission(status, "creating the pull request on "+SourceRepository, raw); err != nil {
		return "", err
	}
	return "", fmt.Errorf("%w: opening the pull request: %s", ErrGitUnavailable, trim(raw))
}

func (c *Client) existingPull(ctx context.Context, branch string) (string, error) {
	q := url.Values{"head": {strings.Split(SourceRepository, "/")[0] + ":" + branch}, "state": {"open"}}
	status, raw, err := c.do(ctx, http.MethodGet, "/repos/"+SourceRepository+"/pulls?"+q.Encode(), nil)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("%w: listing pull requests: %s", ErrGitUnavailable, trim(raw))
	}
	var pulls []struct {
		HTMLURL string `json:"html_url"`
		Head    struct {
			Ref string `json:"ref"`
		} `json:"head"`
	}
	if err := json.Unmarshal(raw, &pulls); err != nil {
		return "", fmt.Errorf("%w: pull list unreadable", ErrGitUnavailable)
	}
	var found string
	for _, p := range pulls {
		if p.Head.Ref != branch {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("%w: more than one open pull request for %s", ErrGitUnavailable, branch)
		}
		found = p.HTMLURL
	}
	if !pullURLRe.MatchString(found) {
		return "", fmt.Errorf("%w: no open pull request for %s", ErrGitUnavailable, branch)
	}
	return found, nil
}

func pullURL(raw []byte) (string, error) {
	var body struct {
		HTMLURL string `json:"html_url"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || !pullURLRe.MatchString(body.HTMLURL) {
		return "", fmt.Errorf("%w: the pull request URL was not returned", ErrGitUnavailable)
	}
	return body.HTMLURL, nil
}

var (
	shaRe     = regexp.MustCompile(`^[0-9a-f]{40}$`)
	pullURLRe = regexp.MustCompile(`^https://github\.com/mctlhq/mctl-api/pull/[1-9][0-9]*$`)
)

// appPermission reports a 403 or 404 against mctl-api as a missing App
// grant. StatusCreated and StatusOK are not errors. A 404 here is how
// GitHub hides a repository outside the token's repository list.
func appPermission(status int, what string, raw []byte) error {
	if status != http.StatusForbidden && status != http.StatusNotFound {
		return nil
	}
	return fmt.Errorf("%w: github answered %d %s. A repository outside this token's repository list is 404, not 403. Opening the allowlist pull request needs contents:write and pull-requests:write on %s: %s",
		ErrAppPermission, status, what, SourceRepository, trim(raw))
}

func trim(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}
