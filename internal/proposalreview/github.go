package proposalreview

import (
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- Git object identifier framing.
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mctlhq/mctl-api/internal/ghtoken"
	"go.yaml.in/yaml/v3"
)

const (
	gitHubAPI        = "https://api.github.com"
	gitOpsRepo       = "/repos/mctlhq/mctl-gitops"
	maxGitHubBody    = 1 << 20
	maxEvidenceBytes = 256 << 10
	directoryLimit   = 1000
	statusFile       = ".status.yaml"
)

var (
	fullSHA             = regexp.MustCompile(`^[a-f0-9]{40}$`)
	pathName            = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	digestFiles         = [...]string{"requirements.md", "design.md", "tasks.md", "proposed-content.md"}
	errAnonymousBudget  = errors.New("proposal review anonymous GitHub budget exhausted")
	errEvidenceTooLarge = errors.New("review evidence exceeds 256 KiB")
	githubHTTP          = &http.Client{
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{ForceAttemptHTTP2: true},
	}
)

type GitHub struct {
	client           *http.Client
	token            ghtoken.Source
	reserveAnonymous func(context.Context) error
}

func NewGitHub(token ghtoken.Source) GitHub { return GitHub{client: githubHTTP, token: token} }
func validService(name string) bool         { return name == ".github" || pathName.MatchString(name) }

type directoryEntry struct {
	Name string `json:"name"`
	Type string `json:"type"`
	SHA  string `json:"sha"`
	Size *int   `json:"size"`
}

func (g GitHub) get(ctx context.Context, path string, dst any) error {
	_, err := g.read(ctx, path, dst, false)
	return err
}

var errIssueUnavailable = errors.New("issue is not publicly readable")

func (g GitHub) read(ctx context.Context, path string, dst any, paginated bool) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, gitHubAPI+path, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	// Credentialed reads are restricted to proposal objects in mctl-gitops.
	// This also keeps issues from the mctl-gitops repository anonymous.
	if strings.HasPrefix(path, gitOpsRepo+"/contents/") || strings.HasPrefix(path, gitOpsRepo+"/git/blobs/") {
		token, err := ghtoken.Resolve(g.token)
		if err != nil {
			return false, err
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
	}
	if g.reserveAnonymous != nil && req.Header.Get("Authorization") == "" {
		if err := g.reserveAnonymous(ctx); err != nil {
			return false, err
		}
	}
	res, err := g.client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		if res.StatusCode == http.StatusNotFound || res.StatusCode == http.StatusGone || res.StatusCode/100 == 3 {
			return false, errIssueUnavailable
		}
		return false, fmt.Errorf("GitHub returned HTTP %d", res.StatusCode)
	}
	if res.Header.Get("Content-Range") != "" {
		return false, errors.New("partial GitHub response")
	}
	link := strings.Join(res.Header.Values("Link"), ",")
	next := false
	if link != "" {
		if !paginated {
			return false, errors.New("unexpected GitHub pagination")
		}
		for _, entry := range strings.Split(link, ",") {
			address, rel, ok := strings.Cut(strings.TrimSpace(entry), "; ")
			if !ok || !strings.HasPrefix(address, "<") || !strings.HasSuffix(address, ">") {
				return false, errors.New("invalid GitHub pagination")
			}
			switch rel {
			case `rel="next"`:
				next = true
			case `rel="first"`, `rel="last"`, `rel="prev"`:
			default:
				return false, errors.New("invalid GitHub pagination relation")
			}
		}
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxGitHubBody+1))
	if err != nil || len(raw) > maxGitHubBody || !utf8.Valid(raw) || json.Unmarshal(raw, dst) != nil {
		return false, errors.New("unreadable GitHub response")
	}
	return next, nil
}

func (g GitHub) proposal(ctx context.Context, target string, commit string) (map[string][]byte, error) {
	service, slug, ok := strings.Cut(target, "/")
	if !ok || !validService(service) || !pathName.MatchString(slug) || !fullSHA.MatchString(commit) {
		return nil, errors.New("invalid proposal binding")
	}
	path := "/contents/platform-gitops/agents-state/" + service + "/proposals/" + slug
	var entries []directoryEntry
	if err := g.get(ctx, gitOpsRepo+path+"?ref="+url.QueryEscape(commit), &entries); err != nil {
		return nil, fmt.Errorf("list proposal at %s: %w", commit, err)
	}
	if len(entries) == 0 || len(entries) >= directoryLimit {
		return nil, errors.New("missing or incomplete proposal directory listing")
	}
	listed := make(map[string]directoryEntry, len(entries))
	for _, entry := range entries {
		if entry.Name == "" || entry.Type == "" || !fullSHA.MatchString(entry.SHA) || listed[entry.Name].Name != "" {
			return nil, errors.New("invalid proposal directory listing")
		}
		listed[entry.Name] = entry
	}
	files := make(map[string][]byte)
	remaining := maxEvidenceBytes
	for _, name := range append([]string{statusFile}, digestFiles[:]...) {
		entry, exists := listed[name]
		if !exists {
			continue
		}
		if entry.Type != "file" || entry.Size == nil || *entry.Size < 0 {
			return nil, fmt.Errorf("invalid proposal file %s", name)
		}
		if *entry.Size > remaining {
			return nil, errEvidenceTooLarge
		}
		data, err := g.blob(ctx, entry)
		if err != nil {
			return nil, fmt.Errorf("read proposal file %s: %w", name, err)
		}
		files[name] = data
		remaining -= len(data)
	}
	return files, nil
}

func (g GitHub) blob(ctx context.Context, entry directoryEntry) ([]byte, error) {
	var blob struct {
		Encoding string
		Content  *string
	}
	if err := g.get(ctx, gitOpsRepo+"/git/blobs/"+entry.SHA, &blob); err != nil {
		return nil, err
	}
	if blob.Encoding != "base64" || blob.Content == nil {
		return nil, errors.New("missing GitHub blob content")
	}
	data, err := base64.StdEncoding.DecodeString(*blob.Content)
	if err != nil || len(data) != *entry.Size {
		return nil, errors.New("incomplete or invalid GitHub blob")
	}
	// GitHub's 40-hex object IDs use Git's SHA-1 blob framing.
	hash := sha1.New() // #nosec G401 -- Git object identifier framing.
	_, _ = fmt.Fprintf(hash, "blob %d\x00", len(data))
	hash.Write(data)
	if !strings.EqualFold(fmt.Sprintf("%x", hash.Sum(nil)), entry.SHA) {
		return nil, errors.New("GitHub blob does not match the pinned directory")
	}
	return data, nil
}

func contentDigest(files map[string][]byte) string {
	hash := sha256.New()
	for _, name := range digestFiles {
		if data, present := files[name]; present {
			_, _ = fmt.Fprintf(hash, "%s\n%d\n", name, len(data))
			hash.Write(data)
		} else {
			_, _ = fmt.Fprintf(hash, "%s\n-\n", name)
		}
	}
	return fmt.Sprintf("sha256:%x", hash.Sum(nil))
}

func sourceIssue(status []byte) (string, error) {
	var meta struct {
		Source struct {
			Type  string
			Repo  string
			Issue int
		}
	}
	decoder := yaml.NewDecoder(bytes.NewReader(status))
	if err := decoder.Decode(&meta); err != nil {
		return "", errors.New("missing or invalid proposal source in .status.yaml")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return "", errors.New("invalid multi-document .status.yaml")
	}
	org, repo, ok := strings.Cut(meta.Source.Repo, "/")
	if meta.Source.Type != "github_issue" || !ok || !strings.EqualFold(org, "mctlhq") || !validService(repo) || meta.Source.Issue <= 0 {
		return "", errors.New("proposal source must identify a GitHub issue in mctlhq")
	}
	return fmt.Sprintf("/repos/mctlhq/%s/issues/%d", repo, meta.Source.Issue), nil
}

type issueEvidence struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

type Issue struct {
	Evidence issueEvidence
	Author   int64
}

func (g GitHub) Issue(ctx context.Context, path string) (Issue, error) {
	var raw struct {
		Title       *string
		Body        *string
		PullRequest json.RawMessage `json:"pull_request"`
		User        *struct{ ID int64 }
	}
	if err := g.get(ctx, path, &raw); err != nil {
		return Issue{}, err
	}
	if raw.Title == nil || raw.Body == nil || raw.PullRequest != nil || raw.User == nil || raw.User.ID <= 0 {
		return Issue{}, errors.New("incomplete GitHub issue")
	}
	if len(*raw.Title)+len(*raw.Body) > maxEvidenceBytes {
		return Issue{}, errEvidenceTooLarge
	}
	issue := Issue{Evidence: issueEvidence{cleanText(*raw.Title), cleanText(strings.ReplaceAll(*raw.Body, "\r\n", "\n"), '\n')}, Author: raw.User.ID}
	return issue, nil
}

func (g GitHub) HasLabel(ctx context.Context, path, label string) (bool, error) {
	found := false
	for page := 1; page <= 100; page++ {
		var labels []struct{ Name string }
		next, err := g.read(ctx, path+"/labels?per_page=100&page="+strconv.Itoa(page), &labels, true)
		if err != nil {
			return false, err
		}
		if labels == nil {
			return false, errors.New("invalid GitHub labels page")
		}
		for _, item := range labels {
			if item.Name == "" {
				return false, errors.New("invalid GitHub label")
			}
			found = found || strings.EqualFold(item.Name, label)
		}
		if !next {
			return found, nil
		}
	}
	return false, errors.New("GitHub labels pagination limit exceeded")
}

// Read every page before trusting the actor, even once a matching event is found.
func (g GitHub) LabelActor(ctx context.Context, path, label string) (int64, error) {
	var latestID int64
	var latestTime time.Time
	var actor int64
	for page := 1; page <= 100; page++ {
		var events []struct {
			ID        int64
			CreatedAt time.Time `json:"created_at"`
			Event     string
			Label     *struct{ Name string }
			Actor     *struct{ ID int64 }
		}
		next, err := g.read(ctx, path+"/events?per_page=100&page="+strconv.Itoa(page), &events, true)
		if err != nil {
			return 0, err
		}
		if events == nil {
			return 0, errors.New("invalid GitHub events page")
		}
		for _, event := range events {
			if event.Event != "labeled" && event.Event != "unlabeled" {
				continue
			}
			if event.Label == nil || event.Label.Name == "" {
				return 0, errors.New("unreadable GitHub label event")
			}
			if !strings.EqualFold(event.Label.Name, label) {
				continue
			}
			if event.ID <= 0 || event.CreatedAt.IsZero() || event.Actor == nil || event.Actor.ID <= 0 {
				return 0, errors.New("invalid GitHub label actor")
			}
			if event.CreatedAt.After(latestTime) || event.CreatedAt.Equal(latestTime) && event.ID > latestID {
				latestID, latestTime = event.ID, event.CreatedAt
				actor = 0
				if event.Event == "labeled" {
					actor = event.Actor.ID
				}
			} else if event.ID == latestID {
				return 0, errors.New("duplicate GitHub label event")
			}
		}
		if !next {
			return actor, nil
		}
	}
	return 0, errors.New("GitHub events pagination limit exceeded")
}

func encodeEvidence(files map[string][]byte, issue *issueEvidence) (string, string, error) {
	proposal := make(map[string]*string, len(digestFiles))
	for _, name := range digestFiles {
		proposal[name] = nil
		if data, present := files[name]; present {
			if !utf8.Valid(data) {
				return "", "", fmt.Errorf("proposal file %s is not valid UTF-8", name)
			}
			text := string(data)
			proposal[name] = &text
		}
	}
	issueJSON, err := json.Marshal(issue)
	if err != nil {
		return "", "", err
	}
	input, err := json.Marshal(struct {
		Files map[string]*string `json:"files"`
		Issue json.RawMessage    `json:"issue"`
	}{proposal, issueJSON})
	if err != nil {
		return "", "", err
	}
	if len(input)+len(files[statusFile]) > maxEvidenceBytes {
		return "", "", errEvidenceTooLarge
	}
	hash := fmt.Sprintf("sha256:%x", sha256.Sum256(issueJSON))
	return string(input), hash, nil
}

func cleanText(text string, preserve ...rune) string {
	return strings.Map(func(r rune) rune {
		if !slices.Contains(preserve, r) && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029') {
			return -1
		}
		return r
	}, text)
}
