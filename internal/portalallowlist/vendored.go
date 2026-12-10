package portalallowlist

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
)

const (
	// sourcesPath records which commit each vendored copy was read at.
	sourcesPath = "infrastructure/cloudflare/portal/allowlists/sources.json"
	// baselinePath is the non-widening reference a person edits when a
	// wider tool set is intended.
	baselinePath = "infrastructure/cloudflare/portal/allowlists/baseline.json"
)

var (
	// ErrProvenance: sources.json does not name an mctl-api commit for the
	// vendored copy, or cannot be read as the document it should be.
	ErrProvenance = errors.New("sources.json does not name the commit the vendored allowlist came from")
	// ErrBaseline: baseline.json does not accept the vendored copy, or
	// cannot be read as the document it should be.
	ErrBaseline = errors.New("baseline.json does not accept the vendored allowlist")
)

// Vendored is the portal allowlist state of mctl-gitops at one commit. All
// three files are read at Commit, so a push between two reads cannot pair
// one commit's allowlist with another's baseline.
type Vendored struct {
	Commit   string
	Content  []byte
	Sources  []byte
	Baseline []byte
}

// Vendored reads the copy on mctl-gitops main. A missing file is an error,
// not an empty allowlist: dispatch must not treat "unreadable" as "matches".
func (c *Client) Vendored(ctx context.Context) (Vendored, error) {
	status, raw, err := c.do(ctx, http.MethodGet, "/repos/"+GitOpsRepository+"/commits/main", nil)
	if err != nil {
		return Vendored{}, err
	}
	if status != http.StatusOK {
		return Vendored{}, fmt.Errorf("%w: reading %s main: %s", ErrGitUnavailable, GitOpsRepository, trim(raw))
	}
	var head struct {
		SHA string `json:"sha"`
	}
	if err := json.Unmarshal(raw, &head); err != nil || !shaRe.MatchString(head.SHA) {
		return Vendored{}, fmt.Errorf("%w: %s main did not name a commit", ErrGitUnavailable, GitOpsRepository)
	}
	v := Vendored{Commit: head.SHA}
	for _, f := range []struct {
		path string
		into *[]byte
	}{{VendoredPath, &v.Content}, {sourcesPath, &v.Sources}, {baselinePath, &v.Baseline}} {
		if *f.into, err = c.fileAt(ctx, GitOpsRepository, f.path, head.SHA); err != nil {
			return Vendored{}, err
		}
	}
	return v, nil
}

// SourceAt reads docs/portal-allowlist.json at one mctl-api commit.
func (c *Client) SourceAt(ctx context.Context, commit string) ([]byte, error) {
	if !shaRe.MatchString(commit) {
		return nil, fmt.Errorf("%w: the source commit is not a full SHA", ErrGitUnavailable)
	}
	return c.fileAt(ctx, SourceRepository, SourcePath, commit)
}

// ProducingCommit is the mctl-api commit sources.json records for server
// api. The caller still has to read the file there and compare the bytes.
func (v Vendored) ProducingCommit() (string, error) {
	var doc struct {
		Servers map[string]struct {
			Repo string `json:"repo"`
			Path string `json:"path"`
			Ref  string `json:"ref"`
			SHA  string `json:"sha"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(v.Sources, &doc); err != nil {
		return "", fmt.Errorf("%w: it is not the expected document", ErrProvenance)
	}
	src, ok := doc.Servers[Server]
	if !ok {
		return "", fmt.Errorf("%w: it has no entry for server %s", ErrProvenance, Server)
	}
	if src.Repo != SourceRepository || src.Path != SourcePath || src.Ref != "main" || !shaRe.MatchString(src.SHA) {
		return "", fmt.Errorf("%w: the entry for server %s is not a commit of %s main at %s", ErrProvenance, Server, SourceRepository, SourcePath)
	}
	return src.SHA, nil
}

// CheckBaseline refuses a vendored copy that enables a tool baseline.json
// does not name. It is the tool half of check_baseline in mctl-gitops
// scripts/validate-portal-allowlists.py for server api: every enabled tool
// is in enabled_tools, enabled_tools has no duplicate, and its length is
// tools_enabled. tools_total is not a gate there and is not one here.
func (v Vendored) CheckBaseline() error {
	var doc struct {
		Servers map[string]struct {
			ToolsEnabled *int     `json:"tools_enabled"`
			EnabledTools []string `json:"enabled_tools"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(v.Baseline, &doc); err != nil {
		return fmt.Errorf("%w: it is not the expected document", ErrBaseline)
	}
	base, ok := doc.Servers[Server]
	if !ok || base.ToolsEnabled == nil || base.EnabledTools == nil {
		return fmt.Errorf("%w: it has no complete entry for server %s", ErrBaseline, Server)
	}
	allowed := make(map[string]struct{}, len(base.EnabledTools))
	for _, n := range base.EnabledTools {
		allowed[n] = struct{}{}
	}
	if len(allowed) != len(base.EnabledTools) || len(allowed) != *base.ToolsEnabled {
		return fmt.Errorf("%w: enabled_tools and tools_enabled do not agree for server %s", ErrBaseline, Server)
	}
	var file fileIn
	if err := json.Unmarshal(v.Content, &file); err != nil || len(file.Tools) == 0 {
		return fmt.Errorf("%w: the vendored allowlist is not the expected document", ErrBaseline)
	}
	var unlisted []string
	for _, t := range file.Tools {
		if t.Enabled == nil {
			return fmt.Errorf("%w: %s has no enabled flag", ErrBaseline, t.Name)
		}
		if _, ok := allowed[t.Name]; *t.Enabled && !ok {
			unlisted = append(unlisted, t.Name)
		}
	}
	if len(unlisted) > 0 {
		slices.Sort(unlisted)
		return fmt.Errorf("%w: enabled_tools does not name %v", ErrBaseline, unlisted)
	}
	return nil
}
