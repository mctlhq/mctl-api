// Package portalallowlist edits docs/portal-allowlist.json.
//
// The file is the source of truth for which tools the Cloudflare MCP portal
// exposes (internal/mcp/portal_allowlist_test.go). This package applies one
// enable/disable change to a copy of it. It does not talk to GitHub or
// Cloudflare. default_disabled stays true, the tool set is not added to or
// removed from, and a tool that is not read-only cannot be enabled here:
// that still takes a reviewed Go change naming it in mutatingOnPortal.
package portalallowlist

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

const (
	// Portal and Server are the only document this flow will edit.
	Portal = "mcp"
	Server = "api"

	// SourcePath is the file in mctlhq/mctl-api.
	SourcePath = "docs/portal-allowlist.json"
	// VendoredPath is the byte-identical copy mctl-gitops applies from.
	VendoredPath = "infrastructure/cloudflare/portal/allowlists/api.json"

	SourceRepository = "mctlhq/mctl-api"
	GitOpsRepository = "mctlhq/mctl-gitops"

	// MinReasonLen is the floor internal/mcp/portal_allowlist_test.go holds
	// every entry's tool-specific reason to. A change that wrote less would
	// open a pull request the build refuses.
	MinReasonLen = 40

	// MaxChangedTools bounds one grant. The names ride in the approval row.
	MaxChangedTools = 24
	// MaxReasonLen bounds the reason the same way.
	MaxReasonLen = 400
)

// provenanceSentence is the shared owner-decision sentence. It does not
// count toward MinReasonLen. Kept identical to the guard in
// internal/mcp/portal_allowlist_test.go; that test calls SpecificReason.
var provenanceSentence = regexp.MustCompile(
	`Enabled on the (?:shared )?portal by owner decision \d{4}-\d{2}-\d{2}(?: \(mctlhq/\.github#\d+\))?(?::[^.]*user-blind[^.]*\.?)?`)

var (
	// ErrUnchanged: the request names no tool whose enabled flag would move.
	ErrUnchanged = errors.New("the allowlist already has this enabled state")
	// ErrMutatingEnable: enabling a tool that is not read-only.
	ErrMutatingEnable = errors.New("enabling a mutating tool needs a normal pull request with a mutatingOnPortal entry")
	// ErrVouchedDisable: disabling a tool named in mutatingOnPortal.
	ErrVouchedDisable = errors.New("disabling a tool named in mutatingOnPortal needs a normal pull request that drops that entry")
	// ErrInvalid: the document or the requested change is not acceptable.
	ErrInvalid = errors.New("allowlist change is not acceptable")
)

// SpecificReason is what is left of a reason after removing the shared
// provenance sentence: the part that says what this tool exposes or changes.
func SpecificReason(reason string) string {
	return strings.TrimSpace(provenanceSentence.ReplaceAllString(reason, ""))
}

// Tool is one allowlist entry.
type Tool struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Reason  string `json:"reason"`
}

// File is docs/portal-allowlist.json.
type File struct {
	Comment         string `json:"$comment"`
	Portal          string `json:"portal"`
	Server          string `json:"server"`
	DefaultDisabled bool   `json:"default_disabled"`
	Tools           []Tool `json:"tools"`
}

// Change is the requested edit. Enable and Disable are exact tool names.
// Reason replaces the reason of every tool whose enabled flag moves.
type Change struct {
	Enable  []string
	Disable []string
	Reason  string
}

// Diff is what the edit did, in sorted order. It is the list the approval
// page shows and the grant binds.
type Diff struct {
	Enable  []string
	Disable []string
	Reason  string
}

// Snapshot is docs/portal-allowlist.json as read from one commit.
type Snapshot struct {
	Content []byte
	Commit  string
	Tree    string
}

// ContentSHA256 is the hex sha256 of the exact bytes a pull request would
// commit and that gitops must carry before cloudflare-apply is dispatched.
func ContentSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type toolIn struct {
	Name    string `json:"name"`
	Enabled *bool  `json:"enabled"`
	Reason  string `json:"reason"`
}

type fileIn struct {
	Comment         string   `json:"$comment"`
	Portal          string   `json:"portal"`
	Server          string   `json:"server"`
	DefaultDisabled *bool    `json:"default_disabled"`
	Tools           []toolIn `json:"tools"`
}

// Apply edits current and returns the bytes to commit plus the diff.
//
// readOnly is the set of tools recorded read-only. vouched is the set named
// in mutatingOnPortal. Enabling a name outside readOnly is refused. Disabling
// a vouched name is refused too: the build fails while that entry still
// describes an enabled tool, and dropping it is a reviewed Go change this
// flow does not make.
func Apply(current []byte, change Change, readOnly, vouched map[string]struct{}) ([]byte, Diff, error) {
	dec := json.NewDecoder(bytes.NewReader(current))
	dec.DisallowUnknownFields()
	var in fileIn
	if err := dec.Decode(&in); err != nil || dec.More() {
		return nil, Diff{}, fmt.Errorf("%w: the allowlist is not the expected document", ErrInvalid)
	}
	if in.Portal != Portal || in.Server != Server {
		return nil, Diff{}, fmt.Errorf("%w: the allowlist is for %s/%s, not %s/%s", ErrInvalid, in.Portal, in.Server, Portal, Server)
	}
	if in.DefaultDisabled == nil || !*in.DefaultDisabled {
		return nil, Diff{}, fmt.Errorf("%w: default_disabled must stay true", ErrInvalid)
	}
	if strings.TrimSpace(in.Comment) == "" {
		return nil, Diff{}, fmt.Errorf("%w: the allowlist comment is empty", ErrInvalid)
	}

	enable, err := names(change.Enable)
	if err != nil {
		return nil, Diff{}, err
	}
	disable, err := names(change.Disable)
	if err != nil {
		return nil, Diff{}, err
	}
	if len(enable)+len(disable) == 0 {
		return nil, Diff{}, fmt.Errorf("%w: name at least one tool to enable or disable", ErrInvalid)
	}
	if len(enable)+len(disable) > MaxChangedTools {
		return nil, Diff{}, fmt.Errorf("%w: at most %d tools in one change", ErrInvalid, MaxChangedTools)
	}
	for _, n := range enable {
		if slices.Contains(disable, n) {
			return nil, Diff{}, fmt.Errorf("%w: %s is both enabled and disabled", ErrInvalid, n)
		}
	}
	reason := strings.TrimSpace(change.Reason)
	if strings.ContainsAny(reason, "\r\n") || len(reason) > MaxReasonLen || len(SpecificReason(reason)) < MinReasonLen {
		return nil, Diff{}, fmt.Errorf("%w: the reason must be %d-%d characters of tool-specific text on one line", ErrInvalid, MinReasonLen, MaxReasonLen)
	}

	byName := make(map[string]int, len(in.Tools))
	out := File{Comment: in.Comment, Portal: in.Portal, Server: in.Server, DefaultDisabled: true, Tools: make([]Tool, len(in.Tools))}
	for i, t := range in.Tools {
		if t.Name == "" || t.Enabled == nil || strings.TrimSpace(t.Reason) == "" {
			return nil, Diff{}, fmt.Errorf("%w: entry %d is missing a name, enabled flag or reason", ErrInvalid, i)
		}
		if _, dup := byName[t.Name]; dup {
			return nil, Diff{}, fmt.Errorf("%w: %s is listed twice", ErrInvalid, t.Name)
		}
		byName[t.Name] = i
		out.Tools[i] = Tool{Name: t.Name, Enabled: *t.Enabled, Reason: t.Reason}
	}

	var turnedOn, turnedOff []string
	for _, n := range enable {
		i, ok := byName[n]
		if !ok {
			return nil, Diff{}, fmt.Errorf("%w: %s is not in the allowlist", ErrInvalid, n)
		}
		if _, ok := readOnly[n]; !ok {
			return nil, Diff{}, fmt.Errorf("%w: %s", ErrMutatingEnable, n)
		}
		if out.Tools[i].Enabled {
			return nil, Diff{}, fmt.Errorf("%w: %s is already enabled", ErrUnchanged, n)
		}
		out.Tools[i].Enabled = true
		out.Tools[i].Reason = reason
		turnedOn = append(turnedOn, n)
	}
	for _, n := range disable {
		i, ok := byName[n]
		if !ok {
			return nil, Diff{}, fmt.Errorf("%w: %s is not in the allowlist", ErrInvalid, n)
		}
		if _, ok := vouched[n]; ok {
			return nil, Diff{}, fmt.Errorf("%w: %s", ErrVouchedDisable, n)
		}
		if !out.Tools[i].Enabled {
			return nil, Diff{}, fmt.Errorf("%w: %s is already disabled", ErrUnchanged, n)
		}
		out.Tools[i].Enabled = false
		out.Tools[i].Reason = reason
		turnedOff = append(turnedOff, n)
	}
	if !out.DefaultDisabled {
		return nil, Diff{}, fmt.Errorf("%w: default_disabled must stay true", ErrInvalid)
	}
	raw, err := encode(out)
	if err != nil {
		return nil, Diff{}, err
	}
	return raw, Diff{Enable: turnedOn, Disable: turnedOff, Reason: reason}, nil
}

func names(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]string, len(in))
	copy(out, in)
	slices.Sort(out)
	for i, n := range out {
		if !toolNameRe.MatchString(n) {
			return nil, fmt.Errorf("%w: %q is not a tool name", ErrInvalid, n)
		}
		if i > 0 && out[i-1] == n {
			return nil, fmt.Errorf("%w: %s is named twice", ErrInvalid, n)
		}
	}
	return out, nil
}

var toolNameRe = regexp.MustCompile(`^mctl_[a-z0-9_]+$`)

// Canonical re-encodes a document this package accepts, changing nothing.
// A pull request opened by Apply is this encoding, so a file that is already
// canonical only diffs the tools whose enabled flag moved.
func Canonical(current []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(current))
	dec.DisallowUnknownFields()
	var in fileIn
	if err := dec.Decode(&in); err != nil || dec.More() {
		return nil, fmt.Errorf("%w: the allowlist is not the expected document", ErrInvalid)
	}
	if in.DefaultDisabled == nil || !*in.DefaultDisabled || in.Portal != Portal || in.Server != Server {
		return nil, fmt.Errorf("%w: the allowlist is not the portal api document", ErrInvalid)
	}
	out := File{Comment: in.Comment, Portal: in.Portal, Server: in.Server, DefaultDisabled: true, Tools: make([]Tool, len(in.Tools))}
	for i, t := range in.Tools {
		if t.Enabled == nil {
			return nil, fmt.Errorf("%w: %s has no enabled flag", ErrInvalid, t.Name)
		}
		out.Tools[i] = Tool{Name: t.Name, Enabled: *t.Enabled, Reason: t.Reason}
	}
	return encode(out)
}

func encode(f File) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(f); err != nil {
		return nil, fmt.Errorf("%w: encode allowlist: %v", ErrInvalid, err)
	}
	return buf.Bytes(), nil
}
