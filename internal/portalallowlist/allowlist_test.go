package portalallowlist

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestApplyEnablesAReadOnlyToolAndKeepsTheRest(t *testing.T) {
	raw, err := os.ReadFile("../../docs/portal-allowlist.json")
	if err != nil {
		t.Fatal(err)
	}
	readOnly := map[string]struct{}{"mctl_list_signup_requests": {}}
	next, diff, err := Apply(raw, Change{
		Enable: []string{"mctl_list_signup_requests"},
		Reason: "Lists the caller's own pending invitations and no other tenant's applicants; acceptable on the shared portal.",
	}, readOnly, map[string]struct{}{"mctl_deploy_service": {}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(diff.Enable, ",") != "mctl_list_signup_requests" || len(diff.Disable) != 0 {
		t.Fatalf("diff %+v", diff)
	}
	if !bytesContains(next, "\"name\": \"mctl_list_signup_requests\",\n      \"enabled\": true") {
		t.Fatal("mctl_list_signup_requests was not enabled")
	}
	canon, err := Canonical(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(canon, raw) {
		t.Fatal("the checked-in file is no longer canonical; Apply would reformat it")
	}
	// default_disabled and the tool count do not move.
	if !bytesContains(next, `"default_disabled": true`) {
		t.Fatal("default_disabled moved")
	}
	if strings.Count(string(next), `"name":`) != strings.Count(string(raw), `"name":`) {
		t.Fatal("tool set changed size")
	}
}

func TestApplyRejectsMutatingEnableAndVouchedDisable(t *testing.T) {
	raw := []byte(`{
  "$comment": "fixture comment that states the rule",
  "portal": "mcp",
  "server": "api",
  "default_disabled": true,
  "tools": [
    {"name": "mctl_whoami", "enabled": false, "reason": "Reads the caller's own identity and nothing about other tenants."},
    {"name": "mctl_deploy_service", "enabled": true, "reason": "Changes what runs in production for a team and a service."}
  ]
}
`)
	reason := "Reads the caller's own identity and nothing about other tenants on this surface."
	readOnly := map[string]struct{}{"mctl_whoami": {}}
	vouched := map[string]struct{}{"mctl_deploy_service": {}}
	if _, _, err := Apply(raw, Change{Enable: []string{"mctl_deploy_service"}, Reason: reason}, readOnly, vouched); !errors.Is(err, ErrMutatingEnable) {
		t.Fatalf("mutating enable: %v", err)
	}
	if _, _, err := Apply(raw, Change{Disable: []string{"mctl_deploy_service"}, Reason: reason}, readOnly, vouched); !errors.Is(err, ErrVouchedDisable) {
		t.Fatalf("vouched disable: %v", err)
	}
	flipped := []byte(strings.Replace(string(raw), `"default_disabled": true`, `"default_disabled": false`, 1))
	if _, _, err := Apply(flipped, Change{Enable: []string{"mctl_whoami"}, Reason: reason}, readOnly, vouched); !errors.Is(err, ErrInvalid) {
		t.Fatalf("default_disabled false: %v", err)
	}
}

func bytesContains(b []byte, s string) bool { return strings.Contains(string(b), s) }

func TestCanonicalMatchesCheckedInAllowlist(t *testing.T) {
	raw, err := os.ReadFile("../../docs/portal-allowlist.json")
	if err != nil {
		t.Fatal(err)
	}
	got, err := Canonical(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, raw) {
		// Show a short window around the first difference so the encoder can
		// be fixed without dumping the whole file.
		n := 0
		for n < len(got) && n < len(raw) && got[n] == raw[n] {
			n++
		}
		start := n - 80
		if start < 0 {
			start = 0
		}
		end := n + 80
		t.Fatalf("canonical encoding differs at byte %d (file %d, encoded %d)\n file: %q\n enc:  %q",
			n, len(raw), len(got), snippet(raw, start, end), snippet(got, start, end))
	}
}

func snippet(b []byte, start, end int) string {
	if start < 0 {
		start = 0
	}
	if end > len(b) {
		end = len(b)
	}
	return strings.ReplaceAll(string(b[start:end]), "\n", "\\n")
}
