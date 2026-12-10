package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mctlhq/mctl-api/internal/portalallowlist"
)

// The grants are dark by default, and enabling them never falls back to the
// token that clones mctl-gitops and starts workflows there.
func TestCloudflareApplyOptionsNeedTheirOwnToken(t *testing.T) {
	dir := t.TempDir()
	shared, own := filepath.Join(dir, "shared"), filepath.Join(dir, "own")
	for path, v := range map[string]string{shared: "shared-value", own: "own-value"} {
		if err := os.WriteFile(path, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("GITHUB_APP_TOKEN_FILE", shared)
	t.Setenv("GITOPS_ACTIONS_TOKEN", "static-value")
	for _, c := range []struct {
		name, flag, file string
		ledger, want     bool
	}{
		{name: "flag unset", file: own, ledger: true},
		{name: "flag not true", flag: "1", file: own, ledger: true},
		{name: "no ledger", flag: "true", file: own},
		{name: "no separate token", flag: "true", ledger: true},
		{name: "the shared token file", flag: "true", file: shared, ledger: true},
		{name: "enabled", flag: "true", file: own, ledger: true, want: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("CLOUDFLARE_APPLY_GRANTS_ENABLED", c.flag)
			t.Setenv("CLOUDFLARE_APPLY_PR_TOKEN_FILE", c.file)
			o := cloudflareApplyOptions(c.ledger)
			if (o != nil) != c.want {
				t.Fatalf("options %v, want enabled %v", o, c.want)
			}
			if o == nil {
				return
			}
			if tok, err := o.Git.(*portalallowlist.Client).Token(); err != nil || tok != "own-value" {
				t.Fatalf("the client does not use the separate token (%v)", err)
			}
		})
	}
}
