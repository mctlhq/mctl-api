// Copyright 2025 MCTL Authors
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

package gitops

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestOwnerSince(t *testing.T) {
	// A hook may pass an external index or working tree even with git -C.
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "GIT_") {
			t.Setenv(key, "")
			if err := os.Unsetenv(key); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	root := t.TempDir()
	r := &Reader{localPath: root}
	r.EnableOwnerHistory()
	git := func(args ...string) string {
		cmd := exec.CommandContext(t.Context(), "git", "-c", "user.email=fixture@example.invalid", "-c", "user.name=fixture", "-c", "commit.gpgsign=false")
		cmd.Dir = root
		cmd.Args = append(cmd.Args, args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("fixture: %v %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init")
	if err := r.newHistoryGeneration(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "platform-gitops", "tenants", "labs", "values.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	const pid = "prn_00000000000000000000000001"
	write := func(role, other string) {
		if err := os.WriteFile(path, []byte("tenant:\n  name: labs\n  members:\n    - principalId: "+pid+"\n      role: "+role+"\n    - userId: other\n      role: "+other+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		git("add", ".")
		git("commit", "-m", "update")
		r.head = git("rev-parse", "HEAD")
	}
	check := func(want string) {
		got, err := r.OwnerSince(t.Context(), r.head, "labs", pid)
		if (want != "" && !strings.HasSuffix(got, "/"+want)) || (want == "" && got != "") || (err != nil) != (want == "") {
			t.Fatalf("got %q %v want %q", got, err, want)
		}
	}
	write("owner", "member")
	first := r.head
	check(first)
	write("owner", "owner")
	check(first)
	for i := 0; i < 65; i++ {
		write("owner", "other"+strconv.Itoa(i))
	}
	check(first)
	r.lastSync.Store(1)
	if r.checkMainline(t.Context(), first) || !r.LastSync().IsZero() {
		t.Fatal("rollback accepted")
	}
	tree := git("rev-parse", "HEAD^{tree}")
	bad := git("commit-tree", tree, "-m", "reparent", "-p", first, "-p", r.head)
	good := git("commit-tree", tree, "-m", "child", "-p", r.head)
	if r.continuesMainline(t.Context(), bad) || !r.continuesMainline(t.Context(), good) {
		t.Fatal("wrong parent")
	}
	old, err := r.OwnerSince(t.Context(), r.head, "labs", pid)
	if err != nil || r.newHistoryGeneration() != nil {
		t.Fatal("history setup")
	}
	fresh, err := r.OwnerSince(t.Context(), r.head, "labs", pid)
	if err != nil || old == fresh {
		t.Fatal("lost checkout restored grants")
	}
	write("member", "owner")
	write("owner", "owner")
	check(r.head)
	git("rm", "-f", path)
	git("commit", "-m", "removed")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	write("owner", "owner")
	check(r.head)
	for _, invalid := range []string{"tenant: [", "tenant:\n  name: labs\n  members:\n    - principalId: invalid\n      role: owner\n"} {
		if err := os.WriteFile(path, []byte(invalid), 0600); err != nil {
			t.Fatal(err)
		}
		git("add", ".")
		git("commit", "-m", "unverifiable owner history")
		write("owner", "owner")
		check("")
		// Only an explicit, valid interruption can establish a new tenure.
		write("member", "owner")
		write("owner", "owner")
		check(r.head)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "shallow"), []byte(r.head+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	check("")
}
