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
	"time"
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
	const pid = "prn_00000000000000000000000001"
	r.EnableOwnerHistory(func() (string, string) { return "labs", pid })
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

	write := func(role, other string) {
		if err := os.WriteFile(path, []byte("tenant:\n  name: labs\n  members:\n    - principalId: "+pid+"\n      role: "+role+"\n    - userId: other\n      role: "+other+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		git("add", ".")
		git("commit", "-m", "update")
		r.head = git("rev-parse", "HEAD")
	}
	check := func(want string) {
		r.prepareOwner(t.Context(), r.head)
		got, err := r.OwnerSince(t.Context(), r.head, "labs", pid)
		if (want != "" && !strings.HasSuffix(got, "/"+want)) || (want == "" && got != "") || (err != nil) != (want == "") {
			t.Fatalf("got %q %v want %q", got, err, want)
		}
	}
	write("owner", "member")
	first := r.head
	t.Run("refresh timestamp and cached lookup", func(t *testing.T) {
		cache := &Reader{repoURL: root, branch: git("branch", "--show-current"), localPath: filepath.Join(t.TempDir(), "checkout")}
		git("branch", "decoy/refs/heads/"+cache.branch, first)
		git("tag", "other/refs/heads/"+cache.branch, first)
		var preparing time.Time
		cache.EnableOwnerHistory(func() (string, string) { preparing = time.Now(); return "labs", pid })
		for i := 0; i < 2; i++ {
			if err := cache.refresh(t.Context()); err != nil {
				t.Fatal(err)
			}
			if cache.LastSync().IsZero() || cache.LastSync().After(preparing) {
				t.Fatal("history walk extended freshness")
			}
		}
		// Use an object absent from the clone. Git can satisfy a fetch
		// for an existing SHA without contacting the remote.
		retryTip := git("commit-tree", git("rev-parse", "HEAD^{tree}"), "-m", "retry", "-p", first)
		git("branch", "retry", retryTip)
		cache.branch = "retry"
		if err := cache.suspendGeneration(); err != nil {
			t.Fatal(err)
		}
		line := retryTip + "\trefs/heads/" + cache.branch
		if _, err := cache.fetchObservedTip(t.Context(), nil, nil, filepath.Join(t.TempDir(), "missing"), line); err == nil || cache.pendingTip != retryTip {
			t.Fatal("missing remote did not suspend tip")
		}
		if err := cache.refresh(t.Context()); err != nil || cache.pendingTip != "" || cache.LastSync().IsZero() {
			t.Fatalf("same tip retry failed: %v", err)
		}
		t.Setenv("PATH", t.TempDir())
		if _, err := cache.OwnerSince(t.Context(), retryTip, "labs", pid); err != nil {
			t.Fatal("lookup required git")
		}
		if _, err := cache.OwnerSince(t.Context(), retryTip, "other", pid); err == nil {
			t.Fatal("cross-tenant lookup")
		}
	})
	check(first)
	t.Run("failed reset followed by rollback", func(t *testing.T) {
		branch := git("branch", "--show-current")
		dir := filepath.Join(t.TempDir(), "checkout")
		open := func() *Reader {
			cache := &Reader{repoURL: root, branch: branch, localPath: dir}
			cache.EnableOwnerHistory(func() (string, string) { return "labs", pid })
			return cache
		}
		cache := open()
		if err := cache.refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		write("member", "owner")
		lock := filepath.Join(dir, ".git", "index.lock")
		if err := os.WriteFile(lock, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := cache.refresh(t.Context()); err == nil || !strings.Contains(err.Error(), "reset failed") || !cache.LastSync().IsZero() {
			t.Fatalf("failed reset was not fenced: %v", err)
		}
		if err := os.Remove(lock); err != nil {
			t.Fatal(err)
		}
		git("reset", "--hard", first)
		r.head = first
		restarted := open()
		if err := restarted.refresh(t.Context()); err == nil || !restarted.LastSync().IsZero() {
			t.Fatal("old generation survived rollback")
		}
	})
	write("owner", "owner")
	check(first)
	for i := 0; i < 65; i++ {
		write("owner", "other"+strconv.Itoa(i))
	}
	check(first)
	tree := git("rev-parse", "HEAD^{tree}")
	bad := git("commit-tree", tree, "-m", "reparent", "-p", first, "-p", r.head)
	good := git("commit-tree", tree, "-m", "child", "-p", r.head)
	badOK, badErr := r.continuesMainline(t.Context(), bad)
	goodOK, goodErr := r.continuesMainline(t.Context(), good)
	if badOK || badErr != nil || !goodOK || goodErr != nil {
		t.Fatal("wrong parent")
	}
	old, err := r.OwnerSince(t.Context(), r.head, "labs", pid)
	if err != nil || r.newHistoryGeneration() != nil {
		t.Fatal("history setup")
	}
	r.prepareOwner(t.Context(), r.head)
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
	r.lastSync.Store(1)
	if r.suspendGeneration() != nil || r.checkMainline(t.Context(), first) || !r.LastSync().IsZero() || r.checkMainline(t.Context(), r.head) {
		t.Fatal("rollback accepted")
	}
	check("")
	// The invalidation survives a restart and a return to the previous tip.
	r = &Reader{localPath: root, head: r.head}
	r.EnableOwnerHistory(func() (string, string) { return "labs", pid })
	check("")
	if err := r.newHistoryGeneration(); err != nil {
		t.Fatal(err)
	}
	check(r.head)
	if err := os.WriteFile(filepath.Join(root, ".git", "shallow"), []byte(r.head+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	check("")
}

// git clone --branch accepts a tag when no branch has that name.
func TestOwnerCloneRejectsTag(t *testing.T) {
	remote := t.TempDir()
	git := func(args ...string) {
		cmd := exec.CommandContext(t.Context(), "git", "-c", "user.email=fixture@example.invalid", "-c", "user.name=fixture", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false")
		cmd.Dir = remote
		cmd.Args = append(cmd.Args, args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("fixture: %v %s", err, out)
		}
	}
	git("init", "--initial-branch=other")
	if err := os.WriteFile(filepath.Join(remote, "file"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	git("add", "file")
	git("commit", "-m", "seed")
	git("tag", "main")
	r := &Reader{repoURL: remote, branch: "main", localPath: filepath.Join(t.TempDir(), "checkout")}
	r.EnableOwnerHistory(func() (string, string) { return "labs", "prn_00000000000000000000000001" })
	for i := 0; i < 2; i++ {
		if err := r.refresh(t.Context()); err == nil || !r.LastSync().IsZero() {
			t.Fatalf("tag accepted as branch: %v", err)
		}
	}
	// A killed clone, or a partly removed one, leaves files and no generation.
	if err := os.MkdirAll(filepath.Join(r.localPath, "leftover"), 0700); err != nil {
		t.Fatal(err)
	}
	// Once the branch exists the same checkout path recovers on its own.
	git("branch", "main")
	if err := r.refresh(t.Context()); err != nil || r.LastSync().IsZero() {
		t.Fatalf("branch not adopted: %v", err)
	}
	// A suspended generation is not "never adopted": it keeps the latch.
	if err := r.suspendGeneration(); err != nil {
		t.Fatal(err)
	}
	restarted := &Reader{repoURL: remote, branch: "main", localPath: r.localPath}
	restarted.EnableOwnerHistory(func() (string, string) { return "labs", "prn_00000000000000000000000001" })
	if err := restarted.refresh(t.Context()); err == nil || !restarted.LastSync().IsZero() {
		t.Fatalf("suspended checkout was discarded: %v", err)
	}
}

func TestOwnerFetchFailure(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, ".git"), 0700); err != nil {
		t.Fatal(err)
	}
	r := &Reader{localPath: dir, fullHistory: true, head: "initial", branch: "main"}
	if err := r.newHistoryGeneration(); err != nil {
		t.Fatal(err)
	}
	r.lastSync.Store(1)
	remote := filepath.Join(t.TempDir(), "unreachable")
	tip := strings.Repeat("a", 40) + "\trefs/heads/main"
	if _, err := r.fetchOwnerTip(t.Context(), nil, nil, remote); err == nil || !r.LastSync().IsZero() || !r.retryDiscovery {
		t.Fatal("failed discovery left a usable snapshot")
	}
	restartedDuringDiscovery := &Reader{localPath: dir, fullHistory: true}
	if restartedDuringDiscovery.suspendGeneration() == nil {
		t.Fatal("generation usable after interrupted discovery")
	}
	for i := 0; i < 2; i++ {
		if _, err := r.fetchObservedTip(t.Context(), nil, nil, remote, tip); err == nil || !r.LastSync().IsZero() || r.historyBroken || r.pendingTip == "" {
			t.Fatal("failed transfer forgot observed tip")
		}
	}
	if _, err := r.fetchObservedTip(t.Context(), nil, nil, remote, strings.Repeat("b", 40)+"\trefs/heads/main"); err == nil || !r.historyBroken {
		t.Fatal("replaced pending tip")
	}
	restarted := &Reader{localPath: dir, fullHistory: true}
	if restarted.suspendGeneration() == nil {
		t.Fatal("reused an interrupted generation")
	}
}

func TestOwnerLookupDuringRefresh(t *testing.T) {
	r := &Reader{fullHistory: true, head: "tip"}
	r.mu.Lock()
	defer r.mu.Unlock()
	done := make(chan bool, 1)
	ctx := t.Context()
	go func() {
		_, _, revErr := r.OwnerRevision()
		_, tenureErr := r.OwnerSince(ctx, "tip", "labs", "prn_00000000000000000000000001")
		done <- revErr == errHistory && tenureErr == errHistory
	}()
	select {
	case unavailable := <-done:
		if !unavailable {
			t.Fatal("busy checkout must fail closed")
		}
	case <-time.After(time.Second):
		t.Fatal("decision blocked by refresh")
	}
}
