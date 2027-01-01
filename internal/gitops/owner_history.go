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
	"context"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// EnableOwnerHistory must be called before RefreshLoop on a dedicated,
// initially empty checkout. Never infer continuity from a shallow boundary.
func (r *Reader) EnableOwnerHistory(scope func() (string, string)) {
	r.fullHistory = true
	r.ownerScope = scope
}

type ownerSnapshot struct {
	rev, tenant, principal, generation, newest, since string
}

var errHistory = errors.New("owner history unavailable")

// OwnerSince returns the first mainline commit of the current uninterrupted
// owner tenure. Side branches do not grant or revoke deployed membership.
func (r *Reader) OwnerSince(ctx context.Context, rev, tenant, principal string) (string, error) {
	if !r.mu.TryRLock() {
		return "", errHistory
	}
	defer r.mu.RUnlock()
	snapshot := r.ownerSnapshot
	if !r.fullHistory || r.historyBroken || ctx.Err() != nil || rev == "" || r.head != rev || snapshot.rev != rev || snapshot.tenant != tenant || snapshot.principal != principal || snapshot.since == "" {
		return "", errHistory
	}
	return snapshot.generation + "/" + snapshot.since, nil
}

// Build under the refresh write lock, outside the decision deadline.
// Only reuse a verified prefix when the exact path-change commit is reached
// on the first-parent chain in the same checkout and for the same subject.
func (r *Reader) prepareOwner(ctx context.Context, rev string) {
	previous := r.ownerSnapshot
	r.ownerSnapshot = ownerSnapshot{}
	if r.ownerScope == nil || r.historyBroken || rev == "" {
		return
	}
	tenant, principal := r.ownerScope()
	if !tenantNamePattern.MatchString(tenant) || !ValidPrincipalID(principal) {
		return
	}
	generation, err := os.ReadFile(filepath.Join(r.localPath, ".git", "owner-generation"))
	if err != nil || len(generation) != 26 || strings.Trim(string(generation), "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") != "" {
		return
	}
	next := ownerSnapshot{rev: rev, tenant: tenant, principal: principal, generation: string(generation)}
	if previous.tenant != tenant || previous.principal != principal || previous.generation != next.generation {
		previous = ownerSnapshot{}
	}
	git := func(args ...string) ([]byte, error) {
		return r.gitOutput(ctx, nil, append([]string{"--no-replace-objects"}, args...)...)
	}
	shallow, err := git("rev-parse", "--is-shallow-repository")
	if err != nil || strings.TrimSpace(string(shallow)) != "false" {
		return
	}
	path := "platform-gitops/tenants/" + tenant + "/values.yaml"
	since := ""
pages:
	for offset := 0; ; offset += 64 {
		raw, err := git("log", "--first-parent", "--format=%H", "-n", "64", "--skip="+strconv.Itoa(offset), rev, "--", path)
		if err != nil {
			return
		}
		commits := strings.Fields(string(raw))
		for _, c := range commits {
			if len(c) != 40 || strings.Trim(c, "0123456789abcdef") != "" {
				return
			}
			if next.newest == "" {
				next.newest = c
			}
			if previous.newest == c && previous.since != "" {
				since = previous.since
				break pages
			}
			data, err := git("show", c+":"+path)
			if err != nil {
				// A deleted values file interrupts tenure. Distinguish deletion from
				// missing objects and other errors before using this boundary.
				tree, e := git("ls-tree", c, "--", path)
				if e != nil || len(tree) != 0 {
					return
				}
				break pages
			}
			t, err := parseTenant(data, tenant, path)
			if err != nil || t.PrincipalKeysErr() != nil {
				// Unknown history cannot establish a new owner tenure.
				return
			}
			roles, owns := t.memberRolesFor(tenant, matchPrincipal(principal))
			if !owns || len(roles) != 1 || len(roles[0]) != 1 || roles[0][0] != "owner" {
				break pages
			}
			since = c
		}
		if len(commits) < 64 {
			break
		}
	}
	if since == "" || ctx.Err() != nil {
		return
	}
	next.since = since
	r.ownerSnapshot = next
}

// Each new checkout starts a new authorization generation. An incomplete
// checkout cannot be adopted. Keep the checkout on a single-writer volume.
func (r *Reader) newHistoryGeneration() error {
	return os.WriteFile(filepath.Join(r.localPath, ".git", "owner-generation"), []byte(rand.Text()), 0600)
}

// A checkout with neither file never received a generation: its clone was
// killed or rejected. No grant can depend on it, so it is safe to discard. A
// suspended generation keeps the latch.
func (r *Reader) neverAdopted() (bool, error) {
	path := filepath.Join(r.localPath, ".git", "owner-generation")
	for _, p := range []string{path, path + ".checking"} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	return true, nil
}

// Empty the checkout but keep the directory: it may be a volume mount.
func (r *Reader) emptyCheckout() error {
	entries, err := os.ReadDir(r.localPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.Join(errHistory, err)
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(r.localPath, e.Name())); err != nil {
			return errors.Join(errHistory, err)
		}
	}
	return nil
}

// clone --branch falls back to a tag of the same name and detaches HEAD, so
// check what was checked out before issuing a generation.
func (r *Reader) requireClonedBranch(ctx context.Context) error {
	head, err := r.gitOutput(ctx, nil, "symbolic-ref", "--quiet", "HEAD")
	if err == nil && strings.TrimSpace(string(head)) == "refs/heads/"+r.branch {
		return nil
	}
	return errHistory
}

// Refuse a rewrite even when the previous tip is a secondary merge parent.
// Bound a catch-up to 4096 first-parent steps per operator recovery window.
func (r *Reader) continuesMainline(ctx context.Context, next string) (bool, error) {
	old, err := r.gitOutput(ctx, nil, "--no-replace-objects", "rev-parse", "HEAD")
	if err != nil {
		return false, errHistory
	}
	commits, err := r.gitOutput(ctx, nil, "--no-replace-objects", "rev-list", "--first-parent", "--max-count=4097", next)
	if err != nil {
		return false, errHistory
	}
	for _, c := range strings.Fields(string(commits)) {
		if len(c) == 40 && c == strings.TrimSpace(string(old)) {
			return true, nil
		}
	}
	return false, nil
}

// Suspend the generation before fetch. An interrupted successful fetch,
// rewrite, or failed checkout must not be forgotten after a restart.
func (r *Reader) suspendGeneration() error {
	path := filepath.Join(r.localPath, ".git", "owner-generation")
	if r.historyBroken || os.Rename(path, path+".checking") != nil {
		r.breakHistory()
		return errHistory
	}
	return nil
}

func (r *Reader) resumeGeneration() error {
	path := filepath.Join(r.localPath, ".git", "owner-generation")
	if r.historyBroken || os.Rename(path+".checking", path) != nil {
		r.breakHistory()
		return errHistory
	}
	return nil
}

func (r *Reader) breakHistory() {
	r.historyBroken = true
	r.lastSync.Store(0)
	r.ownerSnapshot = ownerSnapshot{}
}

func (r *Reader) checkMainline(ctx context.Context, next string) bool {
	ok, err := r.continuesMainline(ctx, next)
	if !ok || err != nil || r.historyBroken {
		r.breakHistory()
		return false
	}
	r.lastSync.Store(0)
	return true
}

// OwnerRevision observes one checkout and its freshness under the same lock.
func (r *Reader) OwnerRevision() (string, time.Time, error) {
	if !r.mu.TryRLock() {
		return "", time.Time{}, errHistory
	}
	defer r.mu.RUnlock()
	rev, err := r.revisionLocked()
	if err != nil || !r.fullHistory || r.historyBroken {
		return "", time.Time{}, errHistory
	}
	return rev, r.LastSync(), nil
}

// Discover a single branch tip separately. A failed object transfer must
// never forget a tip, even if Git has not written FETCH_HEAD. Retry only
// the same object, with the generation suspended until checkout completes.
func (r *Reader) fetchOwnerTip(ctx context.Context, auth, env []string, remote string) (string, error) {
	if r.historyBroken {
		return "", errHistory
	}
	// Fence before Git can observe any remote state. Only this live
	// reader can retry an empty discovery or a pinned transfer. A restart
	// cannot reuse the suspended generation, even before stdout is parsed.
	if !r.retryDiscovery && r.pendingTip == "" && r.suspendGeneration() != nil {
		return "", errHistory
	}
	r.retryDiscovery = false
	r.lastSync.Store(0)
	ref := "refs/heads/" + r.branch
	raw, err := r.gitOutputWith(ctx, auth, env, "ls-remote", "--exit-code", "--refs", remote, ref)
	if err != nil {
		var exit *exec.ExitError
		if (errors.As(err, &exit) && exit.ExitCode() == 2) || len(raw) != 0 {
			r.breakHistory()
		} else {
			r.retryDiscovery = true
		}
		return "", errHistory
	}
	// ls-remote patterns match ref tails. Select exactly one full branch
	// name so an unrelated branch or tag cannot shadow the tracked ref.
	line := ""
	for _, entry := range strings.Split(string(raw), "\n") {
		_, name, ok := strings.Cut(entry, "\t")
		if !ok || name != ref {
			continue
		}
		if line != "" {
			r.breakHistory()
			return "", errHistory
		}
		line = entry
	}
	return r.fetchObservedTip(ctx, auth, env, remote, line)
}

func (r *Reader) fetchObservedTip(ctx context.Context, auth, env []string, remote, line string) (string, error) {
	if r.historyBroken {
		return "", errHistory
	}
	r.retryDiscovery = false
	tip, ref, ok := strings.Cut(line, "\t")
	if !ok || ref != "refs/heads/"+r.branch || len(tip) != 40 || strings.Trim(tip, "0123456789abcdef") != "" || (r.pendingTip != "" && r.pendingTip != tip) {
		r.breakHistory()
		return "", errHistory
	}
	r.pendingTip = tip
	if _, err := r.gitOutputWith(ctx, auth, env, "fetch", "--no-tags", "--no-write-fetch-head", remote, tip); err != nil {
		return "", errHistory
	}
	r.pendingTip = ""
	return tip, nil
}
