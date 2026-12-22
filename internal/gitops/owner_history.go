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
	"path/filepath"
	"strconv"
	"strings"
)

// EnableOwnerHistory must be called before RefreshLoop on a dedicated,
// initially empty checkout. Never infer continuity from a shallow boundary.
func (r *Reader) EnableOwnerHistory() { r.fullHistory = true }

var errHistory = errors.New("owner history unavailable")

// OwnerSince returns the first mainline commit of the current uninterrupted
// owner tenure. Side branches do not grant or revoke deployed membership.
func (r *Reader) OwnerSince(ctx context.Context, rev, tenant, principal string) (string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if !r.fullHistory || r.head != rev || rev == "" || !tenantNamePattern.MatchString(tenant) || !ValidPrincipalID(principal) {
		return "", errHistory
	}
	git := func(args ...string) ([]byte, error) {
		return r.gitOutput(ctx, nil, append([]string{"--no-replace-objects"}, args...)...)
	}
	shallow, err := git("rev-parse", "--is-shallow-repository")
	if err != nil || strings.TrimSpace(string(shallow)) != "false" {
		return "", errHistory
	}
	path := "platform-gitops/tenants/" + tenant + "/values.yaml"
	since := ""
pages:
	for offset := 0; ; offset += 64 {
		raw, err := git("log", "--first-parent", "--format=%H", "-n", "64", "--skip="+strconv.Itoa(offset), rev, "--", path)
		if err != nil {
			return "", errHistory
		}
		commits := strings.Fields(string(raw))
		for _, c := range commits {
			if len(c) != 40 || strings.Trim(c, "0123456789abcdef") != "" {
				return "", errHistory
			}
			data, err := git("show", c+":"+path)
			if err != nil {
				// A deleted values file interrupts tenure. Distinguish deletion from
				// missing objects and other errors before using this boundary.
				tree, e := git("ls-tree", c, "--", path)
				if e != nil || len(tree) != 0 {
					return "", errHistory
				}
				break pages
			}
			t, err := parseTenant(data, tenant, path)
			if err != nil || t.PrincipalKeysErr() != nil {
				// Unknown history cannot establish a new owner tenure.
				return "", errHistory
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
		return "", errHistory
	}
	generation, err := os.ReadFile(filepath.Join(r.localPath, ".git", "owner-generation"))
	if err != nil || len(generation) != 26 || strings.Trim(string(generation), "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") != "" {
		return "", errHistory
	}
	return string(generation) + "/" + since, nil
}

// Each new checkout starts a new authorization generation. An incomplete
// checkout cannot be adopted. Keep the checkout on a single-writer volume.
func (r *Reader) newHistoryGeneration() error {
	return os.WriteFile(filepath.Join(r.localPath, ".git", "owner-generation"), []byte(rand.Text()), 0600)
}

// Refuse a rewrite even when the previous tip is a secondary merge parent.
// Bound a catch-up to 4096 first-parent steps per operator recovery window.
func (r *Reader) continuesMainline(ctx context.Context, next string) bool {
	old, err := r.gitOutput(ctx, nil, "--no-replace-objects", "rev-parse", "HEAD")
	if err != nil {
		return false
	}
	commits, err := r.gitOutput(ctx, nil, "--no-replace-objects", "rev-list", "--first-parent", "--max-count=4097", next)
	if err != nil {
		return false
	}
	for _, c := range strings.Fields(string(commits)) {
		if len(c) == 40 && c == strings.TrimSpace(string(old)) {
			return true
		}
	}
	return false
}

// Invalidate the last successful sync immediately on a broken chain.
func (r *Reader) checkMainline(ctx context.Context, next string) bool {
	if r.continuesMainline(ctx, next) {
		return true
	}
	r.lastSync.Store(0)
	return false
}
