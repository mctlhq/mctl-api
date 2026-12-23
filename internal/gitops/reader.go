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
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/mctlhq/mctl-api/internal/ghtoken"
)

// gitCommandTimeout bounds every git subprocess the reader runs. refresh()
// holds the write lock for its whole duration, so without a bound a hung
// network fetch would block every reader method indefinitely.
const gitCommandTimeout = 2 * time.Minute

// gitWaitDelay makes gitCommandTimeout a hard bound. Context expiry kills only
// git itself; a helper it spawned (git-remote-https, ssh) can keep the output
// pipe open, and without WaitDelay, Wait would block on it past the deadline.
const gitWaitDelay = 5 * time.Second

// gitCleanupTimeout bounds the deferred head lookup and credential scrub, which
// run detached from the refresh context so they still happen after cancellation.
const gitCleanupTimeout = 10 * time.Second

// gitTokenEnv names the child-process environment variable the credential
// helper reads. It is a variable name, not a credential.
const gitTokenEnv = "MCTL_GITOPS_TOKEN" //nolint:gosec // G101: name, not a secret

// gitCredentialArgs returns the -c arguments that make git obtain HTTPS
// credentials from the environment variable gitTokenEnv, and the env entries to
// put on the child process. The token itself never appears in the returned args.
func gitCredentialArgs(repoURL, token string) (args []string, env []string, err error) {
	u, err := url.Parse(repoURL)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing gitops repo URL: %w", err)
	}
	if u.Scheme == "" {
		return nil, nil, fmt.Errorf("gitops repo URL %q has no scheme", repoURL)
	}
	helper := `!f() { test "$1" = get || exit 0; echo username=x-access-token; echo "password=$` + gitTokenEnv + `"; }; f`
	args = []string{
		"-c", "credential.helper=",
		"-c", "credential." + u.Scheme + "://" + u.Host + ".helper=" + helper,
		"-c", "credential.useHttpPath=false",
	}
	env = []string{gitTokenEnv + "=" + token, "GIT_TERMINAL_PROMPT=0"}
	return args, env, nil
}

// Reader provides read access to the GitOps mono-repo state.
// It clones the repo locally and refreshes periodically.
type Reader struct {
	fullHistory    bool
	pendingTip     string
	retryDiscovery bool
	ownerScope     func() (string, string)
	ownerSnapshot  ownerSnapshot
	historyBroken  bool
	repoURL        string
	branch         string
	localPath      string
	tokenSource    ghtoken.Source // GitHub credential for HTTPS auth (optional), consulted per refresh
	token          string         // the credential this refresh is using; resolved from tokenSource under mu at the top of refresh()
	sshKeyPath     string         // Path to SSH private key (optional, takes precedence over token)
	knownHostsPath string         // Path to a known_hosts file for SSH host-key pinning (optional; empty means "use the shipped embedded default, materialized lazily")
	mu             sync.RWMutex
	// skippedDirsWarned is the last set of skipped tenant directory names a
	// scan logged, so a stray directory warns once rather than per scan.
	skippedDirsWarned atomic.Value // string
	// lastSync is the Unix-nanosecond time of the last successful refresh (0
	// = never). It is atomic rather than guarded by mu because refresh()
	// holds the write lock across git subprocesses: a caller that only wants
	// the sync age (auth's freshness gate, the sync-age metric scrape) must
	// never queue behind a slow or hung fetch (mctl-api#411).
	lastSync atomic.Int64
	// principalKeyMetrics makes each successful refresh publish the tenant
	// principal-key gauges. Only the Reader on the tenants checkout sets it:
	// any other checkout (the roadmap-state branch) has no tenants directory,
	// and publishing from it would zero the shared gauges (mctl-api#377).
	principalKeyMetrics bool
	// principals is the principal-keyed membership snapshot of the last
	// sync (principal_snapshot.go), read without taking mu.
	principals atomic.Pointer[principalSnapshot]
	// head is the commit the checkout is on, recorded at the end of every
	// refresh under the write lock, so readers never fork git to learn it.
	head string

	// resolvedKnownHostsPath caches the on-disk path of the materialized
	// embedded default known_hosts file, computed lazily on first SSH-mode
	// refresh so the constructor and the HTTPS/token path never touch the
	// filesystem for it. Guarded by mu, which refresh() already holds for
	// its entire duration.
	resolvedKnownHostsPath string
}

// Tenant represents a workspace read from the GitOps repo.
type Tenant struct {
	Name         string            `json:"name"`
	DisplayName  string            `json:"displayName"`
	Description  string            `json:"description"`
	ContactEmail string            `json:"contactEmail"`
	Quotas       map[string]string `json:"quotas"`
	Networking   map[string]bool   `json:"networking,omitempty"`
	Members      []TenantMember    `json:"members,omitempty"`
	Teams        []Team            `json:"teams,omitempty"` // optional: multi-team support
	// Profile is tenant.profile as written: "" for an ordinary tenant, or
	// AgentDeployProfile (mctl-api#1031). Any other value is refused by
	// NamespaceProfile rather than read as ordinary.
	Profile string `json:"profile,omitempty"`

	// principalErr is why this tenant's principal-keyed membership cannot
	// be read (mctl-api#377): a malformed or duplicate principalId, or a
	// member entry that names nobody. It is kept off the login-keyed path
	// on purpose, so a bad principalId never changes legacy authorization;
	// every principal-keyed read of this tenant reports it as an error.
	principalErr error
}

// Team represents a team within a multi-team tenant.
// Each team gets its own namespace: {tenant}-{team}.
type Team struct {
	Name        string         `json:"name"`
	DisplayName string         `json:"displayName,omitempty"`
	Members     []TenantMember `json:"members,omitempty"`
}

// TenantMember represents a member of a tenant.
//
// PrincipalID is the canonical principal (prn_<ulid>) the entry grants to,
// and becomes the authorization key in principal mode (mctl-api#377).
// UserID is a GitHub login: the key in legacy mode, display data after.
type TenantMember struct {
	UserID      string `json:"userId,omitempty"`
	PrincipalID string `json:"principalId,omitempty"`
	Role        string `json:"role,omitempty"`
}

// IsMultiTeam returns true if the tenant has explicit teams defined.
func (t *Tenant) IsMultiTeam() bool {
	return len(t.Teams) > 0
}

// Namespaces returns the list of K8s namespaces this tenant owns.
// For legacy tenants (no teams): returns [tenantName].
// For multi-team tenants: returns [tenant-team1, tenant-team2, ...].
func (t *Tenant) Namespaces() []string {
	if !t.IsMultiTeam() {
		return []string{t.Name}
	}
	ns := make([]string, 0, len(t.Teams))
	for _, team := range t.Teams {
		ns = append(ns, t.Name+"-"+team.Name)
	}
	return ns
}

// UserNamespaces returns the namespaces accessible to a specific user (case-insensitive).
// For legacy tenants: returns [tenantName] if user is a member.
// For multi-team: returns compound namespaces for teams the user belongs to.
func (t *Tenant) UserNamespaces(login string) []string {
	return t.namespacesFor(matchLogin(login))
}

// memberMatcher reports whether a member entry names the caller. The login
// and principal lookups share every rule below and differ only here, so the
// two keys cannot drift apart on team or tenant-level semantics.
type memberMatcher func(TenantMember) bool

// matchLogin is the legacy key: a case-insensitive GitHub login. An empty
// login matches nothing: an entry keyed only by principalId has no userId,
// and "" must not equal "" on an authorization path.
func matchLogin(login string) memberMatcher {
	return func(m TenantMember) bool { return login != "" && strings.EqualFold(m.UserID, login) }
}

// matchPrincipal is the canonical key: an exact principal id. An empty id
// matches nothing, so an entry without principalId never grants by it.
func matchPrincipal(principalID string) memberMatcher {
	return func(m TenantMember) bool { return principalID != "" && m.PrincipalID == principalID }
}

func (t *Tenant) namespacesFor(match memberMatcher) []string {
	if !t.IsMultiTeam() {
		for _, m := range t.Members {
			if match(m) {
				return []string{t.Name}
			}
		}
		return nil
	}
	// Multi-team: check team-level membership first, then tenant-level fallback.
	var ns []string
	isTenantMember := false
	for _, m := range t.Members {
		if match(m) {
			isTenantMember = true
			break
		}
	}
	for _, team := range t.Teams {
		compound := t.Name + "-" + team.Name
		if isTenantMember {
			// Tenant-level members have access to all teams.
			ns = append(ns, compound)
			continue
		}
		for _, m := range team.Members {
			if match(m) {
				ns = append(ns, compound)
				break
			}
		}
	}
	return ns
}

// memberRolesFor returns the roles under which the member match names holds
// namespace, one list per members list that names it, and whether this tenant
// owns that namespace at all. The lists are the ones UserNamespaces grants
// access on: for a legacy tenant the tenant's members, for a multi-team
// tenant its tenant-level members and the members of the team the namespace
// belongs to.
//
// The lists are kept apart because they mean different things. Two entries
// for one login inside one list contradict each other. An entry in the
// tenant-level list and one in a team's list do not: each grants on its own,
// so a tenant-wide owner who is also a viewer of one team is still an owner
// there. A list that does not name the login is left out. A role is
// returned exactly as written, empty included.
func (t *Tenant) memberRolesFor(namespace string, match memberMatcher) (scopes [][]string, owns bool) {
	collect := func(members []TenantMember) {
		var roles []string
		for _, m := range members {
			if match(m) {
				roles = append(roles, m.Role)
			}
		}
		if len(roles) > 0 {
			scopes = append(scopes, roles)
		}
	}
	if !t.IsMultiTeam() {
		if t.Name != namespace {
			return nil, false
		}
		collect(t.Members)
		return scopes, true
	}
	for _, team := range t.Teams {
		if t.Name+"-"+team.Name != namespace {
			continue
		}
		collect(t.Members)
		collect(team.Members)
		return scopes, true
	}
	return nil, false
}

// Service represents a deployed service read from the GitOps repo.
type Service struct {
	Team          string `json:"team"`
	Name          string `json:"name"`
	ImageTag      string `json:"imageTag,omitempty"`
	Host          string `json:"host,omitempty"`
	Port          string `json:"port,omitempty"`
	ComponentType string `json:"componentType,omitempty"`
	HasDatabase   bool   `json:"hasDatabase"`
}

// PlatformSkillMetadata is the policy-bearing metadata for a platform-wide skill.
type PlatformSkillMetadata struct {
	Name        string   `json:"name" yaml:"name"`
	Title       string   `json:"title" yaml:"title"`
	Description string   `json:"description" yaml:"description"`
	Visibility  string   `json:"visibility" yaml:"visibility"`
	Status      string   `json:"status" yaml:"status"`
	Owner       string   `json:"owner" yaml:"owner"`
	Runtimes    []string `json:"runtimes" yaml:"runtimes"`
}

// PlatformSkill is a skill entry from platform-gitops/platform-skills/catalog.
type PlatformSkill struct {
	Metadata     PlatformSkillMetadata `json:"metadata"`
	HasContent   bool                  `json:"hasContent"`
	Size         int64                 `json:"size,omitempty"`
	LastModified time.Time             `json:"lastModified,omitempty"`
}

// PlatformSkillBinding describes role- or tenant-level skill grants.
type PlatformSkillBinding struct {
	Tenant        string   `json:"tenant,omitempty" yaml:"tenant"`
	Role          string   `json:"role,omitempty" yaml:"role"`
	EnabledSkills []string `json:"enabledSkills" yaml:"enabledSkills"`
}

// PlatformSkillPolicy holds coarse allow/deny rules for tenant enables.
type PlatformSkillPolicy struct {
	TenantAllowlist map[string][]string `json:"tenantAllowlist,omitempty" yaml:"tenantAllowlist"`
	TenantDenylist  map[string][]string `json:"tenantDenylist,omitempty" yaml:"tenantDenylist"`
}

// NewReader creates a new gitops reader.
// token is an optional GitHub credential for HTTPS auth. It is a source, not a
// value, because the credential behind it is a GitHub App installation token
// that lives 60 minutes and is re-minted every 30 — a Reader holding a string
// would clone happily for an hour and then fail forever. It is resolved once
// per refresh, so the clone URL and the log redactor always agree on the value
// actually in use.
// sshKeyPath is an optional path to an SSH private key for SSH auth.
// If sshKeyPath is set, it takes precedence and the repo URL should be SSH format.
// knownHostsPath is an optional path to a known_hosts file used to verify the
// SSH host key when sshKeyPath is set. If empty, a known_hosts file
// populated with GitHub's published host keys is materialized lazily on the
// first SSH-mode refresh. NewReader performs no filesystem I/O — it only
// stores knownHostsPath verbatim.
func NewReader(repoURL, branch, localPath string, token ghtoken.Source, sshKeyPath, knownHostsPath string) *Reader {
	return &Reader{
		repoURL:        repoURL,
		branch:         branch,
		localPath:      localPath,
		tokenSource:    token,
		sshKeyPath:     sshKeyPath,
		knownHostsPath: knownHostsPath,
	}
}

// RefreshLoop periodically refreshes the local repo clone.
func (r *Reader) RefreshLoop(ctx context.Context, interval time.Duration) {
	if ctx.Err() != nil {
		return
	}
	// Initial sync.
	if err := r.refresh(ctx); err != nil {
		if ctx.Err() != nil {
			return
		}
		slog.Error("initial gitops sync failed", "error", err)
	} else {
		r.afterRefresh()
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if ctx.Err() != nil {
				return
			}
			if err := r.refresh(ctx); err != nil {
				if ctx.Err() != nil {
					return
				}
				slog.Error("gitops refresh failed", "error", err)
			} else {
				r.afterRefresh()
			}
		}
	}
}

// EnablePrincipalKeyMetrics marks this Reader as the one whose checkout
// holds platform-gitops/tenants, so its refreshes publish the tenant
// principal-key gauges. Call it before RefreshLoop, on one Reader only.
func (r *Reader) EnablePrincipalKeyMetrics() {
	r.principalKeyMetrics = true
}

// afterRefresh runs after every successful refresh.
func (r *Reader) afterRefresh() {
	if r.principalKeyMetrics {
		r.recordPrincipalKeyMetrics()
	}
}

func (r *Reader) refresh(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	// Whatever happens below, head ends up naming what is on disk: a failed
	// fetch leaves the old checkout (and its head) in place, a failed reset
	// may not, and an absent checkout has none.
	defer func() {
		r.head = ""
		// Only this checkout's own HEAD: rev-parse from a path without its
		// own .git would walk up and answer for an enclosing repository.
		if _, err := os.Stat(filepath.Join(r.localPath, ".git")); err != nil {
			return
		}
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), gitCleanupTimeout)
		defer cancel()
		if out, err := r.gitOutput(cctx, nil, "rev-parse", "HEAD"); err == nil {
			r.head = strings.TrimSpace(string(out))
		}
	}()

	// Resolve the credential once, here, and store it for the duration of this
	// refresh. Everything downstream — the credential env below and redactTokenLocked,
	// which strips the token out of git's own output — then reads the same
	// r.token. Threading a source through both instead would let them
	// disagree across a rotation, and the way that failure shows up is a live
	// token in the log store.
	//
	// SSH mode does not consult the source at all: sshKeyPath wins the switch
	// below, so a deployment on SSH auth is not made to depend on a token file
	// it has no use for.
	if r.sshKeyPath == "" {
		token, err := ghtoken.Resolve(r.tokenSource)
		if err != nil {
			return fmt.Errorf("resolving gitops credential: %w", err)
		}
		r.token = token
	}

	cloneURL := r.repoURL
	var sshEnv []string
	var credArgs, credEnv []string

	switch {
	case r.sshKeyPath != "":
		// SSH auth: use key file, verify the host key against a pinned
		// known_hosts file (fail closed — no trust-on-first-use).
		knownHostsPath, err := r.resolveKnownHostsPathLocked()
		if err != nil {
			return fmt.Errorf("resolving known_hosts path: %w", err)
		}
		sshEnv = []string{"GIT_SSH_COMMAND=" + buildSSHCommand(r.sshKeyPath, knownHostsPath)}
	case r.token != "":
		// HTTPS auth: the token reaches git through a scoped credential
		// helper reading the child's environment, never through argv.
		// Fail closed if the URL cannot be scoped.
		var err error
		credArgs, credEnv, err = gitCredentialArgs(r.repoURL, r.token)
		if err != nil {
			return fmt.Errorf("building gitops credential helper: %w", err)
		}
	}

	// Scrub the credential out of remote.origin.url. Registered as a defer,
	// before the clone/fetch below, so "no credential on disk when refresh
	// returns" holds on EVERY return path.
	//
	// Position matters and got this wrong twice, each time as a different
	// early exit: first the strip lived only in the clone branch, so a
	// container dying before it came back to an existing .git, took the fetch
	// branch from then on, and never scrubbed; then, moved after the block, a
	// failing fetch/reset/checkout returned before reaching it. Both are the
	// same shape, and a defer closes the shape rather than the two instances.
	//
	// Ordering: refresh() registers `defer r.mu.Unlock()` first and defers run
	// LIFO, so this runs while the lock is still held.
	//
	// Why at all: git clone persists the URL it was handed, and on the HTTPS
	// branch that URL carries the token as userinfo -- so a clone leaves a
	// plaintext copy on the cache volume, which is an emptyDir and survives a
	// container restart. Verified present on the running pod before this was
	// added; not a theoretical leak. Nothing reads the stored URL back (clone
	// and fetch both pass cloneURL explicitly), so scrubbing has no other
	// effect.
	//
	// Failure to scrub is logged, not returned: it must not turn a working
	// refresh into a failed one, nor mask the real error on a path already
	// failing. The condition to act on is "a credential is on disk", not "the
	// repo is broken".
	if r.token != "" {
		defer func() {
			// Nothing to scrub if no repository was produced.
			if _, err := os.Stat(filepath.Join(r.localPath, ".git")); err != nil {
				return
			}
			cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), gitCleanupTimeout)
			defer cancel()
			if err := r.runGit(cctx, sshEnv, "remote", "set-url", "origin", r.repoURL); err != nil {
				slog.Error("could not strip the credential from remote.origin.url; a plaintext token may remain in .git/config on the cache volume",
					"path", filepath.Join(r.localPath, ".git", "config"), "error", err)
			}
		}()
	}

	depth := []string{"--depth=1"}
	if r.fullHistory {
		depth = nil
	}
	observed := time.Now()
	// Set once the worktree holds what was fetched; a shallow first sync that
	// ends without it leaves nothing behind.
	checkedOut := false
	gitDir := filepath.Join(r.localPath, ".git")
	clone := false
	if r.fullHistory {
		unused, err := r.neverAdopted()
		if err != nil {
			return errors.Join(errHistory, err)
		}
		if unused {
			if err := r.emptyCheckout(); err != nil {
				return err
			}
			clone = true
		}
	} else {
		_, err := os.Stat(gitDir)
		clone = os.IsNotExist(err)
	}
	if clone {
		slog.Info("cloning gitops repo", "url", r.repoURL, "branch", r.branch, "path", r.localPath)
		cloneCtx, cancel := context.WithTimeout(ctx, gitCommandTimeout)
		defer cancel()
		cloneArgs := append(append([]string{}, credArgs...), "clone")
		cloneArgs = append(cloneArgs, depth...)
		if !r.fullHistory {
			// `clone --branch` falls back to a tag when the branch is missing,
			// so nothing reaches the worktree until the fetch below has proved
			// the branch.
			cloneArgs = append(cloneArgs, "--no-checkout", "--no-tags")
		}
		cloneArgs = append(cloneArgs, "--branch="+r.branch, "--single-branch", cloneURL, r.localPath)
		cmd := exec.CommandContext(cloneCtx, "git", cloneArgs...) //nolint:gosec // args are from trusted config
		cmd.WaitDelay = gitWaitDelay
		cmd.Env = append(append(os.Environ(), sshEnv...), credEnv...)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("git clone failed: %w\n%s", err, r.redactTokenLocked(bytes.TrimSpace(out)))
		}
		if r.fullHistory {
			if err := r.requireClonedBranch(ctx); err != nil {
				return err
			}
			if err := r.newHistoryGeneration(); err != nil {
				return err
			}
		}
		slog.Info("gitops repo cloned successfully")
		if !r.fullHistory {
			defer func() {
				if !checkedOut {
					if err := r.emptyCheckout(); err != nil {
						slog.Error("could not remove the incomplete gitops checkout", "path", r.localPath, "error", err)
					}
				}
			}()
		}
	}
	// A history clone has checked its branch above. A shallow one has not yet
	// written the worktree and goes through the same fetch as a later sync.
	if !clone || !r.fullHistory {
		target := "FETCH_HEAD"
		env := append(append([]string{}, sshEnv...), credEnv...)
		if r.fullHistory {
			tip, err := r.fetchOwnerTip(ctx, credArgs, env, cloneURL)
			if err != nil {
				return err
			}
			target = tip
			if !r.checkMainline(ctx, target) {
				return errHistory
			}
		} else if err := r.fetchBranch(ctx, credArgs, env, cloneURL); err != nil {
			return fmt.Errorf("git fetch failed: %w", err)
		}
		if err := r.runGit(ctx, sshEnv, "reset", "--hard", target); err != nil {
			return fmt.Errorf("git reset failed: %w", err)
		}
		if err := r.runGit(ctx, sshEnv, "checkout", "-B", r.branch, target); err != nil {
			return fmt.Errorf("git checkout failed: %w", err)
		}
		if err := r.runGit(ctx, sshEnv, "clean", "-fd"); err != nil {
			return fmt.Errorf("git clean failed: %w", err)
		}
		if r.fullHistory && r.resumeGeneration() != nil {
			return errHistory
		}
		checkedOut = true
	}

	if r.fullHistory {
		head, err := r.gitOutput(ctx, nil, "rev-parse", "HEAD")
		if err != nil {
			r.lastSync.Store(0)
			return errHistory
		}
		r.prepareOwner(ctx, strings.TrimSpace(string(head)))
	}
	synced := time.Now()
	if r.fullHistory {
		synced = observed
	}
	r.lastSync.Store(synced.UnixNano())
	// The principal snapshot of this sync becomes visible with it, while
	// the write lock is still held: no request sees the new lastSync
	// without it and has to build one itself.
	if s := r.snapshotPrincipalsLocked(); s.cacheable() {
		r.principals.Store(s)
	}
	if head, err := r.gitOutput(ctx, sshEnv, "rev-parse", "--short", "HEAD"); err == nil {
		slog.Info("gitops refreshed",
			"branch", r.branch,
			"path", r.localPath,
			"head", strings.TrimSpace(string(head)),
			"lastSync", synced,
		)
	} else {
		slog.Info("gitops refreshed", "branch", r.branch, "path", r.localPath, "lastSync", synced)
	}
	return nil
}

// fetchBranch leaves the tip of the configured branch, and of nothing else, in
// FETCH_HEAD. A bare name resolves to a tag of that name first. Even the full
// name is expanded when the branch is missing, so a ref literally named
// refs/heads/<branch> could answer: FETCH_HEAD says which one did, in its third
// tab-separated field. The URL that ends the line is not evidence.
func (r *Reader) fetchBranch(ctx context.Context, auth, env []string, remote string) error {
	if _, err := r.gitOutputWith(ctx, auth, env, "fetch", "--depth=1", "--no-tags", remote, "refs/heads/"+r.branch); err != nil {
		return err
	}
	fetched, err := os.ReadFile(filepath.Join(r.localPath, ".git", "FETCH_HEAD")) //nolint:gosec // inside the reader's own checkout
	if err != nil {
		return fmt.Errorf("reading FETCH_HEAD: %w", err)
	}
	if f := strings.SplitN(string(fetched), "\t", 3); len(f) != 3 || !strings.HasPrefix(f[2], "branch '"+r.branch+"' of ") {
		return fmt.Errorf("the remote has no branch %q", r.branch)
	}
	return nil
}

// buildSSHCommand builds the GIT_SSH_COMMAND value used for SSH-based
// clone/fetch. It always pins host-key verification (StrictHostKeyChecking
// yes) against the given known_hosts file — there is no trust-on-first-use
// fallback of any kind.
//
// GlobalKnownHostsFile is neutralised on purpose: UserKnownHostsFile only
// replaces ~/.ssh/known_hosts, while OpenSSH keeps consulting
// /etc/ssh/ssh_known_hosts as well, even under StrictHostKeyChecking=yes. A
// github.com entry that ever lands in the base image would then satisfy
// verification without the pinned file being involved — exactly the trust
// path this pinning exists to close. With both set, the embedded keys are
// the sole source of truth.
//
// git runs GIT_SSH_COMMAND through a shell, so both paths are single-quoted.
// They come from operator-set env vars today, the same trust level as the
// other exec arguments here, but quoting is what makes a path containing a
// space work at all and keeps that trust assumption from being load-bearing.
func buildSSHCommand(sshKeyPath, knownHostsPath string) string {
	return fmt.Sprintf(
		"ssh -i %s -o StrictHostKeyChecking=yes -o UserKnownHostsFile=%s -o GlobalKnownHostsFile=/dev/null",
		shellQuote(sshKeyPath), shellQuote(knownHostsPath),
	)
}

// shellQuote renders s as a single shell word. Embedded single quotes are
// closed, escaped and reopened — the standard POSIX idiom — so any byte
// sequence survives intact and nothing in the path is interpreted.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// resolveKnownHostsPathLocked returns the known_hosts path to use for SSH
// host-key verification. Callers must hold r.mu (refresh() already does,
// for its full duration).
//
// If r.knownHostsPath is explicitly set, it is returned verbatim. Otherwise
// the embedded default (GitHub's published host keys) is written to a fresh
// file created by os.CreateTemp, and the resolved path is cached on the
// Reader so subsequent syncs reuse it without touching disk again.
//
// Two things this deliberately does NOT do, each learned from a review round
// on the PR that introduced it:
//
//   - It does not use a fixed, predictable name in a shared directory. Any
//     other local user could pre-create that name — as a symlink, or as a
//     byte-identical regular file with permissive modes — and thereby keep
//     write access to the very file `ssh -o UserKnownHostsFile=` reads,
//     swapping in their own host key later. Neither O_EXCL nor a content
//     comparison closes that: writing never chmods a file that already
//     exists.
//   - It does not create a directory next to localPath. localPath's parent
//     is not guaranteed writable by this process — in this deployment /data
//     is an emptyDir owned by root while the container runs as uid 1000 —
//     and a Mkdir failure there would permanently break gitops sync on the
//     SSH path.
//
// os.CreateTemp satisfies both: TMPDIR is writable by definition, and the
// name is randomized and created O_EXCL at 0600, so there is nothing to
// pre-create and nothing pre-existing to trust. Because every path is fresh,
// the resolver never reads a file it did not just write, which also removes
// the failure mode where a partially written file wedges every later refresh
// with "exists with unexpected content".
//
// The file is not removed on shutdown, so a process that restarts many times
// leaves one small file per run in TMPDIR. That is the accepted cost of not
// trusting anything already on disk.
func (r *Reader) resolveKnownHostsPathLocked() (string, error) {
	if r.knownHostsPath != "" {
		return r.knownHostsPath, nil
	}
	if r.resolvedKnownHostsPath != "" {
		// Trust the cache only while the file is still there: a tmp reaper
		// can remove it under a long-lived process, and with
		// StrictHostKeyChecking=yes a missing file is a permanent fetch
		// failure (mctl-api#233). Any stat failure, not only "not exist",
		// is treated as unverified and re-materializes.
		if _, err := os.Stat(r.resolvedKnownHostsPath); err == nil {
			return r.resolvedKnownHostsPath, nil
		}
		r.resolvedKnownHostsPath = ""
	}

	f, err := os.CreateTemp("", "mctl-api-known-hosts-*")
	if err != nil {
		return "", fmt.Errorf("creating known_hosts file: %w", err)
	}
	path := f.Name()

	// Close is checked, not deferred away: if Write succeeds but the flush
	// on Close fails (ENOSPC, EIO), the file on disk can be short. Caching
	// the path then would hand ssh a truncated known_hosts and call it
	// successfully materialized — a partial pin is not a pin. The stray
	// file is removed so nothing later mistakes it for a good one.
	if err := writeAndClose(f, githubKnownHosts); err != nil {
		_ = os.Remove(path)
		return "", fmt.Errorf("writing embedded known_hosts to %s: %w", path, err)
	}

	r.resolvedKnownHostsPath = path
	return path, nil
}

// writeAndClose writes b to f and closes it, reporting either failure. The
// close error matters as much as the write error here: it is where a
// buffered write actually reaches the disk.
func writeAndClose(f *os.File, b []byte) error {
	_, writeErr := f.Write(b)
	closeErr := f.Close()
	return errors.Join(writeErr, closeErr)
}

func (r *Reader) runGit(ctx context.Context, extraEnv []string, args ...string) error {
	_, err := r.gitOutput(ctx, extraEnv, args...)
	return err
}

func (r *Reader) gitOutput(ctx context.Context, extraEnv []string, args ...string) ([]byte, error) {
	return r.gitOutputWith(ctx, nil, extraEnv, args...)
}

// gitOutputWith is gitOutput with preArgs (git -c options) placed before the
// subcommand. Only network commands pass the credential through it.
func (r *Reader) gitOutputWith(ctx context.Context, preArgs, extraEnv []string, args ...string) ([]byte, error) {
	fullArgs := append([]string{"-C", r.localPath}, preArgs...)
	fullArgs = append(fullArgs, args...)
	ctx, cancel := context.WithTimeout(ctx, gitCommandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", fullArgs...) //nolint:gosec // args are from trusted config
	cmd.WaitDelay = gitWaitDelay
	cmd.Env = append(os.Environ(), extraEnv...)
	var out []byte
	var err error
	if r.fullHistory && len(args) > 0 && args[0] == "ls-remote" {
		// Only stdout is branch data. A transport warning is not a tip.
		cmd.Stderr = io.Discard
		out, err = cmd.Output()
	} else {
		out, err = cmd.CombinedOutput()
	}
	// Redact the slice itself, not just the error string built from it.
	// Redacting only inside fmt.Errorf makes the guarantee depend on every
	// caller agreeing to ignore the []byte on the error path — true of both
	// callers today, but nothing enforces it, and a future caller that logs
	// the returned output would reintroduce exactly the leak this function
	// exists to prevent. Redacting once, here, makes it structural.
	out = r.redactTokenLocked(out)
	if err != nil {
		return out, fmt.Errorf("%w\n%s", err, bytes.TrimSpace(out))
	}
	return out, nil
}

// redactTokenLocked removes the GitHub token from git's own output before that
// output goes anywhere a human or a log sink can see it.
//
// On the HTTPS branch the token is embedded in the clone/fetch URL as the
// x-access-token password, and git echoes that URL verbatim in several of
// its failure messages — "repository '<url>' not found", "Authentication
// failed for '<url>'". CombinedOutput captures it, the error carries it up,
// and RefreshLoop hands the error straight to slog.Error, which writes the
// live token to the log store in plaintext. Any single failed refresh is
// enough. This is the branch production actually runs.
// Both forms are redacted. The token reaches git inside a URL built by
// url.UserPassword, which percent-encodes anything unsafe in userinfo — so
// what git echoes back is the *encoded* token, and matching only the raw
// bytes would sail straight past it. Current GitHub token formats
// (ghp_/gho_/github_pat_) are alphanumeric plus underscore and encode to
// themselves, which is exactly why this gap is invisible until the day a
// token format changes or a different forge is added. A redactor with a
// known blind spot is worth less than no redactor, because it is trusted.
// The Locked suffix is load-bearing: r.token was write-once in NewReader
// until the credential became a source, and is now assigned at the top of
// every refresh(). Callers must hold r.mu — refresh() holds it for its whole
// duration, which covers every call today. Redacting from RefreshLoop's error
// handler, outside the lock, would be a data race on a live credential.
func (r *Reader) redactTokenLocked(out []byte) []byte {
	if r.token == "" {
		return out
	}
	out = bytes.ReplaceAll(out, []byte(r.token), []byte("***"))
	if encoded := url.UserPassword("x", r.token).String(); len(encoded) > 2 {
		// Strip the "x:" prefix to leave just the encoded password.
		if enc := encoded[2:]; enc != r.token {
			out = bytes.ReplaceAll(out, []byte(enc), []byte("***"))
		}
	}
	return out
}

// ListTenants reads all tenants from the GitOps repo.
func (r *Reader) ListTenants() ([]Tenant, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.listTenantsLocked()
}

// listTenantsLocked is ListTenants for a caller that already holds r.mu for
// reading.
func (r *Reader) listTenantsLocked() ([]Tenant, error) {
	tenantsDir := filepath.Join(r.localPath, "platform-gitops", "tenants")

	entries, err := os.ReadDir(tenantsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading tenants dir: %w", err)
	}

	var tenants []Tenant
	for _, entry := range r.tenantDirs(entries) {
		t, err := r.readTenant(entry.Name())
		if err != nil {
			slog.Warn("failed to read tenant", "name", entry.Name(), "error", err)
			continue
		}
		tenants = append(tenants, *t)
	}
	return tenants, nil
}

// GetTenant reads a single tenant by name.
func (r *Reader) GetTenant(name string) (*Tenant, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.readTenant(name)
}

// CheckoutMaxAge bounds how old the checkout may be when a reader that a
// security decision rests on answers (TenantExists, TenantNames,
// ServiceExists, MemberRoles). The checkout refreshes every minute; an older
// last sync could miss a change made since, so it is an error rather than an
// answer.
const CheckoutMaxAge = 10 * time.Minute

// tenantNameRE is create-tenant's tenant_name pattern (operations registry
// and wft-create-tenant): a single DNS-safe path segment.
var tenantNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

// TenantExists reports whether platform-gitops/tenants/<name> exists in the
// checkout, as a directory or anything else: that path is what create-tenant
// would write. Only "no such file" is absent. Any other stat error, a checkout
// that never synced, or one older than CheckoutMaxAge is an error.
func (r *Reader) TenantExists(name string) (bool, error) {
	if !tenantNameRE.MatchString(name) {
		return false, fmt.Errorf("invalid tenant name %q", name)
	}
	r.mu.RLock()
	defer r.mu.RUnlock()

	if err := r.checkFreshLocked(); err != nil {
		return false, err
	}
	// The pattern already admits one segment only; the containment check
	// keeps that true for the path actually read.
	root := filepath.Clean(filepath.Join(r.localPath, "platform-gitops", "tenants"))
	path := filepath.Clean(filepath.Join(root, name))
	if !filepath.IsLocal(name) || !strings.HasPrefix(path, root+string(os.PathSeparator)) {
		return false, fmt.Errorf("invalid tenant name %q", name)
	}
	_, err := os.Lstat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return false, fmt.Errorf("checking tenant %q: %w", name, err)
}

// AgentDeployProfile is the tenant.profile of a tenant whose deploys go
// through a stored plan and a human grant only (mctl-api#1031,
// mctl-api#1026). The same field selects the egress-off default in the
// tenant chart (mctl-gitops#2624).
const AgentDeployProfile = "agent-deploy"

// profileCovers reports whether the tenant's profile applies to namespace:
// the tenant's own name, and {tenant}-{team} for each of its teams. It is
// wider than the membership ownership of memberRolesFor on purpose: a
// multi-team tenant's own name grants no membership there, but an
// agent-deploy profile must not be escaped by naming it.
func (t *Tenant) profileCovers(namespace string) bool {
	if t.Name == namespace {
		return true
	}
	for _, team := range t.Teams {
		if t.Name+"-"+team.Name == namespace {
			return true
		}
	}
	return false
}

// NamespaceProfile returns tenant.profile of the tenant whose profile covers
// namespace (profileCovers: its own name or one of its {tenant}-{team}
// namespaces). owned=false with a nil error means every tenant was read and
// none covers namespace.
//
// Anything it could not read is an error, never "ordinary": a stale
// checkout, an unreadable tenants directory, a values file that is missing
// or malformed in a directory that could own namespace, two owners, or a
// profile it does not know. A security gate rests on the answer.
func (r *Reader) NamespaceProfile(namespace string) (profile string, owned bool, err error) {
	if namespace == "" {
		return "", false, errors.New("namespace profile: namespace is required")
	}
	r.mu.RLock()
	defer r.mu.RUnlock()

	if err := r.checkFreshLocked(); err != nil {
		return "", false, err
	}

	tenantsDir := filepath.Join(r.localPath, "platform-gitops", "tenants")
	entries, err := os.ReadDir(tenantsDir)
	if err != nil {
		return "", false, fmt.Errorf("reading tenants dir: %w", err)
	}

	owner := ""
	for _, entry := range r.tenantDirs(entries) {
		t, err := r.readTenant(entry.Name())
		if err != nil {
			// A directory with no values file is skipped elsewhere, but here
			// it could be the owner we cannot see: refuse when its name could
			// own namespace, as the tenant itself or as {tenant}-{team}.
			name := entry.Name()
			if !errors.Is(err, fs.ErrNotExist) || name == namespace || strings.HasPrefix(namespace, name+"-") {
				return "", false, fmt.Errorf("reading tenant %q: %w", name, err)
			}
			continue
		}
		if !t.profileCovers(namespace) {
			continue
		}
		if owner != "" {
			return "", false, fmt.Errorf("namespace %q is claimed by tenants %q and %q", namespace, owner, entry.Name())
		}
		owner = entry.Name()
		profile = t.Profile
	}
	if owner == "" {
		return "", false, nil
	}
	switch profile {
	case "", AgentDeployProfile:
		return profile, true, nil
	default:
		return "", false, fmt.Errorf("tenant %q has an unknown profile %q", owner, profile)
	}
}

// checkFreshLocked returns an error unless the checkout has synced within
// CheckoutMaxAge. An answer from a checkout that never synced, or that
// stopped refreshing, is not one a security decision may rest on.
func (r *Reader) checkFreshLocked() error {
	last := r.LastSync()
	if last.IsZero() {
		return errors.New("gitops checkout has never synced")
	}
	if age := time.Since(last); age > CheckoutMaxAge {
		return fmt.Errorf("gitops checkout last synced %s ago (limit %s)", age.Round(time.Second), CheckoutMaxAge)
	}
	return nil
}

// TenantNames returns the name of every entry in platform-gitops/tenants,
// whatever its kind: each is a name create-tenant would treat as taken.
//
// Unlike ListTenants it never skips what it could not read. A checkout that
// never synced or is stale, and a tenants directory that is missing or
// cannot be listed, are errors: the caller decides whether a new tenant name
// collides with an existing one, and "could not list" must not read as
// "there are none".
func (r *Reader) TenantNames() ([]string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if err := r.checkFreshLocked(); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(filepath.Join(r.localPath, "platform-gitops", "tenants"))
	if err != nil {
		return nil, fmt.Errorf("listing tenants: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, nil
}

// ListTenantsStrict is ListTenants for a security decision: a checkout that
// never synced or is stale, a missing or unlistable tenants directory, a
// tenant whose values.yaml cannot be read or parsed, and an empty result are
// all errors, never a shorter list. The identity hook uses it to keep tenant
// member logins out of self-service sign-up.
func (r *Reader) ListTenantsStrict() ([]Tenant, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if err := r.checkFreshLocked(); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(filepath.Join(r.localPath, "platform-gitops", "tenants"))
	if err != nil {
		return nil, fmt.Errorf("listing tenants: %w", err)
	}
	var tenants []Tenant
	for _, e := range r.tenantDirs(entries) {
		t, err := r.readTenant(e.Name())
		if err != nil {
			return nil, fmt.Errorf("reading tenant %q: %w", e.Name(), err)
		}
		tenants = append(tenants, *t)
	}
	if len(tenants) == 0 {
		return nil, errors.New("no tenants in the checkout")
	}
	return tenants, nil
}

// ServiceExists reports whether team has a service named component: a plain
// directory platform-gitops/services/<team>/<component> holding a regular
// values.yaml. That directory is what the apps ApplicationSet turns into the
// Argo CD Application <team>-<component>, so it is the record of which
// Applications a tenant's service operations may act on.
//
// Only a path that does not exist is (false, nil). A checkout that never
// synced or is stale, a symlink or other non-plain entry on the path, and any
// other stat error are errors, so a failed read cannot pass for "absent" and
// still less for "present".
func (r *Reader) ServiceExists(team, component string) (bool, error) {
	if !serviceNameRe.MatchString(team) || !serviceNameRe.MatchString(component) {
		return false, fmt.Errorf("invalid team or component name %q/%q", team, component)
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if err := r.checkFreshLocked(); err != nil {
		return false, err
	}

	path, err := r.statServiceFileLocked(team, component, "values.yaml")
	if err != nil {
		return false, fmt.Errorf("checking service %s/%s: %w", team, component, err)
	}
	return path != "", nil
}

// statServiceFileLocked walks platform-gitops/services/<team>/<component>/
// <file> with Lstat and returns the file's path, or "" when a path element
// below the services directory does not exist. Every directory on the path
// must be a plain directory and the file a regular file: a symlink or any
// other kind of entry is an error, as is the services directory itself
// missing (a broken checkout, not a missing service) and any other stat
// error. Names must already be validated. The caller holds r.mu.
func (r *Reader) statServiceFileLocked(team, component, file string) (string, error) {
	services := filepath.Join(r.localPath, "platform-gitops", "services")
	steps := []struct {
		path string
		dir  bool
	}{
		{services, true},
		{filepath.Join(services, team), true},
		{filepath.Join(services, team, component), true},
		{filepath.Join(services, team, component, file), false},
	}
	for i, st := range steps {
		info, err := os.Lstat(st.path)
		if errors.Is(err, fs.ErrNotExist) && i > 0 {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		if st.dir && !info.IsDir() || !st.dir && !info.Mode().IsRegular() {
			return "", fmt.Errorf("%s is not a plain %s", st.path, map[bool]string{true: "directory", false: "file"}[st.dir])
		}
	}
	return steps[len(steps)-1].path, nil
}

// MemberRoles returns the members[].role values under which login is a
// member of namespace (a tenant name, or {tenant}-{team} for a multi-team
// tenant), exactly as written in the tenant's values.yaml: one list per
// members list that names the login (see Tenant.memberRoles for why they
// are not merged). An empty result with a nil error means the checkout was
// read and login is not a member.
//
// Unlike ListTenants, it never skips what it could not read. A checkout that
// never synced or is older than CheckoutMaxAge, a tenants directory that
// cannot be listed, a values.yaml that cannot be read or parsed, and a
// namespace two tenants both claim are all errors: "could not read the
// role" must never come back looking like "not a member", and still less
// like a role. Only a tenant directory with no values.yaml is skipped,
// because that is not a tenant.
func (r *Reader) MemberRoles(namespace, login string) ([][]string, error) {
	if namespace == "" || login == "" {
		return nil, errors.New("member roles: namespace and login are required")
	}
	return r.memberRolesMatching(namespace, matchLogin(login))
}

// memberRolesMatching is MemberRoles for any member key read from disk. It
// never looks at the principal keys (see Tenant.principalErr); the
// principal-keyed read is principalSnapshot.memberRolesForPrincipal.
func (r *Reader) memberRolesMatching(namespace string, match memberMatcher) ([][]string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if err := r.checkFreshLocked(); err != nil {
		return nil, err
	}

	tenantsDir := filepath.Join(r.localPath, "platform-gitops", "tenants")
	entries, err := os.ReadDir(tenantsDir)
	if err != nil {
		return nil, fmt.Errorf("reading tenants dir: %w", err)
	}

	var roles [][]string
	owner := ""
	for _, entry := range r.tenantDirs(entries) {
		t, err := r.readTenant(entry.Name())
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("reading tenant %q: %w", entry.Name(), err)
		}
		found, owns := t.memberRolesFor(namespace, match)
		if !owns {
			continue
		}
		if owner != "" {
			return nil, fmt.Errorf("namespace %q is claimed by tenants %q and %q", namespace, owner, entry.Name())
		}
		owner = entry.Name()
		roles = found
	}
	return roles, nil
}

// tenantDirs returns the entries of a platform-gitops/tenants listing that
// can be tenants: directories whose name passes tenantNamePattern. A
// directory whose name fails the allowlist (_template, .archive, Old-Tenant)
// can never be a tenant, so a scan skips it instead of failing every scan
// with ErrInvalidTenantName. A directory whose name passes is returned even
// when its values.yaml is unreadable or corrupt: that error must surface.
// Names come from os.ReadDir and are single path segments, so the strict
// request-path check in readTenant stays for GetTenant. The skip is counted
// in tenantDirsSkipped and logged once per distinct set of names.
func (r *Reader) tenantDirs(entries []os.DirEntry) []os.DirEntry {
	var out []os.DirEntry
	var skipped []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if !tenantNamePattern.MatchString(e.Name()) {
			skipped = append(skipped, e.Name())
			continue
		}
		out = append(out, e)
	}
	tenantDirsSkipped.Set(float64(len(skipped)))
	if len(skipped) > 0 {
		sig := strings.Join(skipped, "\x00")
		if prev, _ := r.skippedDirsWarned.Load().(string); prev != sig {
			r.skippedDirsWarned.Store(sig)
			const maxNames = 10
			shown := skipped
			if len(shown) > maxNames {
				shown = shown[:maxNames]
			}
			slog.Warn("skipping directories under platform-gitops/tenants whose names are not valid tenant names",
				"count", len(skipped), "names", shown)
		}
	}
	return out
}

// tenantNamePattern is the allowlist for a tenant directory name. It is
// matched against the whole name, anchored with \z so a trailing newline is
// rejected.
var tenantNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*\z`)

// ErrInvalidTenantName is returned by readTenant for a name that is not a
// valid tenant directory name. It deliberately does not wrap fs.ErrNotExist:
// callers that skip a directory without values.yaml must not skip this.
var ErrInvalidTenantName = errors.New("invalid tenant name")

func (r *Reader) readTenant(name string) (*Tenant, error) {
	// name reaches filepath.Join, which cleans ".." upward instead of
	// refusing it. Reject, never sanitize (mctl-api#232).
	if !tenantNamePattern.MatchString(name) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidTenantName, name)
	}
	valuesPath := filepath.Join(r.localPath, "platform-gitops", "tenants", name, "values.yaml")
	data, err := os.ReadFile(valuesPath) //nolint:gosec // path built from trusted repo root
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", valuesPath, err)
	}

	return parseTenant(data, name, valuesPath)
}

func parseTenant(data []byte, name, valuesPath string) (*Tenant, error) {
	var raw struct {
		Tenant struct {
			Name         string `yaml:"name"`
			DisplayName  string `yaml:"displayName"`
			Description  string `yaml:"description"`
			ContactEmail string `yaml:"contactEmail"`
			Profile      string `yaml:"profile"`
			Members      []struct {
				UserID      string `yaml:"userId"`
				PrincipalID string `yaml:"principalId"`
				Role        string `yaml:"role"`
			} `yaml:"members"`
			Teams []struct {
				Name        string `yaml:"name"`
				DisplayName string `yaml:"displayName"`
				Members     []struct {
					UserID      string `yaml:"userId"`
					PrincipalID string `yaml:"principalId"`
					Role        string `yaml:"role"`
				} `yaml:"members"`
			} `yaml:"teams"`
			Quotas     map[string]string `yaml:"quotas"`
			Networking struct {
				AllowIntraNamespace bool `yaml:"allowIntraNamespace"`
				AllowClusterEgress  bool `yaml:"allowClusterEgress"`
				AllowInternetEgress bool `yaml:"allowInternetEgress"`
			} `yaml:"networking"`
		} `yaml:"tenant"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", valuesPath, err)
	}

	t := &Tenant{
		Name:         raw.Tenant.Name,
		DisplayName:  raw.Tenant.DisplayName,
		Description:  raw.Tenant.Description,
		ContactEmail: raw.Tenant.ContactEmail,
		Profile:      raw.Tenant.Profile,
		Quotas:       raw.Tenant.Quotas,
		Networking: map[string]bool{
			"allowIntraNamespace": raw.Tenant.Networking.AllowIntraNamespace,
			"allowClusterEgress":  raw.Tenant.Networking.AllowClusterEgress,
			"allowInternetEgress": raw.Tenant.Networking.AllowInternetEgress,
		},
	}
	if t.Name == "" {
		t.Name = name
	}
	for _, m := range raw.Tenant.Members {
		t.Members = append(t.Members, TenantMember{UserID: m.UserID, PrincipalID: m.PrincipalID, Role: m.Role})
	}
	for _, team := range raw.Tenant.Teams {
		tm := Team{Name: team.Name, DisplayName: team.DisplayName}
		for _, m := range team.Members {
			tm.Members = append(tm.Members, TenantMember{UserID: m.UserID, PrincipalID: m.PrincipalID, Role: m.Role})
		}
		t.Teams = append(t.Teams, tm)
	}
	t.principalErr = t.validatePrincipalKeys()
	return t, nil
}

// ListServices reads all deployed services from the GitOps repo.
func (r *Reader) ListServices(teamFilter string) ([]Service, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	servicesDir := filepath.Join(r.localPath, "platform-gitops", "services")

	teamDirs, err := os.ReadDir(servicesDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading services dir: %w", err)
	}

	var services []Service
	for _, teamDir := range teamDirs {
		if !teamDir.IsDir() {
			continue
		}
		team := teamDir.Name()
		if teamFilter != "" && team != teamFilter {
			continue
		}

		appDirs, err := os.ReadDir(filepath.Join(servicesDir, team))
		if err != nil {
			continue
		}

		for _, appDir := range appDirs {
			if !appDir.IsDir() {
				continue
			}
			svc, err := r.readService(team, appDir.Name())
			if err != nil {
				slog.Warn("failed to read service", "team", team, "app", appDir.Name(), "error", err)
				continue
			}
			services = append(services, *svc)
		}
	}
	return services, nil
}

// GetService reads a single service.
func (r *Reader) GetService(team, app string) (*Service, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.readService(team, app)
}

func (r *Reader) readService(team, app string) (*Service, error) {
	valuesPath := filepath.Join(r.localPath, "platform-gitops", "services", team, app, "values.yaml")
	data, err := os.ReadFile(valuesPath) //nolint:gosec // path built from trusted repo root
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", valuesPath, err)
	}

	var raw map[string]interface{}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", valuesPath, err)
	}

	svc := &Service{
		Team: team,
		Name: app,
	}

	if image, ok := raw["image"].(map[string]interface{}); ok {
		if tag, ok := image["tag"].(string); ok {
			svc.ImageTag = tag
		}
	}
	// Host: prefer top-level (legacy), then ingress.hosts[0] which is what
	// the base-service chart actually consumes. Without this fallback the
	// field always rendered empty since deploy-service writes the host into
	// `ingress.hosts`, not the top level.
	if host, ok := raw["host"].(string); ok && host != "" {
		svc.Host = host
	} else if ingress, ok := raw["ingress"].(map[string]interface{}); ok {
		if hosts, ok := ingress["hosts"].([]interface{}); ok && len(hosts) > 0 {
			switch v := hosts[0].(type) {
			case string:
				svc.Host = v
			case map[string]interface{}:
				// Some charts use the long form: {host: foo, paths: [...]}
				if h, ok := v["host"].(string); ok {
					svc.Host = h
				}
			}
		}
	}
	// Port: prefer top-level (legacy), then service.port (nested) which is
	// what the base-service chart's Service template reads.
	if port, ok := raw["port"]; ok && port != nil {
		svc.Port = fmt.Sprintf("%v", port)
	} else if service, ok := raw["service"].(map[string]interface{}); ok {
		if port, ok := service["port"]; ok && port != nil {
			svc.Port = fmt.Sprintf("%v", port)
		}
	}
	if _, ok := raw["dbSecret"]; ok {
		svc.HasDatabase = true
	}

	// Detect component type from values.
	content := string(data)
	if strings.Contains(content, "worker-service") {
		svc.ComponentType = "worker-service"
	} else {
		svc.ComponentType = "base-service"
	}

	return svc, nil
}

// GetTenantsForUser returns the list of namespace names a GitHub user has access to.
// For legacy tenants (no teams): returns the tenant name.
// For multi-team tenants: returns compound names ({tenant}-{team}) for teams the user belongs to.
// Implements auth.TenantResolver.
func (r *Reader) GetTenantsForUser(login string) ([]string, error) {
	tenants, err := r.ListTenants()
	if err != nil {
		return nil, err
	}
	return userNamespaces(tenants, login), nil
}

// TryGetTenantsForUser is GetTenantsForUser without waiting: if a refresh
// holds (or is waiting for) the write lock, it returns ok=false at once
// instead of blocking behind the git subprocesses refresh() runs under that
// lock. Auth resolves groups on every request (mctl-api#411), and must not
// stall all authentication while a fetch is in flight or hung; it falls back
// to the session's own groups when ok is false.
func (r *Reader) TryGetTenantsForUser(login string) (namespaces []string, ok bool, err error) {
	if !r.mu.TryRLock() {
		return nil, false, nil
	}
	defer r.mu.RUnlock()
	tenants, err := r.listTenantsLocked()
	if err != nil {
		return nil, true, err
	}
	return userNamespaces(tenants, login), true, nil
}

func userNamespaces(tenants []Tenant, login string) []string {
	var result []string
	for i := range tenants {
		result = append(result, tenants[i].UserNamespaces(login)...)
	}
	return result
}

// LastSync returns the time of the last successful repo sync, or the zero
// time if the repo has never synced. It takes no lock, so it never waits on
// an in-progress refresh.
func (r *Reader) LastSync() time.Time {
	ns := r.lastSync.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// Revision returns the commit the checkout is on, as the last refresh
// recorded it.
func (r *Reader) Revision() (string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.revisionLocked()
}

func (r *Reader) revisionLocked() (string, error) {
	if r.head == "" {
		return "", errors.New("no checkout revision: the repository has not been synced")
	}
	return r.head, nil
}

// ReadFiles reads top-level files of the checkout together with the commit
// they came from. Holding the read lock across all of them means a refresh
// cannot land in between: the files and the revision are one checkout.
// Names are plain file names; anything with a path separator is refused.
func (r *Reader) ReadFiles(names ...string) (map[string][]byte, string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rev, err := r.revisionLocked()
	if err != nil {
		return nil, "", err
	}
	out := make(map[string][]byte, len(names))
	for _, name := range names {
		if name == "" || name != filepath.Base(name) || name == "." || name == ".." {
			return nil, "", fmt.Errorf("invalid file name %q", name)
		}
		path := filepath.Join(r.localPath, name)
		// A committed symlink would otherwise be followed out of the checkout.
		if info, err := os.Lstat(path); err != nil {
			return nil, "", err
		} else if !info.Mode().IsRegular() {
			return nil, "", fmt.Errorf("%s is not a regular file", name)
		}
		data, err := os.ReadFile(path) //nolint:gosec // plain file name, regular file inside the checkout
		if err != nil {
			return nil, "", err
		}
		out[name] = data
	}
	return out, rev, nil
}

// ServiceValuesAt reads platform-gitops/services/<team>/<component>/values.yaml,
// the component's github.com/source-repo annotation and the checkout's
// commit under one read lock, so all three are one checkout: a refresh
// cannot land between them.
//
// exists=false (with a nil error) is the one documented absence: a path
// element below the services directory does not exist. sourceRepo is ""
// when the checkout was read and the component carries no annotation. A
// checkout that never synced or is stale, a missing services directory, a
// symlink or non-plain entry on the path, an unreadable file or annotation
// are errors, never an absence: a failed read must not pass for "this
// service does not exist yet".
func (r *Reader) ServiceValuesAt(team, component string) (data []byte, sourceRepo string, exists bool, rev string, err error) {
	if !serviceNameRe.MatchString(team) || !serviceNameRe.MatchString(component) {
		return nil, "", false, "", fmt.Errorf("invalid team or component name %q/%q", team, component)
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if err := r.checkFreshLocked(); err != nil {
		return nil, "", false, "", err
	}
	rev, err = r.revisionLocked()
	if err != nil {
		return nil, "", false, "", err
	}
	path, err := r.statServiceFileLocked(team, component, "values.yaml")
	if err != nil {
		return nil, "", false, "", fmt.Errorf("checking service %s/%s: %w", team, component, err)
	}
	if path == "" {
		return nil, "", false, rev, nil
	}
	data, err = os.ReadFile(path) //nolint:gosec // validated names, regular file inside the checkout
	if err != nil {
		return nil, "", false, "", fmt.Errorf("reading values of %s/%s: %w", team, component, err)
	}
	sourceRepo, err = r.sourceRepoLocked(team, component)
	if err != nil && !errors.Is(err, ErrSourceRepoNotRegistered) {
		return nil, "", false, "", err
	}
	return data, sourceRepo, true, rev, nil
}

// BaseServiceChartValuesAt reads platform-gitops/helm-charts/base-service/
// values.yaml, the defaults every service's values are rendered over, from
// the checkout at rev. A checkout now at another revision is an error, so
// the defaults and the service values read by ServiceValuesAt are one
// commit. Unlike a service, the chart has no documented absence: a missing
// file, a symlink or non-plain entry on the path, a stale or never-synced
// checkout are all errors.
func (r *Reader) BaseServiceChartValuesAt(rev string) ([]byte, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if err := r.checkFreshLocked(); err != nil {
		return nil, err
	}
	head, err := r.revisionLocked()
	if err != nil {
		return nil, err
	}
	if rev == "" || head != rev {
		return nil, fmt.Errorf("base-service chart: checkout is at %q, not %q", head, rev)
	}
	path := r.localPath
	for i, name := range []string{"platform-gitops", "helm-charts", "base-service", "values.yaml"} {
		path = filepath.Join(path, name)
		info, err := os.Lstat(path)
		if err != nil {
			return nil, fmt.Errorf("base-service chart: %w", err)
		}
		if last := i == 3; last && !info.Mode().IsRegular() || !last && !info.IsDir() {
			return nil, fmt.Errorf("base-service chart: %s is not a plain entry", path)
		}
	}
	data, err := os.ReadFile(path) //nolint:gosec // fixed path, regular file inside the checkout
	if err != nil {
		return nil, fmt.Errorf("base-service chart: %w", err)
	}
	return data, nil
}

// ErrSourceRepoNotRegistered is ComponentSourceRepo's answer when the
// checkout was read and the component, its catalog-info.yaml or the
// github.com/source-repo annotation is absent. Every other error means the
// binding could not be read, which is not the same thing.
var ErrSourceRepoNotRegistered = errors.New("component has no registered source repository")

// sourceRepoAnnotation is written into catalog-info.yaml from dockerfile_repo
// by deploy-service's onboard action (argo-workflows/file-templates/
// catalog-info.yaml.tpl).
const sourceRepoAnnotation = "github.com/source-repo"

var serviceNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// ComponentSourceRepo returns the "owner/repo" registered for team/component:
// the github.com/source-repo annotation of
// platform-gitops/services/<team>/<component>/catalog-info.yaml
// (mctl-api#530). It is the record a CI token's repository is checked
// against, so it fails closed: a checkout that cannot be read, a symlink or
// non-regular entry anywhere on the path, or a file that does not parse is
// an error; only a read checkout without the component, the file or the
// annotation is ErrSourceRepoNotRegistered.
func (r *Reader) ComponentSourceRepo(team, component string) (string, error) {
	if !serviceNameRe.MatchString(team) || !serviceNameRe.MatchString(component) {
		return "", fmt.Errorf("invalid team or component name %q/%q", team, component)
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if _, err := r.revisionLocked(); err != nil {
		return "", fmt.Errorf("gitops checkout unavailable: %w", err)
	}

	return r.sourceRepoLocked(team, component)
}

// sourceRepoLocked reads the source-repo annotation of one component. The
// caller holds the read lock and has checked the checkout revision.
func (r *Reader) sourceRepoLocked(team, component string) (string, error) {
	path, err := r.statServiceFileLocked(team, component, "catalog-info.yaml")
	if err != nil {
		return "", err
	}
	if path == "" {
		return "", ErrSourceRepoNotRegistered
	}

	data, err := os.ReadFile(path) //nolint:gosec // validated names, regular file inside the checkout
	if err != nil {
		return "", err
	}
	var doc struct {
		Metadata struct {
			Annotations map[string]string `yaml:"annotations"`
		} `yaml:"metadata"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return "", fmt.Errorf("parsing catalog-info.yaml of %s/%s: %w", team, component, err)
	}
	repo := strings.TrimSpace(doc.Metadata.Annotations[sourceRepoAnnotation])
	if repo == "" {
		return "", ErrSourceRepoNotRegistered
	}
	return repo, nil
}

// SourceRepoBinding is one service built from a repository.
type SourceRepoBinding struct {
	Tenant  string `json:"tenant"`
	Service string `json:"service"`
}

// ServicesBySourceRepo returns every service whose catalog-info.yaml names
// repo (case-insensitive) as its source repository, sorted by tenant and
// service. It fails closed: an unreadable checkout, services directory,
// team or app directory, or catalog-info.yaml is an error, never a skipped
// entry. Only a missing catalog-info.yaml or annotation is skipped.
func (r *Reader) ServicesBySourceRepo(repo string) ([]SourceRepoBinding, error) {
	repo = strings.TrimSpace(repo)
	if repo == "" {
		return nil, errors.New("repository is required")
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if _, err := r.revisionLocked(); err != nil {
		return nil, fmt.Errorf("gitops checkout unavailable: %w", err)
	}
	services := filepath.Join(r.localPath, "platform-gitops", "services")
	teams, err := readPlainDirs(services)
	if err != nil {
		return nil, err
	}
	out := []SourceRepoBinding{}
	for _, team := range teams {
		apps, err := readPlainDirs(filepath.Join(services, team))
		if err != nil {
			return nil, err
		}
		for _, app := range apps {
			got, err := r.sourceRepoLocked(team, app)
			if errors.Is(err, ErrSourceRepoNotRegistered) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if strings.EqualFold(got, repo) {
				out = append(out, SourceRepoBinding{Tenant: team, Service: app})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Tenant != out[j].Tenant {
			return out[i].Tenant < out[j].Tenant
		}
		return out[i].Service < out[j].Service
	})
	return out, nil
}

// readPlainDirs lists dir and requires every entry to be a plain directory
// with a valid service name.
func readPlainDirs(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() || e.Type()&fs.ModeSymlink != 0 {
			return nil, fmt.Errorf("%s/%s is not a plain directory", dir, e.Name())
		}
		if !serviceNameRe.MatchString(e.Name()) {
			return nil, fmt.Errorf("%s/%s is not a valid name", dir, e.Name())
		}
		names = append(names, e.Name())
	}
	return names, nil
}

// ListPlatformSkills reads all platform-wide skills from
// platform-gitops/platform-skills/catalog.
func (r *Reader) ListPlatformSkills() ([]PlatformSkill, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.listPlatformSkillsLocked()
}

func (r *Reader) listPlatformSkillsLocked() ([]PlatformSkill, error) {
	dir := filepath.Join(r.localPath, "platform-gitops", "platform-skills", "catalog")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []PlatformSkill{}, nil
		}
		return nil, fmt.Errorf("reading %s: %w", dir, err)
	}

	out := make([]PlatformSkill, 0, len(entries))
	seen := make(map[string]string, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		skill, err := r.readPlatformSkillLocked(entry.Name())
		if err != nil {
			return nil, err
		}
		if previous, ok := seen[skill.Metadata.Name]; ok {
			return nil, fmt.Errorf("duplicate platform skill name %q in %s and %s", skill.Metadata.Name, previous, entry.Name())
		}
		seen[skill.Metadata.Name] = entry.Name()
		out = append(out, *skill)
	}
	return out, nil
}

// GetPlatformSkill reads one platform-wide skill by name. The catalog
// directory name is enforced to match the metadata name at publish time
// (see validatePlatformSkillMetadata), so name can be used directly as the
// directory to read.
func (r *Reader) GetPlatformSkill(name string) (*PlatformSkill, string, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	skill, err := r.readPlatformSkillLocked(name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, "", fmt.Errorf("platform skill not found: %s: %w", name, fs.ErrNotExist)
		}
		return nil, "", err
	}
	contentPath := filepath.Join(r.localPath, "platform-gitops", "platform-skills", "catalog", name, "SKILL.md")
	data, err := os.ReadFile(contentPath) //nolint:gosec // path is constrained to catalog root
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, "", fmt.Errorf("platform skill not found: %s: %w", name, fs.ErrNotExist)
		}
		return nil, "", fmt.Errorf("reading %s: %w", contentPath, err)
	}
	return skill, string(data), nil
}

func (r *Reader) readPlatformSkillLocked(dirName string) (*PlatformSkill, error) {
	base := filepath.Join(r.localPath, "platform-gitops", "platform-skills", "catalog", dirName)
	metadataPath := filepath.Join(base, "metadata.yaml")
	data, err := os.ReadFile(metadataPath) //nolint:gosec // path is constrained to catalog root
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", metadataPath, err)
	}
	var meta PlatformSkillMetadata
	if err := yaml.Unmarshal(data, &meta); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", metadataPath, err)
	}
	if err := validatePlatformSkillMetadata(dirName, meta); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", metadataPath, err)
	}

	skill := &PlatformSkill{Metadata: meta}
	if info, err := os.Stat(filepath.Join(base, "SKILL.md")); err == nil {
		skill.HasContent = true
		skill.Size = info.Size()
		skill.LastModified = info.ModTime().UTC()
	}
	return skill, nil
}

func validatePlatformSkillMetadata(dirName string, meta PlatformSkillMetadata) error {
	if meta.Name == "" {
		return fmt.Errorf("name is required")
	}
	if meta.Name != dirName {
		return fmt.Errorf("name %q must match catalog directory %q", meta.Name, dirName)
	}
	if !validPlatformSkillName(meta.Name) {
		return fmt.Errorf("name must be kebab-case")
	}
	if meta.Title == "" {
		return fmt.Errorf("title is required")
	}
	if meta.Description == "" {
		return fmt.Errorf("description is required")
	}
	if !oneOf(meta.Visibility, "public", "tenant", "admin", "platform-internal") {
		return fmt.Errorf("visibility must be one of public, tenant, admin, platform-internal")
	}
	if !oneOf(meta.Status, "draft", "active", "deprecated") {
		return fmt.Errorf("status must be one of draft, active, deprecated")
	}
	if meta.Owner == "" {
		return fmt.Errorf("owner is required")
	}
	return nil
}

func validPlatformSkillName(name string) bool {
	if len(name) < 2 || len(name) > 64 {
		return false
	}
	first := name[0]
	if (first < 'a' || first > 'z') && (first < '0' || first > '9') {
		return false
	}
	last := name[len(name)-1]
	if (last < 'a' || last > 'z') && (last < '0' || last > '9') {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return false
	}
	return true
}

func oneOf(value string, allowed ...string) bool {
	for _, item := range allowed {
		if value == item {
			return true
		}
	}
	return false
}

// ListPlatformTenantBindings reads tenant skill bindings.
func (r *Reader) ListPlatformTenantBindings() ([]PlatformSkillBinding, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.listPlatformBindingsLocked("tenants")
}

// ListPlatformRoleBindings reads role skill bindings.
func (r *Reader) ListPlatformRoleBindings() ([]PlatformSkillBinding, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.listPlatformBindingsLocked("roles")
}

func (r *Reader) listPlatformBindingsLocked(kind string) ([]PlatformSkillBinding, error) {
	dir := filepath.Join(r.localPath, "platform-gitops", "platform-skills", "bindings", kind)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []PlatformSkillBinding{}, nil
		}
		return nil, fmt.Errorf("reading %s: %w", dir, err)
	}
	out := make([]PlatformSkillBinding, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		data, err := os.ReadFile(path) //nolint:gosec // path is constrained to bindings root
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", path, err)
		}
		var binding PlatformSkillBinding
		if err := yaml.Unmarshal(data, &binding); err != nil {
			return nil, fmt.Errorf("parsing %s: %w", path, err)
		}
		if kind == "tenants" && binding.Tenant == "" {
			return nil, fmt.Errorf("invalid %s: tenant is required", path)
		}
		if kind == "roles" && binding.Role == "" {
			return nil, fmt.Errorf("invalid %s: role is required", path)
		}
		out = append(out, binding)
	}
	return out, nil
}

// GetPlatformPolicy reads platform-skills/policy.yaml. Missing policy is empty.
func (r *Reader) GetPlatformPolicy() (*PlatformSkillPolicy, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	path := filepath.Join(r.localPath, "platform-gitops", "platform-skills", "policy.yaml")
	data, err := os.ReadFile(path) //nolint:gosec // path is constrained to platform-skills root
	if err != nil {
		if os.IsNotExist(err) {
			return &PlatformSkillPolicy{}, nil
		}
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	var policy PlatformSkillPolicy
	if err := yaml.Unmarshal(data, &policy); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	return &policy, nil
}

// maxHumanInputRequestBytes caps one request.json. mctl-agents reads the
// file through the GitHub contents API, which only inlines files up to
// 1 MB; anything larger is malformed on that side too.
const maxHumanInputRequestBytes = 1 << 20

// HumanInputRequestFile is one sealed HumanInputRequest document as it sits
// in gitops (mctl-agents ADR 013): the raw bytes plus where it was found.
// The content is NOT validated here -- humaninput.ParseRequest does that.
type HumanInputRequestFile struct {
	// Service is the target repository name (agents-state/<service>).
	Service string
	// Proposal is the proposal directory (issue-<N>-<slug>).
	Proposal string
	Raw      []byte
}

// ListHumanInputRequests returns every
// platform-gitops/agents-state/<service>/proposals/<proposal>/human-input/request.json.
// There is at most one per proposal (a re-asking investigator overwrites it),
// and an answered request is not removed, so this is the set of requests
// that EXIST, not the set that are pending -- only the owning workflow
// knows that.
func (r *Reader) ListHumanInputRequests() ([]HumanInputRequestFile, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	root := filepath.Join(r.localPath, "platform-gitops", "agents-state")
	services, err := os.ReadDir(root)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading %s: %w", root, err)
	}
	var out []HumanInputRequestFile
	for _, svc := range services {
		if !svc.IsDir() || strings.HasPrefix(svc.Name(), ".") {
			continue
		}
		proposalsDir := filepath.Join(root, svc.Name(), "proposals")
		proposals, err := os.ReadDir(proposalsDir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("reading %s: %w", proposalsDir, err)
		}
		for _, p := range proposals {
			if !p.IsDir() || strings.HasPrefix(p.Name(), ".") {
				continue
			}
			// Directory entries are Lstat'ed, so a symlinked service or
			// proposal directory already fails IsDir above. The human-input
			// directory and the file are checked the same way here: a
			// symlink in either could point anywhere on the API's
			// filesystem, and a sealed request is always a regular file in a
			// real directory.
			hiDir := filepath.Join(proposalsDir, p.Name(), "human-input")
			if dirInfo, err := os.Lstat(hiDir); err != nil || !dirInfo.IsDir() {
				if err == nil {
					slog.Warn("gitops: skipping non-directory human-input path", "path", hiDir)
				} else if !os.IsNotExist(err) {
					return nil, fmt.Errorf("stat %s: %w", hiDir, err)
				}
				continue
			}
			path := filepath.Join(hiDir, "request.json")
			info, err := os.Lstat(path)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				return nil, fmt.Errorf("stat %s: %w", path, err)
			}
			if !info.Mode().IsRegular() {
				slog.Warn("gitops: skipping non-regular human-input request", "path", path)
				continue
			}
			if info.Size() > maxHumanInputRequestBytes {
				slog.Warn("gitops: skipping oversized human-input request", "path", path, "bytes", info.Size())
				continue
			}
			data, err := os.ReadFile(path) //nolint:gosec // path built from directory entries under the clone
			if err != nil {
				return nil, fmt.Errorf("reading %s: %w", path, err)
			}
			out = append(out, HumanInputRequestFile{Service: svc.Name(), Proposal: p.Name(), Raw: data})
		}
	}
	return out, nil
}
