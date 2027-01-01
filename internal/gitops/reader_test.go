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
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func setupTempRepo(t *testing.T) (string, *Reader) {
	t.Helper()
	dir := t.TempDir()
	r := &Reader{localPath: dir}
	return dir, r
}

func writeTenantYAML(t *testing.T, dir, name, content string) {
	t.Helper()
	tenantDir := filepath.Join(dir, "platform-gitops", "tenants", name)
	if err := os.MkdirAll(tenantDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tenantDir, "values.yaml"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeServiceYAML(t *testing.T, dir, team, app, content string) {
	t.Helper()
	svcDir := filepath.Join(dir, "platform-gitops", "services", team, app)
	if err := os.MkdirAll(svcDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(svcDir, "values.yaml"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writePlatformSkill(t *testing.T, dir, name, metadata, content string) {
	t.Helper()
	skillDir := filepath.Join(dir, "platform-gitops", "platform-skills", "catalog", name)
	if err := os.MkdirAll(skillDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "metadata.yaml"), []byte(metadata), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...) //nolint:gosec // test arguments are fixed by the test
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, bytes.TrimSpace(out))
	}
	return string(out)
}

func commitAll(t *testing.T, dir, message string) string {
	t.Helper()
	runGit(t, dir, "add", ".")
	runGit(t, dir, "commit", "-m", message)
	return runGit(t, dir, "rev-parse", "--short", "HEAD")
}

func TestRefreshResetsDivergedCache(t *testing.T) {
	root := t.TempDir()
	remote := filepath.Join(root, "remote.git")
	work := filepath.Join(root, "work")
	cache := filepath.Join(root, "cache")

	runGit(t, root, "init", "--bare", remote)
	runGit(t, root, "clone", remote, work)
	runGit(t, work, "checkout", "-b", "main")
	runGit(t, work, "config", "user.email", "test@example.com")
	runGit(t, work, "config", "user.name", "Test User")

	writeTenantYAML(t, work, "alpha", `tenant: {name: alpha, quotas: {}}`)
	commitAll(t, work, "initial tenant")
	runGit(t, work, "push", "origin", "main")

	r := &Reader{
		repoURL:   remote,
		branch:    "main",
		localPath: cache,
	}
	if err := r.refresh(context.Background()); err != nil {
		t.Fatalf("initial refresh: %v", err)
	}

	runGit(t, cache, "config", "user.email", "cache@example.com")
	runGit(t, cache, "config", "user.name", "Cache User")
	writeTenantYAML(t, cache, "local-only", `tenant: {name: local-only, quotas: {}}`)
	commitAll(t, cache, "local divergent commit")

	writeTenantYAML(t, work, "nfc", `
tenant:
  name: nfc
  quotas: {}
  members:
    - userId: WannaBeGeekster
      role: owner
`)
	remoteHead := commitAll(t, work, "add nfc tenant")
	runGit(t, work, "push", "origin", "main")

	if err := r.refresh(context.Background()); err != nil {
		t.Fatalf("refresh after divergence: %v", err)
	}

	gotHead := strings.TrimSpace(runGit(t, cache, "rev-parse", "--short", "HEAD"))
	if gotHead != strings.TrimSpace(remoteHead) {
		t.Fatalf("cache HEAD = %q, want remote HEAD %q", gotHead, remoteHead)
	}
	if _, err := os.Stat(filepath.Join(cache, "platform-gitops", "tenants", "local-only")); !os.IsNotExist(err) {
		t.Fatalf("local-only tenant should be removed after cache reset, stat err=%v", err)
	}
	tenant, err := r.GetTenant("nfc")
	if err != nil {
		t.Fatalf("GetTenant(nfc): %v", err)
	}
	if tenant.Name != "nfc" || len(tenant.Members) != 1 || tenant.Members[0].UserID != "WannaBeGeekster" {
		t.Fatalf("unexpected nfc tenant: %+v", tenant)
	}
}

func TestReadTenant(t *testing.T) {
	dir, r := setupTempRepo(t)
	writeTenantYAML(t, dir, "billing", `
tenant:
  name: billing
  displayName: Billing Team
  description: Handles payments
  contactEmail: billing@example.com
  quotas:
    cpu: "2"
    memory: 4Gi
  members:
    - userId: alice
      role: admin
    - userId: bob
`)
	tenant, err := r.readTenant("billing")
	if err != nil {
		t.Fatalf("readTenant: %v", err)
	}
	if tenant.Name != "billing" {
		t.Errorf("name: got %q, want billing", tenant.Name)
	}
	if tenant.DisplayName != "Billing Team" {
		t.Errorf("displayName: got %q", tenant.DisplayName)
	}
	if tenant.Quotas["cpu"] != "2" {
		t.Errorf("quota cpu: got %q", tenant.Quotas["cpu"])
	}
	if len(tenant.Members) != 2 {
		t.Errorf("members: got %d, want 2", len(tenant.Members))
	}
}

func TestReadTenant_missing(t *testing.T) {
	_, r := setupTempRepo(t)
	_, err := r.readTenant("nonexistent")
	if err == nil {
		t.Error("expected error for missing tenant, got nil")
	}
}

// readTenant joins the name into a filesystem path, so anything outside the
// allowlist must be refused before any file is touched (mctl-api#232). A
// planted values.yaml outside tenants/ must stay unreadable.
func TestReadTenant_rejectsInvalidNames(t *testing.T) {
	dir, r := setupTempRepo(t)
	// Reachable by "../../" from tenants/<name>: platform-gitops/values.yaml.
	if err := os.MkdirAll(filepath.Join(dir, "platform-gitops"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "platform-gitops", "values.yaml"), []byte("tenant:\n  name: escaped\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeTenantYAML(t, dir, "acme", "tenant:\n  name: acme\n")

	bad := map[string]string{
		"empty":            "",
		"dot":              ".",
		"dotdot":           "..",
		"parent":           "../x",
		"deep parent":      "a/../../x",
		"escape to file":   "acme/../..",
		"slash":            "acme/x",
		"leading slash":    "/etc",
		"backslash":        `acme\x`,
		"uppercase":        "Acme",
		"unicode":          "acm\u00e9",
		"unicode digit":    "\u0663",
		"underscore":       "a_b",
		"leading hyphen":   "-acme",
		"space":            "ac me",
		"trailing newline": "acme\n",
		"nul":              "acme\x00",
	}
	for name, in := range bad {
		t.Run(name, func(t *testing.T) {
			tenant, err := r.readTenant(in)
			if !errors.Is(err, ErrInvalidTenantName) {
				t.Fatalf("readTenant(%q) = %v, %v; want ErrInvalidTenantName", in, tenant, err)
			}
			if errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("invalid name must not look like a missing tenant: %v", err)
			}
			if _, err := r.GetTenant(in); !errors.Is(err, ErrInvalidTenantName) {
				t.Fatalf("GetTenant(%q) err = %v, want ErrInvalidTenantName", in, err)
			}
		})
	}
	for _, ok := range []string{"acme", "a", "0", "a-b-1"} {
		if !tenantNamePattern.MatchString(ok) {
			t.Errorf("%q should be a valid tenant name", ok)
		}
	}
	if _, err := r.readTenant("acme"); err != nil {
		t.Fatalf("valid tenant: %v", err)
	}
}

func TestListTenants(t *testing.T) {
	dir, r := setupTempRepo(t)
	writeTenantYAML(t, dir, "alpha", `tenant: {name: alpha, quotas: {}}`)
	writeTenantYAML(t, dir, "beta", `tenant: {name: beta, quotas: {}}`)

	tenants, err := r.ListTenants()
	if err != nil {
		t.Fatalf("ListTenants: %v", err)
	}
	if len(tenants) != 2 {
		t.Errorf("got %d tenants, want 2", len(tenants))
	}
}

func TestGetTenantsForUser(t *testing.T) {
	dir, r := setupTempRepo(t)
	writeTenantYAML(t, dir, "billing", `
tenant:
  name: billing
  quotas: {}
  members:
    - userId: Alice
    - userId: bob
`)
	writeTenantYAML(t, dir, "data-team", `
tenant:
  name: data-team
  quotas: {}
  members:
    - userId: alice
`)

	tenants, err := r.GetTenantsForUser("alice") // case-insensitive match
	if err != nil {
		t.Fatalf("GetTenantsForUser: %v", err)
	}
	if len(tenants) != 2 {
		t.Errorf("alice should belong to 2 tenants, got %d: %v", len(tenants), tenants)
	}

	tenants, err = r.GetTenantsForUser("bob")
	if err != nil {
		t.Fatal(err)
	}
	if len(tenants) != 1 || tenants[0] != "billing" {
		t.Errorf("bob should belong to billing only, got %v", tenants)
	}

	tenants, err = r.GetTenantsForUser("charlie")
	if err != nil {
		t.Fatal(err)
	}
	if len(tenants) != 0 {
		t.Errorf("charlie should belong to no tenants, got %v", tenants)
	}
}

func TestReadService(t *testing.T) {
	dir, r := setupTempRepo(t)
	writeServiceYAML(t, dir, "billing", "payment-api", `
image:
  repository: ghcr.io/mctlhq/payment-api
  tag: "1.2.3"
host: payment-api.mctl.ai
port: 8080
dbSecret: billing-payment-api-db
`)
	svc, err := r.readService("billing", "payment-api")
	if err != nil {
		t.Fatalf("readService: %v", err)
	}
	if svc.ImageTag != "1.2.3" {
		t.Errorf("imageTag: got %q, want 1.2.3", svc.ImageTag)
	}
	if svc.Host != "payment-api.mctl.ai" {
		t.Errorf("host: got %q", svc.Host)
	}
	if !svc.HasDatabase {
		t.Error("should detect database from dbSecret field")
	}
	if svc.ComponentType != "base-service" {
		t.Errorf("componentType: got %q, want base-service", svc.ComponentType)
	}
}

func TestReadService_NestedHostAndPort(t *testing.T) {
	// Mirrors the shape that deploy-service actually writes today: top-level
	// host is absent, hostname lives in ingress.hosts[0], port lives in
	// service.port. Without the fallback both fields rendered empty in MCP
	// responses.
	dir, r := setupTempRepo(t)
	writeServiceYAML(t, dir, "admins", "mctl-docs", `
image:
  tag: "0.1.17"
service:
  port: 80
ingress:
  enabled: true
  hosts:
    - docs.mctl.ai
    - admins-mctl-docs.mctl.ai
`)
	svc, err := r.readService("admins", "mctl-docs")
	if err != nil {
		t.Fatalf("readService: %v", err)
	}
	if svc.Host != "docs.mctl.ai" {
		t.Errorf("Host (from ingress.hosts[0]): got %q, want docs.mctl.ai", svc.Host)
	}
	if svc.Port != "80" {
		t.Errorf("Port (from service.port): got %q, want 80", svc.Port)
	}
}

func TestReadService_TopLevelOverridesNested(t *testing.T) {
	// Legacy values still populate the fields when present at the top level.
	dir, r := setupTempRepo(t)
	writeServiceYAML(t, dir, "billing", "legacy", `
image:
  tag: "1.0.0"
host: legacy.example.com
port: 9090
service:
  port: 80
ingress:
  hosts:
    - other.example.com
`)
	svc, err := r.readService("billing", "legacy")
	if err != nil {
		t.Fatalf("readService: %v", err)
	}
	if svc.Host != "legacy.example.com" {
		t.Errorf("top-level host should win, got %q", svc.Host)
	}
	if svc.Port != "9090" {
		t.Errorf("top-level port should win, got %q", svc.Port)
	}
}

func TestReadService_IngressHostsLongForm(t *testing.T) {
	// Some charts (and a chunk of upstream Helm content) ship hosts as
	// `[{host: foo, paths: [...]}]`. Exercise that branch too.
	dir, r := setupTempRepo(t)
	writeServiceYAML(t, dir, "team", "longform", `
image:
  tag: "0.1.0"
service:
  port: 3000
ingress:
  hosts:
    - host: longform.example.com
      paths:
        - path: /
          pathType: Prefix
`)
	svc, err := r.readService("team", "longform")
	if err != nil {
		t.Fatalf("readService: %v", err)
	}
	if svc.Host != "longform.example.com" {
		t.Errorf("Host (from ingress.hosts[0].host): got %q", svc.Host)
	}
	if svc.Port != "3000" {
		t.Errorf("Port (from service.port): got %q", svc.Port)
	}
}

func TestReadService_worker(t *testing.T) {
	dir, r := setupTempRepo(t)
	writeServiceYAML(t, dir, "billing", "worker", `
image:
  tag: "2.0.0"
# worker-service chart
`)
	svc, err := r.readService("billing", "worker")
	if err != nil {
		t.Fatal(err)
	}
	if svc.ComponentType != "worker-service" {
		t.Errorf("componentType: got %q, want worker-service", svc.ComponentType)
	}
}

func TestReadTenant_MultiTeam(t *testing.T) {
	dir, r := setupTempRepo(t)
	writeTenantYAML(t, dir, "knot-capital", `
tenant:
  name: knot-capital
  displayName: Knot Capital
  quotas:
    cpu: "4"
  members:
    - userId: owner1
      role: owner
  teams:
    - name: backend
      displayName: Backend Team
      members:
        - userId: dev1
        - userId: dev2
    - name: frontend
      displayName: Frontend Team
      members:
        - userId: dev3
`)
	tenant, err := r.readTenant("knot-capital")
	if err != nil {
		t.Fatalf("readTenant: %v", err)
	}
	if tenant.Name != "knot-capital" {
		t.Errorf("name: got %q", tenant.Name)
	}
	if !tenant.IsMultiTeam() {
		t.Error("should be multi-team")
	}
	if len(tenant.Teams) != 2 {
		t.Fatalf("teams: got %d, want 2", len(tenant.Teams))
	}
	if tenant.Teams[0].Name != "backend" {
		t.Errorf("team[0]: got %q", tenant.Teams[0].Name)
	}
	if len(tenant.Teams[0].Members) != 2 {
		t.Errorf("team[0] members: got %d, want 2", len(tenant.Teams[0].Members))
	}
}

func TestTenant_Namespaces(t *testing.T) {
	// Legacy tenant — single namespace.
	legacy := Tenant{Name: "billing", Members: []TenantMember{{UserID: "alice"}}}
	ns := legacy.Namespaces()
	if len(ns) != 1 || ns[0] != "billing" {
		t.Errorf("legacy namespaces: got %v, want [billing]", ns)
	}

	// Multi-team tenant — compound namespaces.
	multi := Tenant{
		Name: "knot-capital",
		Teams: []Team{
			{Name: "backend"},
			{Name: "frontend"},
		},
	}
	ns = multi.Namespaces()
	if len(ns) != 2 {
		t.Fatalf("multi-team namespaces: got %d, want 2", len(ns))
	}
	if ns[0] != "knot-capital-backend" || ns[1] != "knot-capital-frontend" {
		t.Errorf("multi-team namespaces: got %v", ns)
	}
}

func TestTenant_UserNamespaces(t *testing.T) {
	multi := Tenant{
		Name: "knot-capital",
		Members: []TenantMember{
			{UserID: "owner1", Role: "owner"},
		},
		Teams: []Team{
			{Name: "backend", Members: []TenantMember{{UserID: "dev1"}, {UserID: "dev2"}}},
			{Name: "frontend", Members: []TenantMember{{UserID: "dev3"}}},
		},
	}

	// Tenant-level member gets all team namespaces.
	ns := multi.UserNamespaces("owner1")
	if len(ns) != 2 {
		t.Errorf("owner1 should access 2 namespaces, got %v", ns)
	}

	// Team member gets only their team namespace.
	ns = multi.UserNamespaces("dev1")
	if len(ns) != 1 || ns[0] != "knot-capital-backend" {
		t.Errorf("dev1 should access [knot-capital-backend], got %v", ns)
	}

	ns = multi.UserNamespaces("dev3")
	if len(ns) != 1 || ns[0] != "knot-capital-frontend" {
		t.Errorf("dev3 should access [knot-capital-frontend], got %v", ns)
	}

	// Unknown user gets nothing.
	ns = multi.UserNamespaces("nobody")
	if len(ns) != 0 {
		t.Errorf("nobody should access 0 namespaces, got %v", ns)
	}

	// Case-insensitive match.
	ns = multi.UserNamespaces("Dev1")
	if len(ns) != 1 {
		t.Errorf("Dev1 (case-insensitive) should match dev1, got %v", ns)
	}
}

func TestGetTenantsForUser_MultiTeam(t *testing.T) {
	dir, r := setupTempRepo(t)

	// Legacy tenant.
	writeTenantYAML(t, dir, "billing", `
tenant:
  name: billing
  quotas: {}
  members:
    - userId: alice
`)

	// Multi-team tenant.
	writeTenantYAML(t, dir, "knot-capital", `
tenant:
  name: knot-capital
  quotas: {}
  members:
    - userId: alice
      role: owner
  teams:
    - name: backend
      members:
        - userId: bob
    - name: frontend
      members:
        - userId: charlie
`)

	// Alice: member of billing + owner of knot-capital (all teams).
	tenants, err := r.GetTenantsForUser("alice")
	if err != nil {
		t.Fatalf("GetTenantsForUser(alice): %v", err)
	}
	want := map[string]bool{"billing": true, "knot-capital-backend": true, "knot-capital-frontend": true}
	got := make(map[string]bool)
	for _, tn := range tenants {
		got[tn] = true
	}
	for k := range want {
		if !got[k] {
			t.Errorf("alice missing namespace %q, got %v", k, tenants)
		}
	}

	// Bob: team member of knot-capital/backend only.
	tenants, err = r.GetTenantsForUser("bob")
	if err != nil {
		t.Fatal(err)
	}
	if len(tenants) != 1 || tenants[0] != "knot-capital-backend" {
		t.Errorf("bob should have [knot-capital-backend], got %v", tenants)
	}

	// Charlie: team member of knot-capital/frontend only.
	tenants, err = r.GetTenantsForUser("charlie")
	if err != nil {
		t.Fatal(err)
	}
	if len(tenants) != 1 || tenants[0] != "knot-capital-frontend" {
		t.Errorf("charlie should have [knot-capital-frontend], got %v", tenants)
	}
}

func TestTenant_IsMultiTeam(t *testing.T) {
	legacy := Tenant{Name: "billing"}
	if legacy.IsMultiTeam() {
		t.Error("legacy tenant should not be multi-team")
	}

	multi := Tenant{Name: "x", Teams: []Team{{Name: "a"}}}
	if !multi.IsMultiTeam() {
		t.Error("tenant with teams should be multi-team")
	}
}

func TestPlatformSkills_ListAndRead(t *testing.T) {
	dir, r := setupTempRepo(t)
	writePlatformSkill(t, dir, "mctl-platform", `
name: mctl-platform
title: MCTL Platform
description: Platform guidance
visibility: admin
status: active
owner: platform
runtimes: [mcp, codex]
`, "# MCTL Platform")

	skills, err := r.ListPlatformSkills()
	if err != nil {
		t.Fatalf("ListPlatformSkills: %v", err)
	}
	if len(skills) != 1 || skills[0].Metadata.Name != "mctl-platform" || !skills[0].HasContent {
		t.Fatalf("unexpected skills: %+v", skills)
	}
	skill, content, err := r.GetPlatformSkill("mctl-platform")
	if err != nil {
		t.Fatalf("GetPlatformSkill: %v", err)
	}
	if skill.Metadata.Visibility != "admin" || content != "# MCTL Platform" {
		t.Fatalf("unexpected skill/content: %+v %q", skill, content)
	}
}

func TestPlatformSkills_GetUnknownSkillWrapsErrNotExist(t *testing.T) {
	_, r := setupTempRepo(t)
	_, _, err := r.GetPlatformSkill("does-not-exist")
	if err == nil {
		t.Fatal("expected error for unknown skill")
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected error to wrap fs.ErrNotExist, got: %v", err)
	}
}

func TestPlatformSkills_MalformedMetadataReturnsError(t *testing.T) {
	dir, r := setupTempRepo(t)
	writePlatformSkill(t, dir, "bad-skill", `
name: bad-skill
title: Bad
description: Missing valid visibility
visibility: everyone
status: active
owner: platform
runtimes: [mcp]
`, "# Bad")

	if _, err := r.ListPlatformSkills(); err == nil || !strings.Contains(err.Error(), "visibility") {
		t.Fatalf("expected visibility error, got %v", err)
	}
}

func TestPlatformSkills_MetadataNameMustMatchDirectory(t *testing.T) {
	dir, r := setupTempRepo(t)
	writePlatformSkill(t, dir, "beta-skill", `
name: alpha-skill
title: Beta
description: Mismatched skill
visibility: public
status: active
owner: platform
runtimes: [mcp]
`, "# Beta")

	if _, err := r.ListPlatformSkills(); err == nil || !strings.Contains(err.Error(), "must match") {
		t.Fatalf("expected name mismatch error, got %v", err)
	}
}

// --- SSH host-key pinning (issue-198) ---
//
// The tests below exercise the SSH branch of refresh(): they never run
// against real GitHub. sshFixtureServer is a minimal in-process SSH server
// bound to 127.0.0.1 on an ephemeral port that presents a fixed host key
// and completes only the SSH transport-layer handshake — it does not
// implement git-upload-pack. That is sufficient: git/ssh abort at host-key
// verification before any git protocol exchange when the presented key
// doesn't match known_hosts, which is exactly the failure T2 asserts.

// TestBuildSSHCommand_PinsHostKeyChecking is a cheap regression guard for
// the GIT_SSH_COMMAND flags: it must enforce strict host-key checking
// against an explicit known_hosts file and must never fall back to
// trust-on-first-use. The forbidden flag value is split across two string
// literals below so this test file itself does not contain the literal
// substring being guarded against.
func TestBuildSSHCommand_PinsHostKeyChecking(t *testing.T) {
	cmd := buildSSHCommand("/path/to/deploy-key", "/path/to/known_hosts")
	if !strings.Contains(cmd, "StrictHostKeyChecking=yes") {
		t.Errorf("ssh command missing StrictHostKeyChecking=yes: %q", cmd)
	}
	if !strings.Contains(cmd, "UserKnownHostsFile='/path/to/known_hosts'") {
		t.Errorf("ssh command missing UserKnownHostsFile: %q", cmd)
	}
	// UserKnownHostsFile only replaces ~/.ssh/known_hosts; without this,
	// /etc/ssh/ssh_known_hosts remains a valid second source of truth.
	if !strings.Contains(cmd, "GlobalKnownHostsFile=/dev/null") {
		t.Errorf("ssh command must neutralise the global known_hosts file: %q", cmd)
	}
	forbiddenTOFUFlag := "accept" + "-new"
	if strings.Contains(cmd, forbiddenTOFUFlag) {
		t.Errorf("ssh command must never fall back to trust-on-first-use: %q", cmd)
	}
}

// TestBuildSSHCommand_QuotesPaths guards the shell-word construction: git
// hands GIT_SSH_COMMAND to a shell, so an unquoted path containing a space
// would silently split into two arguments, and anything more exotic would
// be interpreted rather than used as a path.
func TestBuildSSHCommand_QuotesPaths(t *testing.T) {
	cmd := buildSSHCommand("/keys/deploy key", "/hosts/known hosts")
	if !strings.Contains(cmd, "-i '/keys/deploy key'") {
		t.Errorf("key path not quoted as a single shell word: %q", cmd)
	}
	if !strings.Contains(cmd, "UserKnownHostsFile='/hosts/known hosts'") {
		t.Errorf("known_hosts path not quoted as a single shell word: %q", cmd)
	}

	// A single quote must not terminate the quoted word.
	if got, want := shellQuote("/a'b"), `'/a'\''b'`; got != want {
		t.Errorf("shellQuote = %s, want %s", got, want)
	}
	// A command substitution must survive as literal text.
	if got := shellQuote("/x$(touch /tmp/pwned)y"); got != `'/x$(touch /tmp/pwned)y'` {
		t.Errorf("shellQuote must not interpret the path: %s", got)
	}
}

// TestNewReader_NoFilesystemWriteWhenKnownHostsPathEmpty asserts the
// constructor performs no I/O: with knownHostsPath == "", nothing is
// materialized until the SSH branch of refresh() asks for it. TMPDIR is
// pointed at a fresh directory so any write would be visible there.
func TestNewReader_NoFilesystemWriteWhenKnownHostsPathEmpty(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("TMPDIR", tmpDir)

	r := NewReader("git@github.com:mctlhq/mctl-gitops.git", "main", t.TempDir(), nil, "/some/deploy-key", "")
	if r.knownHostsPath != "" {
		t.Fatalf("knownHostsPath should be stored verbatim as empty, got %q", r.knownHostsPath)
	}

	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatalf("reading temp dir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("NewReader must not touch the filesystem; temp dir has %d entries", len(entries))
	}
}

// TestResolveKnownHostsPathLocked_MaterializesFreshAndCaches covers the lazy
// materializer used by the SSH branch of refresh(): content, mode, and the
// per-Reader cache.
func TestResolveKnownHostsPathLocked_MaterializesFreshAndCaches(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())

	r := &Reader{}
	path, err := r.resolveKnownHostsPathLocked()
	if err != nil {
		t.Fatalf("resolveKnownHostsPathLocked: %v", err)
	}

	//nolint:gosec // path is resolveKnownHostsPathLocked's own output, under t.TempDir()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading materialized file: %v", err)
	}
	if !bytes.Equal(got, githubKnownHosts) {
		t.Fatalf("materialized content does not match the embedded default")
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %v, want 0600", info.Mode().Perm())
	}

	path2, err := r.resolveKnownHostsPathLocked()
	if err != nil {
		t.Fatalf("second resolveKnownHostsPathLocked: %v", err)
	}
	if path2 != path {
		t.Fatalf("resolved path not cached: %q then %q", path, path2)
	}
}

// A tmp reaper can delete the materialized file under a long-lived process;
// the cache must notice and write it again (mctl-api#233).
func TestResolveKnownHostsPathLocked_RecoversWhenFileDeleted(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())

	r := &Reader{}
	path, err := r.resolveKnownHostsPathLocked()
	if err != nil {
		t.Fatalf("resolveKnownHostsPathLocked: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	path2, err := r.resolveKnownHostsPathLocked()
	if err != nil {
		t.Fatalf("after delete: %v", err)
	}
	//nolint:gosec // path is resolveKnownHostsPathLocked's own output, under t.TempDir()
	got, err := os.ReadFile(path2)
	if err != nil {
		t.Fatalf("returned path is not usable: %v", err)
	}
	if !bytes.Equal(got, githubKnownHosts) {
		t.Fatalf("re-materialized content does not match the embedded default")
	}
}

// TestResolveKnownHostsPathLocked_NeverReusesAnExistingFile is the security
// property the whole design turns on. A predictable path lets another local
// user pre-create the file — as a symlink, or byte-identical but
// group-writable — and keep write access to the exact file ssh reads, so
// they can swap in their own host key after verification is set up. The
// resolver therefore creates a fresh randomized file every time and never
// adopts one that is already there.
func TestResolveKnownHostsPathLocked_NeverReusesAnExistingFile(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("TMPDIR", tmpDir)

	// Same localPath, so a localPath-derived scheme would collide here.
	localPath := filepath.Join(t.TempDir(), "repo")
	r1 := &Reader{localPath: localPath}
	first, err := r1.resolveKnownHostsPathLocked()
	if err != nil {
		t.Fatalf("first resolveKnownHostsPathLocked: %v", err)
	}

	r2 := &Reader{localPath: localPath}
	second, err := r2.resolveKnownHostsPathLocked()
	if err != nil {
		t.Fatalf("second resolveKnownHostsPathLocked: %v", err)
	}
	if second == first {
		t.Fatalf("resolver reused an existing path %q; it must never adopt a file it did not just create", first)
	}

	// Neither path may be derivable in advance from localPath alone.
	for _, p := range []string{first, second} {
		if strings.HasPrefix(p, localPath) {
			t.Fatalf("resolved path %q is derived from localPath, making it predictable", p)
		}
	}
}

// TestResolveKnownHostsPathLocked_IndependentOfLocalPathParent guards the
// second review finding: localPath's parent is not guaranteed writable by
// this process (here /data is an emptyDir owned by root while the container
// runs as uid 1000), so materialization must not depend on creating anything
// beside it.
func TestResolveKnownHostsPathLocked_IndependentOfLocalPathParent(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())

	// A localPath whose parent does not exist at all: nothing can be
	// created next to it, yet resolution must still succeed.
	r := &Reader{localPath: filepath.Join(t.TempDir(), "no-such-parent", "repo")}
	path, err := r.resolveKnownHostsPathLocked()
	if err != nil {
		t.Fatalf("resolveKnownHostsPathLocked must not depend on localPath's parent: %v", err)
	}
	//nolint:gosec // path is resolveKnownHostsPathLocked's own output, under t.TempDir()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading materialized file: %v", err)
	}
	if !bytes.Equal(got, githubKnownHosts) {
		t.Fatalf("materialized content does not match the embedded default")
	}
}

// TestResolveKnownHostsPathLocked_ExplicitPathWins asserts the test and
// local-dev seam: an explicit path is used verbatim, with no write.
func TestResolveKnownHostsPathLocked_ExplicitPathWins(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("TMPDIR", tmpDir)

	r := &Reader{knownHostsPath: "/explicit/known_hosts"}
	path, err := r.resolveKnownHostsPathLocked()
	if err != nil {
		t.Fatalf("resolveKnownHostsPathLocked: %v", err)
	}
	if path != "/explicit/known_hosts" {
		t.Fatalf("explicit path = %q, want it verbatim", path)
	}
	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatalf("reading temp dir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("an explicit knownHostsPath must not materialize anything; temp dir has %d entries", len(entries))
	}
}

// TestRedactToken covers the defence-in-depth guard on git's own output.
//
// Read the comment on redactTokenLocked before changing this: the concern that
// prompted it — git echoing the credential-bearing clone URL in messages
// like "repository '<url>' not found" — does NOT reproduce on the git
// versions in play (2.50 locally, 2.54 in the alpine:3.24 runtime image);
// both strip the userinfo from the URL before printing it. The guard stays
// because it is three lines and does not depend on that behaviour holding,
// but no test here should claim to demonstrate a live leak, because there
// is not one to demonstrate.
func TestRedactToken(t *testing.T) {
	// Assembled at runtime so the literal does not read as a credential to
	// secret scanners or gosec G101; the value is meaningless either way.
	token := "ghp_" + "TESTTOKENVALUEnotreal" + strings.Repeat("0", 19)

	r := &Reader{token: token}
	got := string(r.redactTokenLocked([]byte("fatal: repository 'https://x-access-token:" + token + "@github.com/o/r.git/' not found")))
	if strings.Contains(got, token) {
		t.Fatalf("token survived redaction: %q", got)
	}
	if !strings.Contains(got, "***") {
		t.Fatalf("expected the token replaced by ***, got %q", got)
	}

	// Untouched when there is no token to redact — the SSH and anonymous
	// branches must not have their output mangled.
	plain := []byte("fatal: repository not found")
	if noTok := (&Reader{}).redactTokenLocked(plain); !bytes.Equal(noTok, plain) {
		t.Fatalf("output altered with no token configured: %q", noTok)
	}
}

// sshFixtureServer is a minimal in-process SSH server for testing host-key
// verification. It binds loopback only, on an ephemeral port, and never
// reaches the real network.
type sshFixtureServer struct {
	listener net.Listener
	pubKey   ssh.PublicKey
	host     string
	port     string
}

func startSSHFixtureServer(t *testing.T) *sshFixtureServer {
	t.Helper()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating fixture host key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("wrapping fixture host key: %v", err)
	}

	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening on 127.0.0.1:0: %v", err)
	}
	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("splitting fixture listener address: %v", err)
	}

	srv := &sshFixtureServer{listener: ln, pubKey: signer.PublicKey(), host: host, port: port}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return // listener closed
			}
			go func(c net.Conn) {
				defer c.Close() //nolint:errcheck
				// Complete (or fail) the SSH transport handshake. A client
				// that rejects our host key disconnects before this
				// returns successfully; we don't care about that outcome
				// here, only that a key was offered for the client to
				// verify. A client that accepts it gets a channel-open
				// rejection, since this fixture does not implement
				// git-upload-pack.
				sc, chans, reqs, err := ssh.NewServerConn(c, config)
				if err != nil {
					return
				}
				defer sc.Close() //nolint:errcheck
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					_ = newCh.Reject(ssh.Prohibited, "fixture server does not implement git-upload-pack")
				}
			}(conn)
		}
	}()

	t.Cleanup(func() { _ = ln.Close() })
	return srv
}

// knownHostsLine returns a known_hosts entry for this server's real host key.
func (s *sshFixtureServer) knownHostsLine() string {
	return fmt.Sprintf("[%s]:%s %s", s.host, s.port, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.pubKey))))
}

// wrongKnownHostsLine returns a known_hosts entry for the same host:port
// but with a freshly generated, unrelated key — simulating an attacker (or
// a rotated/wrong host) presenting a key that does not match what's pinned.
func (s *sshFixtureServer) wrongKnownHostsLine(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating decoy key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("wrapping decoy key: %v", err)
	}
	return fmt.Sprintf("[%s]:%s %s", s.host, s.port, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))))
}

// sshURL returns a ssh:// clone URL pointing at this fixture server.
func (s *sshFixtureServer) sshURL() string {
	return fmt.Sprintf("ssh://git@%s:%s/fixture-repo.git", s.host, s.port)
}

// generateTestClientKey creates a throwaway ed25519 keypair for use as the
// -i argument to ssh; the fixture server accepts any/no client auth, so its
// content is irrelevant beyond being a well-formed, correctly permissioned
// private key file that ssh will accept without complaint.
func generateTestClientKey(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "id_ed25519")
	cmd := exec.Command("ssh-keygen", "-t", "ed25519", "-N", "", "-f", keyPath, "-q") //nolint:gosec // fixed test arguments
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	return keyPath
}

func writeKnownHostsFixture(t *testing.T, line string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(path, []byte(line+"\n"), 0o600); err != nil {
		t.Fatalf("writing known_hosts fixture: %v", err)
	}
	return path
}

// TestRefresh_SSHHostKeyMismatch_FailsClosed is the acceptance-criteria
// test the issue explicitly asks for: a mismatched host key must fail the
// clone closed, with an error identifying host-key verification as the
// cause, and must leave localPath unpopulated.
func TestRefresh_SSHHostKeyMismatch_FailsClosed(t *testing.T) {
	srv := startSSHFixtureServer(t)
	keyPath := generateTestClientKey(t)
	knownHosts := writeKnownHostsFixture(t, srv.wrongKnownHostsLine(t))
	localPath := filepath.Join(t.TempDir(), "cache")

	r := &Reader{
		repoURL:        srv.sshURL(),
		branch:         "main",
		localPath:      localPath,
		sshKeyPath:     keyPath,
		knownHostsPath: knownHosts,
	}

	err := r.refresh(context.Background())
	if err == nil {
		t.Fatal("expected refresh to fail closed on a mismatched host key, got nil error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "Host key verification failed") && !strings.Contains(msg, "REMOTE HOST IDENTIFICATION HAS CHANGED") {
		t.Fatalf("expected a host-key verification failure, got: %v", err)
	}
	if _, statErr := os.Stat(localPath); !os.IsNotExist(statErr) {
		t.Fatalf("localPath must not be populated after a host-key verification failure, stat err=%v", statErr)
	}
}

// TestRefresh_SSHHostKeyMatch_PassesHostKeyVerification is the positive
// counterpart to the test above: pinning the fixture server's real host key
// must let the SSH transport get past host-key verification. This fixture
// does not implement git-upload-pack, so refresh() is still expected to
// fail overall — the assertion is on the *absence* of a host-key-failure
// error class, not end-to-end clone success.
func TestRefresh_SSHHostKeyMatch_PassesHostKeyVerification(t *testing.T) {
	srv := startSSHFixtureServer(t)
	keyPath := generateTestClientKey(t)
	knownHosts := writeKnownHostsFixture(t, srv.knownHostsLine())
	localPath := filepath.Join(t.TempDir(), "cache")

	r := &Reader{
		repoURL:        srv.sshURL(),
		branch:         "main",
		localPath:      localPath,
		sshKeyPath:     keyPath,
		knownHostsPath: knownHosts,
	}

	err := r.refresh(context.Background())
	if err == nil {
		// An even stronger pass: host-key checking was clearly not the
		// blocker. Full git-upload-pack faking is out of scope for this
		// fixture.
		return
	}
	msg := err.Error()
	if strings.Contains(msg, "Host key verification failed") || strings.Contains(msg, "REMOTE HOST IDENTIFICATION HAS CHANGED") {
		t.Fatalf("expected the clone to get past host-key verification with the correct pinned key, got a host-key failure: %v", err)
	}
}

// TestRefresh_ResolvesTheCredentialPerCall pins that the clone credential is
// re-read on every refresh rather than captured in NewReader.
//
// This is the whole reason the parameter is a source. A GitHub App
// installation token lives 60 minutes and is re-minted every 30; a Reader that
// captured the value would clone happily for an hour and then fail on every
// refresh after, with nothing in the configuration having changed.
func TestRefresh_ResolvesTheCredentialPerCall(t *testing.T) {
	var calls int
	r := NewReader(
		"https://github.invalid/mctlhq/does-not-exist.git", "main", t.TempDir(),
		func() (string, error) {
			calls++
			return fmt.Sprintf("rotated-%d", calls), nil
		},
		"", "",
	)

	// The clone itself fails — the host does not resolve — which is fine:
	// what is under test is what happened before git ran.
	_ = r.refresh(context.Background())
	if calls != 1 {
		t.Fatalf("first refresh consulted the source %d times, want 1", calls)
	}
	if r.token != "rotated-1" {
		t.Fatalf("token is %q after the first refresh, want rotated-1", r.token)
	}

	_ = r.refresh(context.Background())
	if calls != 2 {
		t.Fatalf("second refresh consulted the source %d times total, want 2 — the value was captured", calls)
	}
	// redactTokenLocked reads r.token, so this is also what keeps the log redactor
	// pointed at the credential actually in use for this refresh.
	if r.token != "rotated-2" {
		t.Fatalf("token is %q after the second refresh, want rotated-2", r.token)
	}
	if got := string(r.redactTokenLocked([]byte("failed to fetch rotated-2 from origin"))); strings.Contains(got, "rotated-2") {
		t.Errorf("redactTokenLocked left the current token in the output: %q", got)
	}
}

// TestRefresh_UnreadableCredentialFailsBeforeGit pins that a credential which
// cannot be read stops the refresh, rather than falling through to an
// unauthenticated clone whose failure names the wrong cause.
func TestRefresh_UnreadableCredentialFailsBeforeGit(t *testing.T) {
	dir := t.TempDir()
	boom := errors.New("token file is gone")
	r := NewReader("https://github.invalid/mctlhq/does-not-exist.git", "main", dir,
		func() (string, error) { return "", boom }, "", "")

	err := r.refresh(context.Background())
	if !errors.Is(err, boom) {
		t.Fatalf("want the source error wrapped, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dir, ".git")); statErr == nil {
		t.Error("git ran despite an unreadable credential")
	}
}

// TestRefresh_SSHModeIgnoresTheCredentialSource pins that a deployment on SSH
// auth is not made to depend on a token file it has no use for.
func TestRefresh_SSHModeIgnoresTheCredentialSource(t *testing.T) {
	var calls int
	r := NewReader("git@github.com:mctlhq/mctl-gitops.git", "main", t.TempDir(),
		func() (string, error) { calls++; return "", errors.New("must not be called") },
		"/some/deploy-key", "")

	_ = r.refresh(context.Background())
	if calls != 0 {
		t.Fatalf("SSH mode consulted the token source %d times, want 0", calls)
	}
}

// TestRefresh_CloneDoesNotPersistTheCredential pins that a successful clone
// leaves no credential in .git/config.
//
// git stores the URL it was handed as remote.origin.url, and on the HTTPS
// branch that URL carries the token as userinfo — so without the fix a
// plaintext copy sits on the cache volume, outliving the rotation that
// replaced it. This was verified present on the running pod, not imagined.
//
// The fixture uses a file:// URL with userinfo, which git accepts and
// persists exactly like an https:// one, so the behaviour under test is the
// real one without needing an HTTPS server.
func TestRefresh_CloneDoesNotPersistTheCredential(t *testing.T) {
	origin := filepath.Join(t.TempDir(), "origin")
	if err := os.MkdirAll(origin, 0o750); err != nil {
		t.Fatal(err)
	}
	run := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...) //nolint:gosec // fixed test arguments
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run(origin, "init", "-q", "-b", "main", ".")
	if err := os.WriteFile(filepath.Join(origin, "a.txt"), []byte("hi\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run(origin, "add", ".")
	run(origin, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "commit", "-qm", "init")

	// Split the prefix the way TestRedactToken does, so gosec's G101
	// prefix heuristic never fires and no suppression is needed here.
	const token = "ghs_" + "fixtureTokenValue"
	r := NewReader("file://"+origin, "main", filepath.Join(t.TempDir(), "cache"),
		func() (string, error) { return token, nil }, "", "")

	if err := r.refresh(context.Background()); err != nil {
		t.Fatalf("refresh: %v", err)
	}

	cfg, err := os.ReadFile(filepath.Join(r.localPath, ".git", "config"))
	if err != nil {
		t.Fatalf("read .git/config: %v", err)
	}
	if bytes.Contains(cfg, []byte(token)) {
		t.Error(".git/config contains the credential in plaintext; the clone URL was not stripped")
	}
	if bytes.Contains(cfg, []byte("x-access-token")) {
		t.Error(".git/config still carries userinfo in remote.origin.url")
	}
	// And the remote must still point somewhere usable, so the strip did not
	// simply break the repository.
	if !bytes.Contains(cfg, []byte("file://"+origin)) {
		t.Errorf("remote.origin.url is not the bare repo URL:\n%s", cfg)
	}
	// A second refresh must still work — it takes the fetch branch, which
	// passes the credential explicitly rather than reading it back from the
	// stripped config.
	if err := r.refresh(context.Background()); err != nil {
		t.Fatalf("second refresh after stripping the credential: %v", err)
	}

	// And after that fetch, nothing anywhere under .git may hold the
	// credential. This is broader than .git/config on purpose: the fetch
	// branch still passes a URL with userinfo, and the question of whether
	// git writes that verbatim somewhere — FETCH_HEAD is the usual suspect —
	// was raised in review and answered by measurement rather than argument.
	// git strips userinfo from the URL it records, so the answer is no. This
	// keeps it that way, and would also catch a future git that logs the URL
	// somewhere new.
	//
	// Scope, stated exactly: bytes.Contains finds the credential only where
	// it is stored VERBATIM. Loose objects and packfiles are zlib-deflated
	// and .git/index is binary, so a credential that ended up inside one
	// would not be found. That is the right scope rather than a gap — every
	// place this leak has actually lived is plain text written by git itself
	// (remote.origin.url, FETCH_HEAD, logs/HEAD), and a token reaching an
	// object would mean someone committed it, which is a different bug.
	var found []string
	err = filepath.WalkDir(filepath.Join(r.localPath, ".git"), func(path string, d fs.DirEntry, err error) error {
		// A walk error (lstat/ReadDir failed) aborts and fails the test: it
		// means the scan did not cover what it claims to, and a guard that
		// can pass by not running is not a guard. Distinct from the read
		// error below, which is skipped.
		if err != nil || d.IsDir() {
			return err
		}
		// An unreadable FILE is not a leak — skip it. Written as a positive
		// condition so the intent is in the code rather than a swallowed
		// error.
		b, readErr := os.ReadFile(path) //nolint:gosec // walking a directory this test created
		if readErr == nil && bytes.Contains(b, []byte(token)) {
			rel, _ := filepath.Rel(r.localPath, path)
			found = append(found, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk .git: %v", err)
	}
	if len(found) > 0 {
		t.Errorf("the credential is on disk under .git after a fetch, in: %v", found)
	}
}

// TestRefresh_StripsACredentialLeftByAnEarlierCrash covers the window a clone-
// only strip would leave open.
//
// The cache is an emptyDir, which belongs to the Pod and survives a container
// restart. So a container that dies between `git clone` and the strip comes
// back to a .git that already exists, takes the fetch branch from then on, and
// under a clone-only strip would never scrub anything — leaving the token in
// .git/config for the life of the Pod.
//
// The fixture reproduces that state directly rather than trying to kill a
// process mid-refresh: a repository cloned WITH userinfo still in
// remote.origin.url, which is exactly what the crash leaves behind.
func TestRefresh_StripsACredentialLeftByAnEarlierCrash(t *testing.T) {
	origin := filepath.Join(t.TempDir(), "origin")
	if err := os.MkdirAll(origin, 0o750); err != nil {
		t.Fatal(err)
	}
	run := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...) //nolint:gosec // fixed test arguments
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run(origin, "init", "-q", "-b", "main", ".")
	if err := os.WriteFile(filepath.Join(origin, "a.txt"), []byte("hi\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run(origin, "add", ".")
	run(origin, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "commit", "-qm", "init")

	const token = "ghs_" + "crashLeftoverValue"
	cache := filepath.Join(t.TempDir(), "cache")

	// The state a crash between clone and strip leaves on the volume.
	run(filepath.Dir(cache), "clone", "-q", "--depth=1", "--branch", "main",
		"file://x-access-token:"+token+"@"+origin, cache)
	cfg, err := os.ReadFile(filepath.Join(cache, ".git", "config")) //nolint:gosec // a path this test just built from t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(cfg, []byte(token)) {
		t.Fatal("fixture is wrong: the pre-existing clone does not carry the credential, so this test would pass vacuously")
	}

	// A refresh on that existing .git takes the fetch branch, never the clone
	// branch — and must still scrub it.
	r := NewReader("file://"+origin, "main", cache,
		func() (string, error) { return token, nil }, "", "")
	if err := r.refresh(context.Background()); err != nil {
		t.Fatalf("refresh: %v", err)
	}

	cfg, err = os.ReadFile(filepath.Join(cache, ".git", "config")) //nolint:gosec // a path this test just built from t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(cfg, []byte(token)) {
		t.Error("the fetch branch left a credential a previous crash had written into .git/config")
	}
}

// TestRefresh_ScrubsEvenWhenTheFetchFails covers the last early-exit path.
//
// A credential left on disk by an earlier crash must not survive just because
// the network is down: if fetch/reset/checkout returns an error, the scrub has
// to have happened anyway. Otherwise the leak persists for exactly as long as
// the outage, which is when nobody is looking at .git/config.
func TestRefresh_ScrubsEvenWhenTheFetchFails(t *testing.T) {
	tmp := t.TempDir()
	origin := filepath.Join(tmp, "origin")
	if err := os.MkdirAll(origin, 0o750); err != nil {
		t.Fatal(err)
	}
	run := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...) //nolint:gosec // fixed test arguments
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run(origin, "init", "-q", "-b", "main", ".")
	if err := os.WriteFile(filepath.Join(origin, "a.txt"), []byte("hi\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run(origin, "add", ".")
	run(origin, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "commit", "-qm", "init")

	const token = "ghs_" + "outageLeftoverValue"
	cache := filepath.Join(tmp, "cache")
	run(tmp, "clone", "-q", "--depth=1", "--branch", "main",
		"file://x-access-token:"+token+"@"+origin, cache)

	cfgPath := filepath.Join(cache, ".git", "config")
	before, err := os.ReadFile(cfgPath) //nolint:gosec // a path this test just built from t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(before, []byte(token)) {
		t.Fatal("fixture is wrong: the pre-existing clone does not carry the credential")
	}

	// Make the fetch fail the way an outage does, by removing the origin.
	if err := os.RemoveAll(origin); err != nil {
		t.Fatal(err)
	}

	r := NewReader("file://"+origin, "main", cache,
		func() (string, error) { return token, nil }, "", "")
	if err := r.refresh(context.Background()); err == nil {
		t.Fatal("expected the refresh to fail with the origin gone; the test would prove nothing otherwise")
	}

	after, err := os.ReadFile(cfgPath) //nolint:gosec // a path this test just built from t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(after, []byte(token)) {
		t.Error("a failing refresh returned without scrubbing the credential from .git/config")
	}
}

func TestListHumanInputRequests(t *testing.T) {
	dir, r := setupTempRepo(t)
	write := func(rel, content string) {
		t.Helper()
		p := filepath.Join(dir, "platform-gitops", "agents-state", rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := r.ListHumanInputRequests(); err != nil || len(got) != 0 {
		t.Fatalf("empty repo: %v %v", got, err)
	}
	write("mctl-api/proposals/issue-261-x/human-input/request.json", `{"a":1}`)
	write("mctl-api/proposals/issue-262-y/proposal.yaml", `x: 1`) // no request
	write("mctl-web/proposals/issue-5-z/human-input/request.json", `{"b":2}`)
	write("mctl-web/proposals/issue-6-w/human-input/other.json", `{}`) // wrong name
	// A symlinked request must not be followed.
	target := filepath.Join(dir, "secret.json")
	if err := os.WriteFile(target, []byte(`{"secret":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "platform-gitops", "agents-state", "mctl-web", "proposals", "issue-7-l", "human-input")
	if err := os.MkdirAll(link, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(link, "request.json")); err != nil {
		t.Fatal(err)
	}

	// Nor a symlinked human-input directory.
	outside := filepath.Join(dir, "outside")
	if err := os.MkdirAll(outside, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "request.json"), []byte(`{"outside":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	dirLinkParent := filepath.Join(dir, "platform-gitops", "agents-state", "mctl-web", "proposals", "issue-8-d")
	if err := os.MkdirAll(dirLinkParent, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dirLinkParent, "human-input")); err != nil {
		t.Fatal(err)
	}

	got, err := r.ListHumanInputRequests()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d files: %+v", len(got), got)
	}
	seen := map[string]string{}
	for _, f := range got {
		seen[f.Service+"/"+f.Proposal] = string(f.Raw)
	}
	if seen["mctl-api/issue-261-x"] != `{"a":1}` || seen["mctl-web/issue-5-z"] != `{"b":2}` {
		t.Fatalf("files = %v", seen)
	}
}

func TestReadFilesReturnsOneCheckoutAndRefusesPaths(t *testing.T) {
	root := t.TempDir()
	remote := filepath.Join(root, "remote.git")
	work := filepath.Join(root, "work")
	cache := filepath.Join(root, "cache")
	runGit(t, root, "init", "--bare", remote)
	runGit(t, root, "clone", remote, work)
	runGit(t, work, "checkout", "-b", "roadmap-state")
	runGit(t, work, "config", "user.email", "test@example.com")
	runGit(t, work, "config", "user.name", "Test User")
	if err := os.WriteFile(filepath.Join(work, "publication.json"), []byte(`{"v":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	commitAll(t, work, "publish")
	runGit(t, work, "push", "origin", "roadmap-state")
	want := strings.TrimSpace(runGit(t, work, "rev-parse", "HEAD"))

	r := &Reader{repoURL: remote, branch: "roadmap-state", localPath: cache}
	if err := r.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	files, rev, err := r.ReadFiles("publication.json")
	if err != nil {
		t.Fatal(err)
	}
	if rev != want || string(files["publication.json"]) != `{"v":1}` {
		t.Fatalf("rev=%s files=%q, want rev %s", rev, files, want)
	}
	if got, err := r.Revision(); err != nil || got != want {
		t.Fatalf("Revision() = %s, %v", got, err)
	}
	for _, bad := range []string{"../remote.git/HEAD", ".git/config", "", ".", ".."} {
		if _, _, err := r.ReadFiles(bad); err == nil {
			t.Errorf("ReadFiles(%q) was allowed", bad)
		}
	}
	if _, _, err := r.ReadFiles("missing.json"); err == nil {
		t.Error("a missing file read as present")
	}
	outside := filepath.Join(root, "outside.json")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(cache, "link.json")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.ReadFiles("link.json"); err == nil {
		t.Error("a symlink out of the checkout was followed")
	}
	// Before any sync there is no revision to report.
	if _, err := (&Reader{localPath: filepath.Join(root, "never")}).Revision(); err == nil {
		t.Error("an unsynced reader reported a revision")
	}
	// A failed clone into a directory inside another repository must not
	// borrow that repository's HEAD.
	nestedPath := filepath.Join(work, "nested")
	if err := os.MkdirAll(nestedPath, 0o750); err != nil {
		t.Fatal(err)
	}
	nested := &Reader{repoURL: filepath.Join(root, "missing.git"), branch: "roadmap-state", localPath: nestedPath}
	if err := nested.refresh(context.Background()); err == nil {
		t.Fatal("clone of a missing repository succeeded")
	}
	if got, err := nested.Revision(); err == nil {
		t.Errorf("a failed clone reported revision %s", got)
	}
	// The revision tracks what a refresh put on disk.
	if err := os.WriteFile(filepath.Join(work, "publication.json"), []byte(`{"v":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	commitAll(t, work, "publish again")
	runGit(t, work, "push", "origin", "roadmap-state")
	if err := r.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	next := strings.TrimSpace(runGit(t, work, "rev-parse", "HEAD"))
	if got, _ := r.Revision(); got != next || got == want {
		t.Fatalf("after refresh Revision() = %s, want %s", got, next)
	}
}

// LastSync must not wait on the reader lock: refresh() holds the write lock
// across git subprocesses, and auth's freshness gate and the sync-age metric
// read LastSync on the request and scrape paths (mctl-api#411). Fails if
// LastSync takes r.mu.
func TestLastSyncDoesNotWaitOnRefreshLock(t *testing.T) {
	_, r := setupTempRepo(t)
	want := time.Now().Add(-time.Minute).Truncate(time.Nanosecond)
	r.lastSync.Store(want.UnixNano())

	r.mu.Lock() // simulate an in-flight refresh
	defer r.mu.Unlock()
	done := make(chan time.Time, 1)
	go func() { done <- r.LastSync() }()
	select {
	case got := <-done:
		if !got.Equal(want) {
			t.Fatalf("LastSync = %v, want %v", got, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("LastSync blocked on the refresh write lock")
	}
}

func TestLastSyncZeroWhenNeverSynced(t *testing.T) {
	r := NewReader("https://example.invalid/repo.git", "main", t.TempDir(), nil, "", "")
	if got := r.LastSync(); !got.IsZero() {
		t.Fatalf("expected zero LastSync before any refresh, got %v", got)
	}
}

// TryGetTenantsForUser declines instead of waiting while a refresh holds the
// write lock, and otherwise answers exactly like GetTenantsForUser.
func TestTryGetTenantsForUser(t *testing.T) {
	dir, r := setupTempRepo(t)
	writeTenantYAML(t, dir, "billing", `
tenant:
  name: billing
  quotas: {}
  members:
    - userId: alice
`)

	got, ok, err := r.TryGetTenantsForUser("Alice")
	if err != nil || !ok {
		t.Fatalf("TryGetTenantsForUser unlocked: ok=%v err=%v", ok, err)
	}
	if len(got) != 1 || got[0] != "billing" {
		t.Fatalf("expected [billing], got %v", got)
	}

	r.mu.Lock()
	done := make(chan bool, 1)
	go func() {
		_, ok, _ := r.TryGetTenantsForUser("alice")
		done <- ok
	}()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("expected ok=false while the write lock is held")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("TryGetTenantsForUser blocked on the refresh write lock")
	}
	r.mu.Unlock()
}

func TestTenantExists(t *testing.T) {
	dir, r := setupTempRepo(t)
	if _, err := r.TenantExists("billing"); err == nil || !strings.Contains(err.Error(), "never synced") {
		t.Fatalf("a checkout that never synced must not answer: %v", err)
	}
	r.lastSync.Store(time.Now().Add(-CheckoutMaxAge - time.Minute).UnixNano())
	if _, err := r.TenantExists("billing"); err == nil {
		t.Fatal("a stale checkout must not answer")
	}
	r.lastSync.Store(time.Now().UnixNano())

	writeTenantYAML(t, dir, "billing", "tenant:\n  name: billing\n")
	// A directory without values.yaml is still a tenant directory the
	// workflow would find.
	if err := os.MkdirAll(filepath.Join(dir, "platform-gitops", "tenants", "half"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "platform-gitops", "tenants", "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"billing": true, "half": true, "file": true, "fresh": false} {
		got, err := r.TenantExists(name)
		if err != nil || got != want {
			t.Errorf("TenantExists(%q) = %v, %v; want %v", name, got, err, want)
		}
	}
	for _, bad := range []string{"", ".", "..", "a/b", "../tenants", "Bad_Name", "-x", "x", "/etc"} {
		if _, err := r.TenantExists(bad); err == nil {
			t.Errorf("TenantExists(%q) must be an error", bad)
		}
	}
}

func TestTenantExists_UnreadableIsNotAbsent(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir, r := setupTempRepo(t)
	r.lastSync.Store(time.Now().UnixNano())
	tenants := filepath.Join(dir, "platform-gitops", "tenants")
	if err := os.MkdirAll(tenants, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tenants, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(tenants, 0o750) }) //nolint:gosec // test cleanup
	if got, err := r.TenantExists("billing"); err == nil {
		t.Fatalf("an unreadable tenants dir must be an error, got exists=%v", got)
	}
}

func writeServiceValues(t *testing.T, dir, team, component string) {
	t.Helper()
	d := filepath.Join(dir, "platform-gitops", "services", team, component)
	if err := os.MkdirAll(d, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "values.yaml"), []byte("image:\n  tag: 1.0.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestServiceExists(t *testing.T) {
	dir, r := setupTempRepo(t)
	if _, err := r.ServiceExists("labs", "web"); err == nil || !strings.Contains(err.Error(), "never synced") {
		t.Fatalf("a checkout that never synced must not answer: %v", err)
	}
	r.lastSync.Store(time.Now().Add(-CheckoutMaxAge - time.Minute).UnixNano())
	if _, err := r.ServiceExists("labs", "web"); err == nil {
		t.Fatal("a stale checkout must not answer")
	}
	r.lastSync.Store(time.Now().UnixNano())

	// No services directory at all is a broken checkout, not "absent".
	if _, err := r.ServiceExists("labs", "web"); err == nil {
		t.Fatal("a checkout without platform-gitops/services must be an error")
	}

	writeServiceValues(t, dir, "labs", "web")
	// A service directory without values.yaml is not a service.
	if err := os.MkdirAll(filepath.Join(dir, "platform-gitops", "services", "labs", "half"), 0o750); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		team, component string
		want            bool
	}{
		{"labs", "web", true},
		{"labs", "half", false},
		{"labs", "missing", false},
		{"root", "app", false},
		{"other", "web", false},
	} {
		got, err := r.ServiceExists(tc.team, tc.component)
		if err != nil || got != tc.want {
			t.Errorf("ServiceExists(%q, %q) = %v, %v; want %v", tc.team, tc.component, got, err, tc.want)
		}
	}
	for _, bad := range [][2]string{{"", "web"}, {"labs", ""}, {"..", "web"}, {"labs", "../x"}, {"labs", "a/b"}, {"Labs", "web"}} {
		if _, err := r.ServiceExists(bad[0], bad[1]); err == nil {
			t.Errorf("ServiceExists(%q, %q) must be an error", bad[0], bad[1])
		}
	}
}

// A symlink anywhere on the path is not taken as a service, and is not
// silently "absent" either.
func TestServiceExists_SymlinkIsAnError(t *testing.T) {
	dir, r := setupTempRepo(t)
	r.lastSync.Store(time.Now().UnixNano())
	writeServiceValues(t, dir, "labs", "web")
	if err := os.Symlink(filepath.Join(dir, "platform-gitops", "services", "labs"),
		filepath.Join(dir, "platform-gitops", "services", "evil")); err != nil {
		t.Fatal(err)
	}
	if got, err := r.ServiceExists("evil", "web"); err == nil {
		t.Fatalf("a symlinked team directory must be an error, got exists=%v", got)
	}
}

func TestServiceExists_UnreadableIsNotAbsent(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir, r := setupTempRepo(t)
	r.lastSync.Store(time.Now().UnixNano())
	writeServiceValues(t, dir, "labs", "web")
	team := filepath.Join(dir, "platform-gitops", "services", "labs")
	if err := os.Chmod(team, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(team, 0o750) }) //nolint:gosec // test cleanup
	if got, err := r.ServiceExists("labs", "other"); err == nil {
		t.Fatalf("an unreadable team dir must be an error, got exists=%v", got)
	}
}

func TestTenantNames(t *testing.T) {
	dir, r := setupTempRepo(t)
	if _, err := r.TenantNames(); err == nil {
		t.Fatal("a checkout that never synced must not answer")
	}
	r.lastSync.Store(time.Now().UnixNano())
	if _, err := r.TenantNames(); err == nil {
		t.Fatal("a missing tenants directory must be an error, not an empty list")
	}
	writeTenantYAML(t, dir, "labs", "tenant:\n  name: labs\n")
	// A tenant directory whose values.yaml does not parse is still a name.
	writeTenantYAML(t, dir, "broken", ":\n  - [\n")
	names, err := r.TenantNames()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(names, ",") != "broken,labs" {
		t.Errorf("TenantNames = %v", names)
	}
	tenants := filepath.Join(dir, "platform-gitops", "tenants")
	if os.Geteuid() != 0 {
		if err := os.Chmod(tenants, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(tenants, 0o750) }) //nolint:gosec // test cleanup
		if _, err := r.TenantNames(); err == nil {
			t.Fatal("an unreadable tenants dir must be an error")
		}
	}
}

func TestListTenantsStrict(t *testing.T) {
	dir, r := setupTempRepo(t)
	if _, err := r.ListTenantsStrict(); err == nil {
		t.Fatal("a checkout that never synced must not answer")
	}
	r.lastSync.Store(time.Now().UnixNano())
	if _, err := r.ListTenantsStrict(); err == nil {
		t.Fatal("a missing tenants directory must be an error, not an empty list")
	}
	if err := os.MkdirAll(filepath.Join(dir, "platform-gitops", "tenants"), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ListTenantsStrict(); err == nil {
		t.Fatal("an empty tenants directory must be an error")
	}
	writeTenantYAML(t, dir, "labs", "tenant:\n  name: labs\n  members:\n    - userId: alice\n")
	got, err := r.ListTenantsStrict()
	if err != nil || len(got) != 1 || got[0].Members[0].UserID != "alice" {
		t.Fatalf("ListTenantsStrict = %v, %v", got, err)
	}
	// ListTenants skips a tenant it cannot parse; the strict variant must not.
	writeTenantYAML(t, dir, "broken", ":\n  - [\n")
	if _, err := r.ListTenantsStrict(); err == nil {
		t.Fatal("an unparsable tenant must be an error, not a shorter list")
	}
	r.lastSync.Store(time.Now().Add(-CheckoutMaxAge - time.Minute).UnixNano())
	if _, err := r.ListTenantsStrict(); err == nil {
		t.Fatal("a stale checkout must not answer")
	}
}

func TestServiceValuesAt(t *testing.T) {
	dir, r := setupTempRepo(t)
	const sha = "0123456789abcdef0123456789abcdef01234567"
	r.head = sha

	// Never synced and stale checkouts do not answer.
	if _, _, _, _, err := r.ServiceValuesAt("labs", "web"); err == nil {
		t.Fatal("a checkout that never synced must not answer")
	}
	r.lastSync.Store(time.Now().Add(-CheckoutMaxAge - time.Minute).UnixNano())
	if _, _, _, _, err := r.ServiceValuesAt("labs", "web"); err == nil {
		t.Fatal("a stale checkout must not answer")
	}
	r.lastSync.Store(time.Now().UnixNano())

	// A missing services root is a broken checkout, not an absent service.
	if _, _, _, _, err := r.ServiceValuesAt("labs", "web"); err == nil {
		t.Fatal("a missing services root must be an error")
	}

	writeServiceValues(t, dir, "labs", "web")
	data, repo, exists, rev, err := r.ServiceValuesAt("labs", "web")
	if err != nil || !exists || rev != sha || repo != "" || !strings.Contains(string(data), "1.0.0") {
		t.Fatalf("existing: data=%q repo=%q exists=%v rev=%q err=%v", data, repo, exists, rev, err)
	}

	cat := filepath.Join(dir, "platform-gitops", "services", "labs", "web", "catalog-info.yaml")
	if err := os.WriteFile(cat, []byte("metadata:\n  annotations:\n    github.com/source-repo: acme/web\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, repo, _, _, err = r.ServiceValuesAt("labs", "web"); err != nil || repo != "acme/web" {
		t.Fatalf("source repo = %q, %v", repo, err)
	}

	// A documented absence: exists=false, the revision still reported.
	_, _, exists, rev, err = r.ServiceValuesAt("labs", "missing")
	if err != nil || exists || rev != sha {
		t.Fatalf("absent: exists=%v rev=%q err=%v", exists, rev, err)
	}

	// A symlinked values.yaml is an error.
	svc := filepath.Join(dir, "platform-gitops", "services", "labs", "linked")
	if err := os.MkdirAll(svc, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "platform-gitops", "services", "labs", "web", "values.yaml"), filepath.Join(svc, "values.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, _, exists, _, err = r.ServiceValuesAt("labs", "linked"); err == nil || exists {
		t.Fatalf("a symlinked values.yaml must be an error, got exists=%v err=%v", exists, err)
	}

	// An unsynced revision is an error even when the file reads.
	r.head = ""
	if _, _, _, _, err = r.ServiceValuesAt("labs", "web"); err == nil {
		t.Fatal("a checkout with no revision must be an error")
	}
}

func TestBaseServiceChartValuesAt(t *testing.T) {
	dir, r := setupTempRepo(t)
	const sha = "0123456789abcdef0123456789abcdef01234567"
	r.head = sha

	r.lastSync.Store(time.Now().UnixNano())
	// No chart is a broken checkout, not "no defaults".
	if _, err := r.BaseServiceChartValuesAt(sha); err == nil {
		t.Fatal("a missing chart must be an error")
	}
	chart := filepath.Join(dir, "platform-gitops", "helm-charts", "base-service")
	if err := os.MkdirAll(chart, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(chart, "values.yaml"), []byte("replicaCount: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// With the chart in place: a checkout that never synced does not answer.
	r.lastSync.Store(0)
	if _, err := r.BaseServiceChartValuesAt(sha); err == nil {
		t.Fatal("a checkout that never synced must not answer")
	}
	r.lastSync.Store(time.Now().UnixNano())
	data, err := r.BaseServiceChartValuesAt(sha)
	if err != nil || string(data) != "replicaCount: 1\n" {
		t.Fatalf("chart = %q, %v", data, err)
	}

	// Another revision than the service values were read at is an error.
	for _, rev := range []string{"", "fedcba9876543210fedcba9876543210fedcba98"} {
		if _, err := r.BaseServiceChartValuesAt(rev); err == nil {
			t.Fatalf("revision %q must be refused", rev)
		}
	}

	r.lastSync.Store(time.Now().Add(-CheckoutMaxAge - time.Minute).UnixNano())
	if _, err := r.BaseServiceChartValuesAt(sha); err == nil {
		t.Fatal("a stale checkout must not answer")
	}
	r.lastSync.Store(time.Now().UnixNano())

	// A symlinked values.yaml or chart directory is an error.
	other := filepath.Join(dir, "elsewhere.yaml")
	if err := os.WriteFile(other, []byte("replicaCount: 9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(chart, "values.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(chart, "values.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.BaseServiceChartValuesAt(sha); err == nil {
		t.Fatal("a symlinked values.yaml must be an error")
	}
	if err := os.RemoveAll(chart); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, chart); err != nil {
		t.Fatal(err)
	}
	if _, err := r.BaseServiceChartValuesAt(sha); err == nil {
		t.Fatal("a symlinked chart directory must be an error")
	}

}

// A tag named like the branch must never be what the reader serves, on the
// first sync or on a later one, whether or not the branch exists.
func TestRefreshIgnoresTagNamedLikeBranch(t *testing.T) {
	setup := func(t *testing.T) (work string, r *Reader) {
		t.Helper()
		root := t.TempDir()
		remote := filepath.Join(root, "remote.git")
		work = filepath.Join(root, "work")
		runGit(t, root, "init", "--bare", remote)
		runGit(t, root, "clone", remote, work)
		runGit(t, work, "checkout", "-b", "main")
		runGit(t, work, "config", "user.email", "test@example.com")
		runGit(t, work, "config", "user.name", "Test User")
		writeTenantYAML(t, work, "alpha", `tenant: {name: alpha, quotas: {}}`)
		commitAll(t, work, "branch content")
		runGit(t, work, "push", "origin", "refs/heads/main")
		return work, &Reader{repoURL: remote, branch: "main", localPath: filepath.Join(root, "cache")}
	}
	// pushTag puts a tag named main on an unrelated commit with its own tenant.
	pushTag := func(t *testing.T, work string) {
		t.Helper()
		runGit(t, work, "checkout", "--orphan", "other")
		runGit(t, work, "rm", "-rfq", ".")
		writeTenantYAML(t, work, "tagged", `tenant: {name: tagged, quotas: {}}`)
		commitAll(t, work, "tag content")
		runGit(t, work, "tag", "main")
		runGit(t, work, "push", "origin", "refs/tags/main")
	}
	assertBranchContent := func(t *testing.T, r *Reader) {
		t.Helper()
		if _, err := r.GetTenant("alpha"); err != nil {
			t.Errorf("GetTenant(alpha): %v", err)
		}
		if _, err := r.GetTenant("tagged"); err == nil {
			t.Error("the tag's content was checked out")
		}
	}

	t.Run("tag and branch, first sync", func(t *testing.T) {
		work, r := setup(t)
		pushTag(t, work)
		if err := r.refresh(context.Background()); err != nil {
			t.Fatalf("refresh: %v", err)
		}
		assertBranchContent(t, r)
	})
	t.Run("tag added after first sync", func(t *testing.T) {
		work, r := setup(t)
		if err := r.refresh(context.Background()); err != nil {
			t.Fatalf("initial refresh: %v", err)
		}
		pushTag(t, work)
		if err := r.refresh(context.Background()); err != nil {
			t.Fatalf("refresh: %v", err)
		}
		assertBranchContent(t, r)
	})
	t.Run("only the tag, first sync", func(t *testing.T) {
		work, r := setup(t)
		pushTag(t, work)
		runGit(t, r.repoURL, "update-ref", "-d", "refs/heads/main")
		if err := r.refresh(context.Background()); err == nil {
			t.Fatal("refresh succeeded without the branch")
		}
		if _, err := r.GetTenant("tagged"); err == nil {
			t.Error("the tag's content was checked out")
		}
		if !r.LastSync().IsZero() {
			t.Error("a failed refresh recorded a sync")
		}
		if left, err := os.ReadDir(r.localPath); err != nil || len(left) != 0 {
			t.Errorf("a failed first sync left %v behind (%v)", left, err)
		}
	})
	t.Run("branch removed after first sync", func(t *testing.T) {
		work, r := setup(t)
		if err := r.refresh(context.Background()); err != nil {
			t.Fatalf("initial refresh: %v", err)
		}
		pushTag(t, work)
		runGit(t, r.repoURL, "update-ref", "-d", "refs/heads/main")
		if err := r.refresh(context.Background()); err == nil {
			t.Fatal("refresh succeeded without the branch")
		}
		assertBranchContent(t, r)
	})
}

func TestRefreshKeepsNonEmptyDirectoryThatIsNotACheckout(t *testing.T) {
	dir := t.TempDir()
	keep := filepath.Join(dir, "keep")
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &Reader{repoURL: filepath.Join(t.TempDir(), "remote.git"), branch: "main", localPath: dir}
	if err := r.refresh(context.Background()); err == nil {
		t.Fatal("refresh succeeded into a non-empty directory")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("existing file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf(".git was created: %v", err)
	}
}

// The unborn branch git init picks must not stand in the way of the configured
// one: with a default of master, refs/heads/master blocks master/release.
func TestRefreshBranchUnderGitDefaultBranchName(t *testing.T) {
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "init.defaultBranch")
	t.Setenv("GIT_CONFIG_VALUE_0", "master")

	root := t.TempDir()
	remote := filepath.Join(root, "remote.git")
	work := filepath.Join(root, "work")
	runGit(t, root, "init", "--bare", remote)
	runGit(t, root, "clone", remote, work)
	runGit(t, work, "checkout", "-b", "master/release")
	runGit(t, work, "config", "user.email", "test@example.com")
	runGit(t, work, "config", "user.name", "Test User")
	writeTenantYAML(t, work, "alpha", `tenant: {name: alpha, quotas: {}}`)
	commitAll(t, work, "release content")
	runGit(t, work, "push", "origin", "refs/heads/master/release")

	r := &Reader{repoURL: remote, branch: "master/release", localPath: filepath.Join(root, "cache")}
	for _, sync := range []string{"first", "second"} {
		if err := r.refresh(context.Background()); err != nil {
			t.Fatalf("%s refresh: %v", sync, err)
		}
	}
	if _, err := r.GetTenant("alpha"); err != nil {
		t.Fatalf("GetTenant(alpha): %v", err)
	}
	if got := strings.TrimSpace(runGit(t, r.localPath, "symbolic-ref", "HEAD")); got != "refs/heads/master/release" {
		t.Fatalf("HEAD = %q", got)
	}
}

// Without the branch, git expands even a full ref name (refs/tags/%s,
// refs/heads/%s, ...), so a ref literally named after it would be fetched.
func TestRefreshRefusesRefNamedAfterTheFullBranchRef(t *testing.T) {
	for _, decoy := range []string{
		"refs/heads/refs/heads/main",
		"refs/tags/refs/heads/main",
		"refs/refs/heads/main",
	} {
		t.Run(decoy, func(t *testing.T) {
			root := t.TempDir()
			remote := filepath.Join(root, "remote.git")
			work := filepath.Join(root, "work")
			runGit(t, root, "init", "--bare", remote)
			runGit(t, root, "clone", remote, work)
			runGit(t, work, "checkout", "-b", "main")
			runGit(t, work, "config", "user.email", "test@example.com")
			runGit(t, work, "config", "user.name", "Test User")
			writeTenantYAML(t, work, "alpha", `tenant: {name: alpha, quotas: {}}`)
			commitAll(t, work, "branch content")
			runGit(t, work, "push", "origin", "refs/heads/main")

			r := &Reader{repoURL: remote, branch: "main", localPath: filepath.Join(root, "cache")}
			if err := r.refresh(context.Background()); err != nil {
				t.Fatalf("initial refresh: %v", err)
			}

			writeTenantYAML(t, work, "decoy", `tenant: {name: decoy, quotas: {}}`)
			commitAll(t, work, "decoy content")
			runGit(t, work, "push", "origin", "HEAD:"+decoy)
			runGit(t, remote, "update-ref", "-d", "refs/heads/main")

			if err := r.refresh(context.Background()); err == nil {
				t.Error("refresh succeeded without the branch")
			}
			if _, err := r.GetTenant("decoy"); err == nil {
				t.Errorf("the content of %s was checked out", decoy)
			}
		})
	}
}

// The URL ends the FETCH_HEAD line and must not count as naming the branch.
func TestRefreshIgnoresBranchTextInRemotePath(t *testing.T) {
	root := t.TempDir()
	name := "x\tbranch 'main' of mirror.git"
	remote := filepath.Join(root, name)
	work := filepath.Join(root, "work")
	runGit(t, root, "init", "--bare", remote)
	runGit(t, root, "clone", remote, work)
	runGit(t, work, "checkout", "-b", "main")
	runGit(t, work, "config", "user.email", "test@example.com")
	runGit(t, work, "config", "user.name", "Test User")
	writeTenantYAML(t, work, "alpha", `tenant: {name: alpha, quotas: {}}`)
	commitAll(t, work, "branch content")
	runGit(t, work, "push", "origin", "refs/heads/main")

	r := &Reader{repoURL: remote, branch: "main", localPath: filepath.Join(root, "cache")}
	if err := r.refresh(context.Background()); err != nil {
		t.Fatalf("initial refresh: %v", err)
	}
	runGit(t, work, "push", "origin", "HEAD:refs/heads/refs/heads/main")
	runGit(t, remote, "update-ref", "-d", "refs/heads/main")
	if err := r.refresh(context.Background()); err == nil {
		t.Fatal("refresh succeeded without the branch")
	}
}

// A first clone takes the remote's object format.
func TestRefreshSHA256Remote(t *testing.T) {
	root := t.TempDir()
	remote := filepath.Join(root, "remote.git")
	work := filepath.Join(root, "work")
	runGit(t, root, "init", "--bare", "--object-format=sha256", remote)
	runGit(t, root, "clone", remote, work)
	runGit(t, work, "checkout", "-b", "main")
	runGit(t, work, "config", "user.email", "test@example.com")
	runGit(t, work, "config", "user.name", "Test User")
	writeTenantYAML(t, work, "alpha", `tenant: {name: alpha, quotas: {}}`)
	commitAll(t, work, "branch content")
	runGit(t, work, "push", "origin", "refs/heads/main")

	r := &Reader{repoURL: remote, branch: "main", localPath: filepath.Join(root, "cache")}
	if err := r.refresh(context.Background()); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if _, err := r.GetTenant("alpha"); err != nil {
		t.Fatalf("GetTenant(alpha): %v", err)
	}
}
