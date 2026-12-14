package auth

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

const dialogsStatusToken32 = "dialogs-status-token-0123456789abcdef" //nolint:gosec // test fixture, not a credential

// The dialogs-status principal authenticates from its own token, on both the
// federation registry and the legacy chain, and carries nothing but its
// tenants: no admin, no service, no groups, no named permission.
func TestDialogsStatusAuthenticatesNarrowly(t *testing.T) {
	t.Setenv("AUTH_REQUIRED", "true")
	t.Setenv("MCTL_AGENT_SERVICE_TOKEN", "svc-token-123")
	t.Setenv("MCTL_DIALOGS_STATUS_TOKEN", dialogsStatusToken32)
	t.Setenv("MCTL_DIALOGS_STATUS_TEAMS", " labs , ops ")
	for _, disabled := range []string{"", "1"} {
		t.Run("federation_disabled="+disabled, func(t *testing.T) {
			t.Setenv("MCTL_FEDERATION_DISABLED", disabled)
			u := authAs(t, dialogsStatusToken32)
			if u == nil || !u.IsDialogsStatus() || u.ID != DialogsStatusUserID {
				t.Fatalf("user = %+v", u)
			}
			if got := u.DialogsStatusTeams(); !slices.Equal(got, []string{"labs", "ops"}) {
				t.Fatalf("teams = %v", got)
			}
			if u.IsAdmin() || u.IsService() || u.IsAgent() || len(u.Groups) != 0 {
				t.Fatalf("carries authority: admin=%v service=%v agent=%v groups=%v", u.IsAdmin(), u.IsService(), u.IsAgent(), u.Groups)
			}
			for _, p := range []string{PermissionUsageWrite, PermissionEvidenceWrite, PermissionSecurityIngest,
				PermissionBridgeProvider, PermissionGlovoControlDispatch, PermissionSecurityRemediate, ""} {
				if u.HasPermission(p) {
					t.Errorf("holds permission %q", p)
				}
			}
			for tenant, want := range map[string]bool{"labs": true, "ops": true, "other": false, "admins": false, "": false, "lab": false} {
				if got := u.HasTenantAccess(tenant); got != want {
					t.Errorf("HasTenantAccess(%q) = %v, want %v", tenant, got, want)
				}
			}
			id, ok := u.Identity()
			if !ok || id.Provider != ProviderService || id.Subject != DialogsStatusUserID || id.Kind != KindService {
				t.Fatalf("identity = %+v ok=%v", id, ok)
			}
			if svc := authAs(t, "svc-token-123"); svc == nil || !svc.IsService() || svc.IsDialogsStatus() {
				t.Fatalf("service principal = %+v", svc)
			}
			if w := authAs(t, dialogsStatusToken32+"x"); w.IsDialogsStatus() {
				t.Fatalf("a wrong token authenticated as %+v", w)
			}
		})
	}
}

// Principal mode drops a service's groups and decides admin by principal; the
// dialogs-status tenants are not groups, so they survive and admin does not
// appear.
func TestDialogsStatusUnderPrincipalAuthz(t *testing.T) {
	u := NewDialogsStatusUser([]string{"labs"})
	if err := (&PrincipalAuthz{Admins: map[string]bool{}}).Apply(u); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if u.IsAdmin() || !u.HasTenantAccess("labs") || u.HasTenantAccess("other") {
		t.Fatalf("admin=%v labs=%v other=%v", u.IsAdmin(), u.HasTenantAccess("labs"), u.HasTenantAccess("other"))
	}
}

// A token that is short, or equal to any other principal's token, refuses
// this principal; the other side refuses the shared value too.
func TestDialogsStatusTokenThatCouldBeConfusedIsRefused(t *testing.T) {
	t.Setenv("AUTH_REQUIRED", "true")
	t.Setenv("MCTL_DIALOGS_STATUS_TEAMS", "labs")
	cases := []struct {
		name string
		env  map[string]string
		// other reports whether the other principal still won the token.
		other func(*User) bool
	}{
		{"service token", map[string]string{"MCTL_AGENT_SERVICE_TOKEN": dialogsStatusToken32}, nil},
		{"usage writer", map[string]string{"MCTL_USAGE_WRITER_TOKEN": dialogsStatusToken32}, (*User).IsUsageWriter},
		{"evidence writer", map[string]string{"MCTL_EVIDENCE_WRITER_TOKEN": dialogsStatusToken32}, (*User).IsEvidenceWriter},
		{"registry publisher", map[string]string{"MCTL_REGISTRY_PUBLISHER_TOKEN": dialogsStatusToken32}, (*User).IsRegistryPublisher},
		{"support producer", map[string]string{"MCTL_SUPPORT_INCIDENT_PRODUCER_TOKEN": dialogsStatusToken32}, (*User).IsSupportIncidentProducer},
		{"surface", map[string]string{"MCTL_SURFACE_TELEGRAM_TOKEN": dialogsStatusToken32}, func(u *User) bool { _, ok := u.Surface(); return ok }},
		{"security provider", map[string]string{"SECURITY_PROVIDERS": secProvidersJSON, "MCTL_SECURITY_PROVIDER_TOKENS": "trivy=" + dialogsStatusToken32},
			func(u *User) bool { return u.SecurityProviderRef() != "" }},
		{"glovo facade", map[string]string{"MCTL_GLOVO_FACADE_TOKEN": dialogsStatusToken32}, (*User).IsGlovoFacade},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, ok := c.env["MCTL_AGENT_SERVICE_TOKEN"]; !ok {
				t.Setenv("MCTL_AGENT_SERVICE_TOKEN", "svc-token-123")
			}
			for k, v := range c.env {
				t.Setenv(k, v)
			}
			t.Setenv("MCTL_DIALOGS_STATUS_TOKEN", dialogsStatusToken32)
			if err := ValidateDialogsStatusEnv(); err == nil {
				t.Fatal("boot accepted a token shared with another principal")
			}
			u := authAs(t, dialogsStatusToken32)
			if u.IsDialogsStatus() {
				t.Fatal("minted the dialogs-status principal from a shared token")
			}
			if c.other != nil && u != nil && c.other(u) {
				t.Fatalf("the other principal still authenticates with the shared token: %+v", u)
			}
		})
	}
	t.Run("glovo worker file", func(t *testing.T) {
		t.Setenv("MCTL_AGENT_SERVICE_TOKEN", "svc-token-123")
		path := filepath.Join(t.TempDir(), "worker")
		if err := os.WriteFile(path, []byte(dialogsStatusToken32+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("MCTL_GLOVO_WORKER_TOKEN_FILE", path)
		t.Setenv("MCTL_DIALOGS_STATUS_TOKEN", dialogsStatusToken32)
		if err := ValidateDialogsStatusEnv(); err == nil {
			t.Fatal("boot accepted a token shared with the Glovo worker")
		}
		if u := authAs(t, dialogsStatusToken32); u.IsDialogsStatus() || u.IsGlovoWorker() {
			t.Fatalf("a token shared with the Glovo worker still authenticates: %+v", u)
		}
	})
	t.Run("glovo worker file unreadable", func(t *testing.T) {
		t.Setenv("MCTL_AGENT_SERVICE_TOKEN", "svc-token-123")
		// A directory: configured, but ReadFile fails.
		t.Setenv("MCTL_GLOVO_WORKER_TOKEN_FILE", t.TempDir())
		t.Setenv("MCTL_DIALOGS_STATUS_TOKEN", dialogsStatusToken32)
		if err := ValidateDialogsStatusEnv(); err == nil || !strings.Contains(err.Error(), "MCTL_GLOVO_WORKER_TOKEN_FILE") {
			t.Fatalf("ValidateDialogsStatusEnv() = %v, want a refusal naming MCTL_GLOVO_WORKER_TOKEN_FILE", err)
		}
		if u := authAs(t, dialogsStatusToken32); u.IsDialogsStatus() {
			t.Fatalf("minted although the worker token could not be compared: %+v", u)
		}
	})
	t.Run("ref token after a long line", func(t *testing.T) {
		t.Setenv("MCTL_AGENT_SERVICE_TOKEN", "svc-token-123")
		t.Setenv("SECURITY_PROVIDERS", secProvidersJSON)
		t.Setenv("MCTL_SECURITY_PROVIDER_TOKENS", "junk="+strings.Repeat("x", 70*1024)+"\ntrivy="+dialogsStatusToken32)
		t.Setenv("MCTL_DIALOGS_STATUS_TOKEN", dialogsStatusToken32)
		if err := ValidateDialogsStatusEnv(); err == nil {
			t.Fatal("boot accepted a token shared with a security provider listed after a long line")
		}
		if u := authAs(t, dialogsStatusToken32); u.IsDialogsStatus() {
			t.Fatalf("minted from a token shared with a security provider: %+v", u)
		}
	})
	t.Run("ref syntax in a single-token variable is not split", func(t *testing.T) {
		t.Setenv("MCTL_AGENT_SERVICE_TOKEN", "prefix="+dialogsStatusToken32)
		t.Setenv("MCTL_DIALOGS_STATUS_TOKEN", dialogsStatusToken32)
		if err := ValidateDialogsStatusEnv(); err != nil {
			t.Fatalf("ValidateDialogsStatusEnv() = %v", err)
		}
		if u := authAs(t, dialogsStatusToken32); !u.IsDialogsStatus() {
			t.Fatalf("a distinct token was refused: %+v", u)
		}
	})
	for name, tok := range map[string]string{
		"line break": "dialogs-status-token-01234567\n89abcdef",
		"space":      "dialogs-status-token-01234567 89abcdef",
		"DEL":        "dialogs-status-token-01234567\x7f89abcdef",
		"non-ASCII":  "dialogs-status-token-01234567\u00e989abcdef",
	} {
		t.Run(name+" inside", func(t *testing.T) {
			t.Setenv("MCTL_DIALOGS_STATUS_TOKEN", tok)
			if err := ValidateDialogsStatusEnv(); err == nil {
				t.Fatalf("boot accepted a token with a %s inside", name)
			}
			if u := authAs(t, tok); u.IsDialogsStatus() {
				t.Fatalf("minted from a token with a %s inside", name)
			}
		})
	}
	t.Run("glovo worker file is a FIFO", func(t *testing.T) {
		fifo := filepath.Join(t.TempDir(), "fifo")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Skipf("mkfifo: %v", err)
		}
		t.Setenv("MCTL_GLOVO_WORKER_TOKEN_FILE", fifo)
		t.Setenv("MCTL_DIALOGS_STATUS_TOKEN", dialogsStatusToken32)
		done := make(chan error, 1)
		go func() { done <- ValidateDialogsStatusEnv() }()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("boot accepted a FIFO as the Glovo worker token file")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("boot blocked on a FIFO")
		}
	})
	t.Run("glovo worker file empty", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "worker")
		for _, content := range []string{"", "\n", " \t\r\n"} {
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("MCTL_GLOVO_WORKER_TOKEN_FILE", path)
			t.Setenv("MCTL_DIALOGS_STATUS_TOKEN", dialogsStatusToken32)
			if err := ValidateDialogsStatusEnv(); err == nil {
				t.Fatalf("boot accepted a blank Glovo worker token file %q without a comparison", content)
			}
		}
	})
	t.Run("glovo worker path is not quoted", func(t *testing.T) {
		pasted := filepath.Join(t.TempDir(), "Pasted-Secret-0123456789abcdefXYZ")
		t.Setenv("MCTL_GLOVO_WORKER_TOKEN_FILE", pasted)
		t.Setenv("MCTL_DIALOGS_STATUS_TOKEN", dialogsStatusToken32)
		if err := ValidateDialogsStatusEnv(); err == nil || strings.Contains(err.Error(), "Pasted-Secret") {
			t.Fatalf("ValidateDialogsStatusEnv() = %v, want a refusal without the path", err)
		}
	})
	t.Run("too short", func(t *testing.T) {
		t.Setenv("MCTL_DIALOGS_STATUS_TOKEN", "short-dialogs-token")
		if err := ValidateDialogsStatusEnv(); err == nil {
			t.Fatal("boot accepted a short token")
		}
		if u := authAs(t, "short-dialogs-token"); u.IsDialogsStatus() {
			t.Fatal("minted from a short token")
		}
	})
	t.Run("unset", func(t *testing.T) {
		t.Setenv("MCTL_DIALOGS_STATUS_TOKEN", "")
		if u := authAs(t, ""); u.IsDialogsStatus() {
			t.Fatal("minted from an empty token")
		}
	})
}

// The tenants are required with the token: missing or malformed ones refuse
// boot (ValidateDialogsStatusEnv) and, should a process start anyway, leave
// the principal disabled.
func TestDialogsStatusTeamsAreRequired(t *testing.T) {
	t.Setenv("AUTH_REQUIRED", "true")
	t.Setenv("MCTL_AGENT_SERVICE_TOKEN", "svc-token-123")
	t.Setenv("MCTL_DIALOGS_STATUS_TOKEN", dialogsStatusToken32)
	for _, raw := range []string{"", "  ", "labs,", ",labs", "Labs", "labs/x", "admins", "labs,labs", "-labs", "labs-", strings.Repeat("a", 64)} {
		t.Run(raw, func(t *testing.T) {
			t.Setenv("MCTL_DIALOGS_STATUS_TEAMS", raw)
			if err := ValidateDialogsStatusEnv(); err == nil || !strings.Contains(err.Error(), "MCTL_DIALOGS_STATUS_TEAMS") {
				t.Fatalf("ValidateDialogsStatusEnv() = %v, want a refusal naming MCTL_DIALOGS_STATUS_TEAMS", err)
			}
			if u := authAs(t, dialogsStatusToken32); u.IsDialogsStatus() {
				t.Fatalf("minted with MCTL_DIALOGS_STATUS_TEAMS=%q: %+v", raw, u)
			}
		})
	}
	t.Run("token pasted as teams is not quoted", func(t *testing.T) {
		secret := "Pasted-Secret-0123456789abcdefXYZ"
		t.Setenv("MCTL_DIALOGS_STATUS_TEAMS", secret)
		if err := ValidateDialogsStatusEnv(); err == nil || strings.Contains(err.Error(), secret) {
			t.Fatalf("ValidateDialogsStatusEnv() = %v, want a refusal without the value", err)
		}
	})
	t.Run("valid", func(t *testing.T) {
		t.Setenv("MCTL_DIALOGS_STATUS_TEAMS", "labs,ops-2")
		if err := ValidateDialogsStatusEnv(); err != nil {
			t.Fatalf("ValidateDialogsStatusEnv() = %v", err)
		}
	})
	t.Run("whitespace-only token refuses boot", func(t *testing.T) {
		t.Setenv("MCTL_DIALOGS_STATUS_TOKEN", " \n\t")
		t.Setenv("MCTL_DIALOGS_STATUS_TEAMS", "labs")
		if err := ValidateDialogsStatusEnv(); err == nil {
			t.Fatal("boot accepted a token that is only whitespace")
		}
	})
	t.Run("no token, no requirement", func(t *testing.T) {
		t.Setenv("MCTL_DIALOGS_STATUS_TOKEN", "")
		t.Setenv("MCTL_DIALOGS_STATUS_TEAMS", "")
		if err := ValidateDialogsStatusEnv(); err != nil {
			t.Fatalf("ValidateDialogsStatusEnv() = %v", err)
		}
	})
}

// A minted principal cannot be widened through the slice it was built from
// or the one it hands out.
func TestDialogsStatusTeamsAreCopied(t *testing.T) {
	teams := []string{"labs"}
	u := NewDialogsStatusUser(teams)
	teams[0] = "other"
	got := u.DialogsStatusTeams()
	got[0] = "other"
	if !u.HasTenantAccess("labs") || u.HasTenantAccess("other") {
		t.Fatal("the principal's tenants changed from outside")
	}
	if (&User{ID: DialogsStatusUserID}).IsDialogsStatus() {
		t.Fatal("the user id alone made a dialogs-status principal")
	}
}

// No principal record or group can make the dialogs-status principal an
// admin or widen its tenants.
func TestDialogsStatusIsNeverAdmin(t *testing.T) {
	u := NewDialogsStatusUser([]string{"labs"})
	u.platformAdmin = true
	u.Groups = []string{"admins", "other"}
	if u.IsAdmin() {
		t.Fatal("dialogs-status principal is an admin")
	}
	if u.HasTenantAccess("other") || !u.HasTenantAccess("labs") {
		t.Fatal("dialogs-status tenant access widened")
	}
	if tenants, all := u.TenantScope(); all || len(tenants) != 1 || tenants[0] != "labs" {
		t.Fatalf("TenantScope = %v, %v", tenants, all)
	}
}
