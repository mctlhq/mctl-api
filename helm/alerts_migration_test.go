package helm_test

import (
	"os/exec"
	"strings"
	"testing"
)

func TestAlertMigrationHook(t *testing.T) {
	helm := requireHelm(t)
	renderRelease := func(release string, wantOK bool, values ...string) string {
		t.Helper()
		args := []string{"template", release, "."}
		for _, v := range values {
			if v == "alertsMigration=null" {
				// Simulate --reuse-values from a chart without this map.
				args = append(args, "--set", v)
			} else {
				args = append(args, "--set-string", v)
			}
		}
		// #nosec G204 -- fixed chart path and test-only values.
		out, err := exec.Command(helm, args...).CombinedOutput()
		if (err == nil) != wantOK {
			t.Fatalf("unexpected render outcome %v: %s", err, out)
		}
		return string(out)
	}
	render := func(ok bool, values ...string) string {
		return renderRelease("mctl-api", ok, values...)
	}
	db := "env.AUDIT_DB_URL=fixture"
	hook := "alertsMigration.mode=hook"
	secret := "alertsMigration.ownerSecret=alerts-owner"
	digest := "sha256:" + strings.Repeat("a", 64)
	pin := "alertsMigration.digest=" + digest
	if out := render(false, db, "alertsMigration=null"); !strings.Contains(out, "set alertsMigration.mode") {
		t.Fatal("legacy values must still enforce the database gate")
	}
	for _, suffix := range []string{"a", "b"} {
		release := strings.Repeat("x", 52) + suffix
		if out := renderRelease(release, true, hook, secret, pin); !strings.Contains(out, "name: "+release+"-alerts-db\n") {
			t.Fatal("migration Job must retain the full release name")
		}
	}
	render(false, db)
	render(false, "env.ALERT_DB_URL=fixture")
	render(false, hook, secret)
	render(false, hook, pin)
	render(false, hook, pin, secret, "envFromSecret=alerts-owner")
	render(false, hook, pin, secret, "envFromOptionalSecrets[0]=alerts-owner")
	external := "alertsMigration.mode=external"
	render(false, db, external)
	render(false, db, external, "alertsMigration.digest=latest")
	pinned := render(true, db, external, pin)
	if strings.Count(pinned, "@"+digest) != 1 {
		t.Fatal("external migration requires a pinned API image")
	}
	for _, out := range []string{render(true), render(true, "alertsMigration=null"), pinned} {
		if strings.Contains(out, "alerts-migrate") {
			t.Fatal("unexpected job")
		}
	}
	out := render(true, db, hook, secret, pin, "postgresCA.secretName=ca")
	if strings.Count(out, "@"+digest) != 2 || strings.Count(out, "alerts-owner") != 1 {
		t.Fatal("image pin or owner isolation failed")
	}
	for _, key := range []string{"helm.sh/hook: pre-install,pre-upgrade", "/usr/local/bin/alerts-migrate", "automountServiceAccountToken: false", "ALERTS_MIGRATION_URL"} {
		if !strings.Contains(out, key) {
			t.Fatalf("missing %s", key)
		}
	}
}
