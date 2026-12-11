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

package dburl

import (
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestEnforceTLS_Empty(t *testing.T) {
	got, err := EnforceTLS("")
	if err != nil {
		t.Fatal(err)
	}
	if got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestEnforceTLS_AllowInsecure(t *testing.T) {
	t.Setenv("ALLOW_INSECURE_DB", "1")
	in := "postgresql://u@db:5432/mctl-api?sslmode=disable"
	got, err := EnforceTLS(in)
	if err != nil {
		t.Fatal(err)
	}
	if got != in {
		t.Fatalf("expected unchanged, got %q", got)
	}
}

func TestEnforceTLS_DisableBecomesRequire(t *testing.T) {
	t.Setenv("ALLOW_INSECURE_DB", "")
	t.Setenv("PGSSLROOTCERT", "")
	in := "postgresql://u@shared-pg-rw.platform-db.svc:5432/mctl-api?sslmode=disable"
	got, err := EnforceTLS(in)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("sslmode") != "require" {
		t.Fatalf("sslmode=%q, want require", u.Query().Get("sslmode"))
	}
	if u.User.Username() != "u" {
		t.Fatalf("user rewritten: %q", u.User.Username())
	}
	if u.Host != "shared-pg-rw.platform-db.svc:5432" {
		t.Fatalf("host rewritten: %q", u.Host)
	}
}

func TestEnforceTLS_MissingModeBecomesRequire(t *testing.T) {
	t.Setenv("ALLOW_INSECURE_DB", "")
	t.Setenv("PGSSLROOTCERT", "")
	got, err := EnforceTLS("postgresql://u@db:5432/mctl-api")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("sslmode") != "require" {
		t.Fatalf("sslmode=%q, want require", u.Query().Get("sslmode"))
	}
}

func TestEnforceTLS_LeavesRequireAndVerify(t *testing.T) {
	t.Setenv("ALLOW_INSECURE_DB", "")
	t.Setenv("PGSSLROOTCERT", "")
	for _, mode := range []string{"require", "verify-ca", "verify-full"} {
		in := "postgresql://u@db:5432/mctl-api?sslmode=" + mode
		got, err := EnforceTLS(in)
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(got)
		if err != nil {
			t.Fatal(err)
		}
		if u.Query().Get("sslmode") != mode {
			t.Fatalf("sslmode=%q, want %s", u.Query().Get("sslmode"), mode)
		}
	}
}

func TestEnforceTLS_VerifyFullWhenCAPresent(t *testing.T) {
	t.Setenv("ALLOW_INSECURE_DB", "")
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(ca, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PGSSLROOTCERT", ca)
	got, err := EnforceTLS("postgresql://u@db:5432/mctl-api?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("sslmode") != "verify-full" {
		t.Fatalf("sslmode=%q, want verify-full", u.Query().Get("sslmode"))
	}
	if u.Query().Get("sslrootcert") != ca {
		t.Fatalf("sslrootcert=%q, want %q", u.Query().Get("sslrootcert"), ca)
	}
}

func TestEnforceTLS_ParseErrorOmitsDSN(t *testing.T) {
	t.Setenv("ALLOW_INSECURE_DB", "")
	_, err := EnforceTLS("postgresql://u:dummy-pass@[")
	if err == nil {
		t.Fatal("expected parse error")
	}
	if strings.Contains(err.Error(), "dummy-pass") || strings.Contains(err.Error(), "postgresql://") {
		t.Fatalf("parse error leaked DSN: %v", err)
	}
}

// The rewritten URL must mean to pgx what the original meant: only the TLS
// settings may change. pgx parses query values like libpq, where "+" is a
// literal plus, while net/url's form encoding reads and writes a space as "+".
func TestEnforceTLS_URLKeepsItsMeaningForPgx(t *testing.T) {
	t.Setenv("ALLOW_INSECURE_DB", "")
	t.Setenv("PGSSLROOTCERT", "")
	in := "postgresql://u:p%2Bw%40rd@db:5432/mctl-api?sslmode=disable" +
		"&options=-c%20role%3Dmctl_api&application_name=a+b"
	got, err := EnforceTLS(in)
	if err != nil {
		t.Fatal(err)
	}
	want, err := pgconn.ParseConfig(in)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := pgconn.ParseConfig(got)
	if err != nil {
		t.Fatalf("pgx cannot parse the rewritten URL %q: %v", got, err)
	}
	if cfg.TLSConfig == nil {
		t.Fatalf("rewritten URL %q does not require TLS", got)
	}
	if cfg.RuntimeParams["options"] != "-c role=mctl_api" || cfg.RuntimeParams["application_name"] != "a+b" {
		t.Fatalf("query values changed: options=%q application_name=%q (from %q)",
			cfg.RuntimeParams["options"], cfg.RuntimeParams["application_name"], got)
	}
	if cfg.User != want.User || cfg.Password != want.Password || cfg.Host != want.Host ||
		cfg.Port != want.Port || cfg.Database != want.Database || !maps.Equal(cfg.RuntimeParams, want.RuntimeParams) {
		t.Fatalf("pgx reads the rewritten URL differently from the original:\n got %s@%s:%d/%s %v\nwant %s@%s:%d/%s %v",
			cfg.User, cfg.Host, cfg.Port, cfg.Database, cfg.RuntimeParams,
			want.User, want.Host, want.Port, want.Database, want.RuntimeParams)
	}
}

// requireTLS fails unless every connection attempt pgx would make for cfg
// uses TLS: no plaintext first try and no plaintext fallback.
func requireTLS(t *testing.T, cfg *pgconn.Config, in, out string) {
	t.Helper()
	if cfg.TLSConfig == nil {
		t.Fatalf("%q became %q, which pgx connects to without TLS", in, out)
	}
	for _, fb := range cfg.Fallbacks {
		if fb.TLSConfig == nil {
			t.Fatalf("%q became %q, which pgx falls back to plaintext on", in, out)
		}
	}
}

// EnforceTLS must decide on the settings pgx reads, and pgx must read the
// result the same way apart from TLS. Since pgx v5.11.0 the last of a repeated
// URI query key wins, ";" is data, and keyword/value strings follow libpq's
// quoting and backslash rules. Each input here was misread before, and most of
// the misreadings let pgx connect without TLS.
func TestEnforceTLS_ReadsLikePgx(t *testing.T) {
	t.Setenv("ALLOW_INSECURE_DB", "")
	t.Setenv("PGSSLROOTCERT", "")
	for _, in := range []string{
		"postgres://u@db:5432/x?sslmode=require&sslmode=disable",
		"postgres://u@db:5432/x?sslmode=require&ssl%6Dode=disable",
		"postgres://u@db:5432/x?sslmode=disable&ssl=true",
		"postgres://u@db:5432/x?dbname=a&database=b&sslmode=disable",
		"postgres://u@db:5432/x?options=-c%20a%3Db;c&sslmode=disable",
		"postgres://u@db:5432/x?application_name= %20a%20 &sslmode=disable&",
		"host=db user=u application_name=a\\ sslmode=disable",
		"host=db user=u application_name='a sslmode=disable' sslmode=require",
		"host=db user=u password= sslmode=disable",
		"host=db user=u sslmode = disable application_name='it\\'s'",
		"host=db user=u sslmode=disable application_name=/a://b",
		"host=db user=u password=",
	} {
		t.Run(in, func(t *testing.T) {
			out, err := EnforceTLS(in)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := pgconn.ParseConfig(out)
			if err != nil {
				t.Fatalf("%q became %q, which pgx cannot parse: %v", in, out, err)
			}
			requireTLS(t, cfg, in, out)
			want, err := pgconn.ParseConfig(in)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.User != want.User || cfg.Password != want.Password || cfg.Host != want.Host ||
				cfg.Port != want.Port || cfg.Database != want.Database || !maps.Equal(cfg.RuntimeParams, want.RuntimeParams) {
				t.Fatalf("%q became %q, which pgx reads differently:\n got %s@%s:%d/%s %v\nwant %s@%s:%d/%s %v", in, out,
					cfg.User, cfg.Host, cfg.Port, cfg.Database, cfg.RuntimeParams,
					want.User, want.Host, want.Port, want.Database, want.RuntimeParams)
			}
		})
	}
}

// The URI alias ssl=true means sslmode=require when it comes after the last
// sslmode. Written after the TLS settings it would turn verify-full into
// require, which skips the server's certificate check.
func TestEnforceTLS_SSLAliasCannotWeakenTheMode(t *testing.T) {
	t.Setenv("ALLOW_INSECURE_DB", "")
	t.Setenv("PGSSLROOTCERT", "")
	in := "postgres://u@db:5432/x?sslmode=verify-full&ssl=true"
	out, err := EnforceTLS(in)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := pgconn.ParseConfig(out)
	if err != nil {
		t.Fatalf("pgx cannot parse %q: %v", out, err)
	}
	requireTLS(t, cfg, in, out)
	if cfg.TLSConfig.InsecureSkipVerify || cfg.TLSConfig.ServerName != "db" {
		t.Fatalf("%q became %q, which pgx reads as less than verify-full", in, out)
	}
}

// What EnforceTLS cannot read exactly as pgx does is an error, not a guess:
// a "#" that net/url would cut off as a fragment and pgx reads as data, and
// anything pgx itself refuses, which url.Values used to drop silently.
func TestEnforceTLS_RefusesWhatItCannotReadLikePgx(t *testing.T) {
	t.Setenv("ALLOW_INSECURE_DB", "")
	t.Setenv("PGSSLROOTCERT", "")
	for _, in := range []string{
		"postgres://u:dummy-pass@db/x?sslmode=require#&sslmode=disable",
		"postgres://u:dummy-pass@db/x?sslmode=require&a=%zz",
		"postgres://u:dummy-pass@db/x?sslmode=require&a=%00",
		"postgres://u:dummy-pass@db/x?sslmode=require&a=b=c",
		"postgres://u:dummy-pass@db/x?sslmode=require&a",
		"postgres://u:dummy-pass@db/x?sslmode=require&a=b c",
		"host=db password=dummy-pass application_name='unterminated",
		"host=db password=dummy-pass =x",
		"host=db password=dummy-pass sslmode",
	} {
		t.Run(in, func(t *testing.T) {
			out, err := EnforceTLS(in)
			if err == nil {
				t.Fatalf("no error, got %q", out)
			}
			if strings.Contains(err.Error(), "dummy-pass") {
				t.Fatalf("error leaked the DSN: %v", err)
			}
		})
	}
}

// pgx reads a string as a URI only when it starts with postgres:// or
// postgresql://, and as keyword/value otherwise. A keyword/value string whose
// first key starts like a URI would be written back with that key first, and
// pgx would then read the result as a URI: the appended sslmode lands in the
// database name or the host, and pgx connects with its default, prefer, which
// falls back to plaintext. Such a string is refused, with a CA as well as
// without one, since require adds no sslrootcert after the swallowed sslmode.
func TestEnforceTLS_RefusesKeyValueThatPgxReadsAsAURI(t *testing.T) {
	t.Setenv("ALLOW_INSECURE_DB", "")
	ca := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(ca, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{"", ca} {
		t.Setenv("PGSSLROOTCERT", root)
		for _, in := range []string{
			" postgres://u=x@db/",
			"sslmode=disable postgres://u=x@db/",
			"sslmode=require postgresql://mctl:dummy-pass==@shared-pg-rw.platform-db.svc:5432/",
			"\npostgresql://mctl:dummy-pass==@shared-pg-rw.platform-db.svc:5432/",
			"\t\tpostgres://dummy-pass==@",
			"sslrootcert=/x postgresql://u:dummy-pass=@db/x",
		} {
			name := "no CA|" + in
			if root != "" {
				name = "CA|" + in
			}
			t.Run(name, func(t *testing.T) {
				out, err := EnforceTLS(in)
				if err == nil {
					t.Fatalf("no error, got %q", out)
				}
				if strings.Contains(err.Error(), "dummy-pass") {
					t.Fatalf("error leaked the DSN: %v", err)
				}
			})
		}
	}
}

// net/url writes a URI with an empty authority and an empty path without its
// "//": postgres://?sslmode=verify-full would become
// postgres:?sslmode=verify-full, which pgx reads as keyword/value with one key,
// "postgres:?sslmode", so no sslmode at all and the host from PGHOST. The
// empty-host form is valid libpq, so it must stay a URI that means the same.
func TestEnforceTLS_EmptyAuthorityStaysAURI(t *testing.T) {
	t.Setenv("ALLOW_INSECURE_DB", "")
	t.Setenv("PGSSLROOTCERT", "")
	t.Setenv("PGSSLMODE", "")
	t.Setenv("PGHOST", "db.example")
	for _, in := range []string{
		"postgres://",
		"postgresql://?sslmode=verify-full",
		"postgres://?sslmode=disable",
		"postgres://?dbname=x&user=u&password=dummy-pass&sslmode=require",
	} {
		t.Run(in, func(t *testing.T) {
			out, err := EnforceTLS(in)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(out, "postgres://") && !strings.HasPrefix(out, "postgresql://") {
				t.Fatalf("%q became %q, which pgx does not read as a URI", in, out)
			}
			cfg, err := pgconn.ParseConfig(out)
			if err != nil {
				t.Fatalf("%q became %q, which pgx cannot parse: %v", in, out, err)
			}
			requireTLS(t, cfg, in, out)
			if strings.Contains(in, "verify-full") && (cfg.TLSConfig.InsecureSkipVerify || cfg.TLSConfig.ServerName != "db.example") {
				t.Fatalf("%q became %q, which pgx reads as less than verify-full", in, out)
			}
			want, err := pgconn.ParseConfig(in)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.User != want.User || cfg.Password != want.Password || cfg.Host != want.Host ||
				cfg.Port != want.Port || cfg.Database != want.Database || !maps.Equal(cfg.RuntimeParams, want.RuntimeParams) {
				t.Fatalf("%q became %q, which pgx reads differently:\n got %s@%s:%d/%s %v\nwant %s@%s:%d/%s %v", in, out,
					cfg.User, cfg.Host, cfg.Port, cfg.Database, cfg.RuntimeParams,
					want.User, want.Host, want.Port, want.Database, want.RuntimeParams)
			}
		})
	}
}

func TestEnforceTLS_KeyValue(t *testing.T) {
	t.Setenv("ALLOW_INSECURE_DB", "")
	t.Setenv("PGSSLROOTCERT", "")
	got, err := EnforceTLS("host=db user=u dbname=mctl-api sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "sslmode=require") {
		t.Fatalf("got %q, want sslmode=require", got)
	}
	if !strings.Contains(got, "host=db") || !strings.Contains(got, "user=u") {
		t.Fatalf("lost fields: %q", got)
	}
}
