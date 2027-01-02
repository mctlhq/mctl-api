// Copyright 2026 MCTL Authors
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

package orchstatus

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestFixturesAgree(t *testing.T) {
	entries, err := os.ReadDir("testdata")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("testdata is empty")
	}
	var saw bool
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		saw = true
		raw, err := os.ReadFile(filepath.Join("testdata", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		name := e.Name()
		schemaErr := SchemaError(raw)
		_, decErr := Decode(raw)
		switch {
		case strings.HasPrefix(name, "valid"):
			if schemaErr != nil || decErr != nil {
				t.Errorf("%s: schema %v decode %v", name, schemaErr, decErr)
			}
		case strings.HasPrefix(name, "invalid"):
			if schemaErr == nil || decErr == nil {
				t.Errorf("%s: schema accepted=%v decode accepted=%v", name, schemaErr == nil, decErr == nil)
			}
			if schemaErr != nil && strings.Contains(schemaErr.Error(), "CANARY") {
				t.Errorf("%s: schema error leaked canary: %s", name, schemaErr)
			}
			if decErr != nil && strings.Contains(decErr.Error(), "CANARY") {
				t.Errorf("%s: decode error leaked canary: %s", name, decErr)
			}
		case strings.HasPrefix(name, "semantic"):
			// sha256 equality and duplicate ids are not expressible as a
			// JSON Schema structural check. The schema accepts; the decoder
			// refuses. No other fixture may disagree.
			if schemaErr != nil {
				t.Errorf("%s: schema refused a semantic fixture: %v", name, schemaErr)
			}
			if decErr == nil {
				t.Errorf("%s: decoder accepted a semantic fixture", name)
			}
			if decErr != nil && strings.Contains(decErr.Error(), "CANARY") {
				t.Errorf("%s: decode error leaked canary: %s", name, decErr)
			}
		default:
			t.Errorf("fixture %s has no valid/invalid/semantic prefix", name)
		}
	}
	if !saw {
		t.Fatal("no json fixtures")
	}
}

func TestFixtureReasons(t *testing.T) {
	cases := []struct {
		file   string
		reason string
	}{
		{"invalid-unknown-field.json", ReasonUnknownField},
		{"invalid-client-complete-flag.json", ReasonUnknownField},
		{"invalid-missing-owner.json", ReasonMissingField},
		{"invalid-wrong-type.json", ReasonInvalid},
		{"invalid-bad-health.json", ReasonBadEnum},
		{"invalid-bad-principal.json", ReasonInvalid},
		{"invalid-unreleased-text.json", ReasonOverlong},
		{"invalid-negative-epoch.json", ReasonInvalid},
		{"semantic-digest-mismatch.json", ReasonDigest},
		{"semantic-duplicate-task.json", ReasonDuplicate},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", tc.file))
			if err != nil {
				t.Fatal(err)
			}
			_, err = Decode(raw)
			if ReasonOf(err) != tc.reason {
				t.Fatalf("reason %q, want %q (%v)", ReasonOf(err), tc.reason, err)
			}
		})
	}
}

func TestValidFixtureIsCompleteAndDigestChecked(t *testing.T) {
	raw, err := os.ReadFile("testdata/valid.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Complete || p.SourceRead.VersionBefore != p.SourceRead.VersionAfter {
		t.Fatalf("complete=%v versions %d %d", p.Complete, p.SourceRead.VersionBefore, p.SourceRead.VersionAfter)
	}
	if p.Health.State != HealthHealthy || len(p.Results) != 1 || p.Results[0].Text != "hello" {
		t.Fatalf("decoded %+v", p)
	}
	if !DigestMatches(p.Results[0].Text, p.Results[0].Digest) {
		t.Fatal("digest does not match text")
	}
	inc, err := os.ReadFile("testdata/valid-incomplete.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err = Decode(inc)
	if err != nil {
		t.Fatal(err)
	}
	if p.Complete {
		t.Fatal("unequal source versions were treated as a complete read")
	}
}

func TestResultByteCap(t *testing.T) {
	base, err := os.ReadFile("testdata/valid.json")
	if err != nil {
		t.Fatal(err)
	}
	helloDigest := DigestText("hello")
	atCap := bytes.ReplaceAll(base, []byte("hello"), []byte(strings.Repeat("a", MaxResultBytes)))
	atCap = bytes.ReplaceAll(atCap, []byte(helloDigest), []byte(DigestText(strings.Repeat("a", MaxResultBytes))))
	if err := SchemaError(atCap); err != nil {
		t.Fatalf("schema refused 16 KiB ASCII: %v", err)
	}
	if _, err := Decode(atCap); err != nil {
		t.Fatalf("decoder refused 16 KiB ASCII: %v", err)
	}
	over := bytes.ReplaceAll(base, []byte("hello"), []byte(strings.Repeat("a", MaxResultBytes+1)))
	over = bytes.ReplaceAll(over, []byte(helloDigest), []byte(DigestText(strings.Repeat("a", MaxResultBytes+1))))
	if ReasonOf(SchemaError(over)) != ReasonOverlong || ReasonOf(mustDecodeErr(t, over)) != ReasonOverlong {
		t.Fatalf("17 KiB-1 ASCII: schema %q decode %q", ReasonOf(SchemaError(over)), ReasonOf(mustDecodeErr(t, over)))
	}
	// JSON Schema maxLength counts characters. The byte cap is the decoder's.
	wide := strings.Repeat("é", MaxResultBytes)
	wideBody := bytes.ReplaceAll(base, []byte("hello"), []byte(wide))
	wideBody = bytes.ReplaceAll(wideBody, []byte(helloDigest), []byte(DigestText(wide)))
	if err := SchemaError(wideBody); err != nil {
		t.Fatalf("schema refused a character-legal multibyte result: %v", err)
	}
	if ReasonOf(mustDecodeErr(t, wideBody)) != ReasonOverlong {
		t.Fatalf("multibyte result over 16 KiB: %q", ReasonOf(mustDecodeErr(t, wideBody)))
	}
}

func TestBodyLimit(t *testing.T) {
	over := bytes.Repeat([]byte("x"), MaxBodyBytes+1)
	if ReasonOf(SchemaError(over)) != ReasonOversize || ReasonOf(mustDecodeErr(t, over)) != ReasonOversize {
		t.Fatalf("oversize schema %q decode %q", ReasonOf(SchemaError(over)), ReasonOf(mustDecodeErr(t, over)))
	}
	edge := bytes.Repeat([]byte("x"), MaxBodyBytes)
	if ReasonOf(SchemaError(edge)) == ReasonOversize {
		t.Fatal("body at the limit was refused as oversize")
	}
}

func TestTooManyTasks(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"epoch":1,"seq":1,"observed_at":"2026-12-16T12:00:00Z","source_read":{"id":"read-1","version_before":1,"version_after":1},"health":{"state":"healthy","thread_state":"idle"},"tasks":[`)
	for i := 0; i < MaxTasks+1; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"task_id":"t-`)
		b.WriteString(itoa(i))
		b.WriteString(`","owner_principal":"prn_0123456789ABCDEFGHJKMNPQRS","state":"running","reason_code":"","terminal":false,"needs_operator":false}`)
	}
	b.WriteString(`],"results":[]}`)
	raw := []byte(b.String())
	if ReasonOf(SchemaError(raw)) != ReasonTooMany || ReasonOf(mustDecodeErr(t, raw)) != ReasonTooMany {
		t.Fatalf("501 tasks: schema %q decode %q", ReasonOf(SchemaError(raw)), ReasonOf(mustDecodeErr(t, raw)))
	}
}

func TestPackageImportsStayOffTheHost(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate package source")
	}
	cmd := exec.Command("go", "list", "-f", "{{join .Imports \"\\n\"}}", ".")
	cmd.Dir = filepath.Dir(file)
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errorsAs(err, &ee) {
			t.Fatalf("go list failed: %v\n%s", err, ee.Stderr)
		}
		t.Fatalf("go list failed: %v", err)
	}
	forbidden := []string{
		"os/exec",
		"k8s.io/",
		"go.temporal.io/",
		"github.com/argoproj/",
		"internal/reviewreceipts",
		"internal/vault",
		"net/http",
	}
	for _, line := range strings.Split(string(out), "\n") {
		for _, bad := range forbidden {
			if strings.Contains(line, bad) {
				t.Errorf("import %q matches %s", line, bad)
			}
		}
	}
}

func mustDecodeErr(t *testing.T, raw []byte) error {
	t.Helper()
	_, err := Decode(raw)
	if err == nil {
		t.Fatal("decode succeeded")
	}
	return err
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func errorsAs(err error, target **exec.ExitError) bool {
	ee, ok := err.(*exec.ExitError)
	if ok {
		*target = ee
	}
	return ok
}
