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

package streamline

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateDecision(t *testing.T) {
	g, _, e := fixture()
	dir := t.TempDir()
	path := filepath.Join(dir, "enrollment.json")
	if err := os.Symlink(filepath.Join("..data", "enrollment.json"), path); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	write := func(data []byte) {
		t.Helper()
		projection, err := os.MkdirTemp(dir, "..revision-")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(projection, "enrollment.json"), data, 0600); err != nil {
			t.Fatal(err)
		}
		temp := filepath.Join(dir, "..next")
		if err := os.Symlink(filepath.Base(projection), temp); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(temp, filepath.Join(dir, "..data")); err != nil {
			t.Fatal(err)
		}
	}
	write(raw)
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	handler := g.handler(func() (Enrollment, error) { return loadEnrollment(root) })
	check := func(route, host string, code int) {
		t.Helper()
		req := httptest.NewRequest("GET", route, nil)
		if host != "" {
			cert := &x509.Certificate{DNSNames: []string{host}}
			req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != code || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("expected %d got %d", code, w.Code)
		}
		if code != 200 && w.Body.Len() != 0 {
			t.Fatal("denial leaked details")
		}
		if code == 200 {
			var d Decision
			if json.Unmarshal(w.Body.Bytes(), &d) != nil || d.Owner != e.Binding || d.Epoch == "" {
				t.Fatal("invalid decision")
			}
		}
	}
	const route = "/v1/streamline/decision"
	const host = "streamline-relay.labs.svc"
	check(route, "", 403)
	check(route, "other.labs.svc", 403)
	check(route, "*.labs.svc", 403)
	check(route+"?tenant=other", host, 403)
	check(route, host, 200)
	e.CanConnect = false
	denied, _ := json.Marshal(e)
	write(denied)
	check(route, host, 403)
	write(append(raw, raw...))
	check(route, host, 503)
}

func TestEnrollmentRejectsExternalProjection(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	external := filepath.Join(t.TempDir(), "policy")
	data, err := json.Marshal(Enrollment{})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(external, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(dir, "enrollment.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := loadEnrollment(root); err == nil {
		t.Fatal("external enrollment accepted")
	}
}
