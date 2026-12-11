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

package api

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/mctlhq/mctl-api/internal/auth"
)

// The wrapper hands the Connect MCP handler the checked bytes unchanged, and
// calls it for no body it could not read in full or does not accept.
func TestConnectMCPBodyWrapper(t *testing.T) {
	var got []string
	h := newConnectHarness(t, true, func(c *ConnectRoutes) {
		c.MCP = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, err := io.ReadAll(r.Body)
			if err != nil || r.ContentLength != int64(len(b)) {
				t.Errorf("handed on body: %v, length %d of %d", err, r.ContentLength, len(b))
			}
			got = append(got, string(b))
			w.WriteHeader(http.StatusOK)
		})
	}, false)
	post := func(token string, body io.Reader) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/mcp", body)
		req.Host = auth.ConnectHost
		req.ContentLength = -1
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+h.tokens[token])
		}
		rec := httptest.NewRecorder()
		h.router.ServeHTTP(rec, req)
		return rec
	}
	exact := ` {"b": 1.50, "a":"\u0041"}` + "\n"
	if rec := post("connect", strings.NewReader(exact)); rec.Code != http.StatusOK || len(got) != 1 || got[0] != exact {
		t.Fatalf("= %d %s, handed on %q", rec.Code, rec.Body.String(), got)
	}
	limit := "{}" + strings.Repeat(" ", 2<<20-2)
	if rec := post("connect", strings.NewReader(limit)); rec.Code != http.StatusOK || len(got) != 2 || got[1] != limit {
		t.Fatalf("a body of exactly the limit = %d %s", rec.Code, rec.Body.String())
	}
	refused := func(name string, body io.Reader, status int, code string) {
		t.Helper()
		rec := post("connect", body)
		if rec.Code != status || collabCode(rec) != code || len(got) != 2 {
			t.Errorf("%s = %d %s (handler calls %d), want %d %s", name, rec.Code, rec.Body.String(), len(got), status, code)
		}
	}
	refused("one byte over", strings.NewReader(limit+" "), http.StatusRequestEntityTooLarge, "collab_content_too_large")
	// The bytes read before a failure are valid JSON on their own.
	refused("failed read", io.MultiReader(strings.NewReader("{}"), iotest.ErrReader(errors.New("boom"))),
		http.StatusBadRequest, "collab_invalid")
	refused("lone surrogate", strings.NewReader(`{"a":"\ud800"}`), http.StatusBadRequest, "collab_invalid")
	// Authentication comes first: no body is read for a caller without a token.
	if rec := post("", strings.NewReader(limit+" ")); rec.Code != http.StatusUnauthorized {
		t.Errorf("no token = %d, want 401", rec.Code)
	}
}
