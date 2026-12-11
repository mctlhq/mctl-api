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
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mctlhq/mctl-api/internal/auth"
	mctlmcp "github.com/mctlhq/mctl-api/internal/mcp"
)

// sizedJSON is a strict JSON body of exactly n bytes.
func sizedJSON(n int) string { return `{"x":"` + strings.Repeat("a", n-8) + `"}` }

// The wrapper's own cost for the largest bodies stays a small multiple of the
// limit: reading them, not building anything from them.
func TestConnectMCPBodyAllocationBound(t *testing.T) {
	served := 0
	h := connectMCPRawInput(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served++ }))
	for name, c := range map[string]struct {
		body   string
		status int
	}{
		"a million values": {`{"x":[` + strings.Repeat("0,", connectMCPBodyLimit/2-5) + `0]}`, http.StatusRequestEntityTooLarge},
		"one long string":  {sizedJSON(connectMCPBodyLimit), http.StatusOK},
	} {
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(c.body))
		rec := httptest.NewRecorder()
		var a, b runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&a)
		h.ServeHTTP(rec, req)
		runtime.ReadMemStats(&b)
		if n := b.TotalAlloc - a.TotalAlloc; rec.Code != c.status || n > 4*connectMCPBodyLimit {
			t.Errorf("%s (%d bytes): %d, allocated %d bytes", name, len(c.body), rec.Code, n)
		}
	}
	if served != 1 {
		t.Errorf("handler calls = %d, want 1", served)
	}
}

func TestConnectMCPValueLimit(t *testing.T) {
	served := 0
	h := connectMCPRawInput(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served++ }))
	post := func(items int) *httptest.ResponseRecorder {
		// The object and the array are values too.
		body := `{"x":[` + strings.Repeat("0,", items-1) + `0]}`
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body)))
		return rec
	}
	if rec := post(10_000 - 2); rec.Code != http.StatusOK || served != 1 {
		t.Fatalf("at the value limit = %d %s", rec.Code, rec.Body.String())
	}
	if rec := post(10_000 - 1); rec.Code != http.StatusRequestEntityTooLarge || collabCode(rec) != "collab_content_too_large" || served != 1 {
		t.Fatalf("over the value limit = %d %s (handler calls %d)", rec.Code, rec.Body.String(), served)
	}
}

// Large bodies share two slots until they are answered. A third is refused
// without being served, small ones are not affected, and a slot comes back
// after an answer as well as after a refusal.
func TestConnectMCPLargeBodySlots(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	h := connectMCPRawInput(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Hold") != "" {
			entered <- struct{}{}
			<-release
		}
		w.WriteHeader(http.StatusOK)
	}))
	post := func(body io.Reader, hold bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/mcp", body)
		req.ContentLength = -1 // the declared length is not what decides
		if hold {
			req.Header.Set("X-Hold", "1")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	large, small := sizedJSON(128<<10+1), sizedJSON(128<<10)
	// Every kind of ending gives the slot back.
	for range 3 {
		if rec := post(strings.NewReader(large+"x"), false); rec.Code != http.StatusBadRequest {
			t.Fatalf("large invalid body = %d %s", rec.Code, rec.Body.String())
		}
		if rec := post(strings.NewReader(large), false); rec.Code != http.StatusOK {
			t.Fatalf("large body = %d %s", rec.Code, rec.Body.String())
		}
	}
	done := make(chan int, 2)
	for range 2 {
		go func() { done <- post(strings.NewReader(large), true).Code }()
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("a large body was not served while a slot was free")
		}
	}
	rest := &countingReader{r: strings.NewReader(sizedJSON(connectMCPBodyLimit))}
	rec := post(rest, false)
	if rec.Code != http.StatusServiceUnavailable || collabCode(rec) != "collab_busy" || rec.Header().Get("Retry-After") == "" {
		t.Errorf("a third large body = %d %s", rec.Code, rec.Body.String())
	}
	if rest.n > 256<<10 {
		t.Errorf("a refused large body was read for %d bytes", rest.n)
	}
	if rec := post(strings.NewReader(small), false); rec.Code != http.StatusOK {
		t.Errorf("a small body while the slots are taken = %d %s", rec.Code, rec.Body.String())
	}
	close(release)
	for range 2 {
		if code := <-done; code != http.StatusOK {
			t.Errorf("a held body = %d", code)
		}
	}
	if rec := post(strings.NewReader(large), false); rec.Code != http.StatusOK {
		t.Errorf("a large body after the slots came back = %d", rec.Code)
	}
}

type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// The Connect router tells the tools until when they may wait, counted from the
// request's arrival and short of the server's WriteTimeout.
func TestConnectAnswerByDefault(t *testing.T) {
	var by time.Time
	var ok, hasDeadline bool
	var deadline time.Time
	h := newConnectHarness(t, true, func(c *ConnectRoutes) {
		c.MCP = http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			by, ok = mctlmcp.ConnectAnswerBy(r.Context())
			deadline, hasDeadline = r.Context().Deadline()
		})
	}, false)
	start := time.Now()
	if rec := h.do(auth.ConnectHost, http.MethodPost, "/mcp", "connect"); rec.Code != http.StatusOK || !ok {
		t.Fatalf("= %d, answer-by recorded %v", rec.Code, ok)
	}
	if got := by.Sub(start); got < 27*time.Second || got > 28*time.Second {
		t.Errorf("answer-by is %s after the request, want 27s", got)
	}
	// It does not shorten the request's own deadline.
	if !hasDeadline || deadline.Sub(start) < 29*time.Second {
		t.Errorf("request deadline = %s after the request (%v), want about 30s", deadline.Sub(start), hasDeadline)
	}
	if connectAnswerBudget >= ServerWriteTimeout || connectAnswerBudget <= mctlmcp.ConnectCallTimeout {
		t.Errorf("answer budget %s is not between the call timeout %s and WriteTimeout %s",
			connectAnswerBudget, mctlmcp.ConnectCallTimeout, ServerWriteTimeout)
	}
}
