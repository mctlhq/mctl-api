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

package mcp_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mctlhq/mctl-api/internal/api"
	"github.com/mctlhq/mctl-api/internal/auth"
	mctlmcp "github.com/mctlhq/mctl-api/internal/mcp"
)

// rawMCP posts exactly these bytes to the Connect /mcp endpoint.
func (e *collabEnv) rawMCP(tok string, body []byte) (int, string) {
	e.t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.ts.URL+"/mcp", strings.NewReader(string(body)))
	if err != nil {
		e.t.Fatal(err)
	}
	req.Host = auth.ConnectHost
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

// createCall is a tools/call whose title is the given bytes of a JSON string,
// written into the request as they are.
func createCall(title string) []byte {
	return []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mctl_create_collab_project",` +
		`"arguments":{"tenant":"ta","title":"` + title + `"}}}`)
}

func refusedCode(body string) string {
	var v struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal([]byte(body), &v)
	return v.Code
}

func TestConnectMCPRawInputRefusedBeforeAnyStoreCall(t *testing.T) {
	e := newCollabEnv(t, envOpts{})
	tok := e.token(cPrnA)
	call := string(createCall("t"))
	deep := strings.Repeat("[", 40) + strings.Repeat("]", 40)
	for name, body := range map[string][]byte{
		"lone high surrogate escape": createCall(`a\ud800b`),
		"lone low surrogate escape":  createCall(`a\udc00b`),
		"raw invalid UTF-8 byte":     createCall("a\xffb"),
		"duplicate key":              []byte(strings.Replace(call, `"title":"t"`, `"title":"t","title":"u"`, 1)),
		"BOM":                        []byte("\xef\xbb\xbf" + call),
		"trailing bytes":             []byte(call + "{}"),
		"nested too deep":            []byte(strings.Replace(call, `"title":"t"`, `"title":"t","x":`+deep, 1)),
		"empty":                      nil,
	} {
		code, resp := e.rawMCP(tok, body)
		if code != http.StatusBadRequest || refusedCode(resp) != "collab_invalid" {
			t.Errorf("%s = %d %s, want 400 collab_invalid", name, code, resp)
		}
	}
	if c, l := e.store.callList(), e.loopback(); len(c) != 0 || len(l) != 0 {
		t.Fatalf("a refused body reached the store %v or the REST API %v", c, l)
	}
	// Strict JSON that was valid before still is: a surrogate pair, an escaped
	// key and a trailing newline.
	body := strings.Replace(string(createCall(`a\ud83d\ude00`)), `"title"`, `"tit\u006ce"`, 1) + "\n"
	if code, resp := e.rawMCP(tok, []byte(body)); code != http.StatusOK {
		t.Fatalf("valid call = %d %s", code, resp)
	}
	l := e.loopback()
	if len(l) != 1 || !strings.Contains(l[0].Body, "\"title\":\"a\U0001F600\"") || len(e.store.callList()) != 1 {
		t.Fatalf("valid call: loopback %+v store %v", l, e.store.callList())
	}
}

func TestConnectMCPBodyOversize(t *testing.T) {
	e := newCollabEnv(t, envOpts{})
	tok := e.token(cPrnA)
	over := createCall("t")
	over = append(over, strings.Repeat(" ", 2<<20+1-len(over))...)
	code, resp := e.rawMCP(tok, over)
	if code != http.StatusRequestEntityTooLarge || refusedCode(resp) != "collab_content_too_large" {
		t.Fatalf("oversize = %d %s, want 413 collab_content_too_large", code, resp)
	}
	if c := e.store.callList(); len(c) != 0 {
		t.Fatalf("an oversize body reached the store: %v", c)
	}
	if code, resp := e.rawMCP(tok, over[:2<<20]); code != http.StatusOK || len(e.store.callList()) != 1 {
		t.Fatalf("a body of exactly the limit = %d %s", code, resp)
	}
}

// connectCtx carries a caller token for a direct loopback call.
func connectCtx() context.Context { return auth.WithToken(context.Background(), "t") }

func TestConnectLoopbackResponseOverflow(t *testing.T) {
	var size, status int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(size))
		w.WriteHeader(status)
		_, _ = w.Write([]byte(strings.Repeat("x", size)))
	}))
	defer ts.Close()
	s := mctlmcp.NewServer(ts.URL, "")
	size, status = 4<<20, http.StatusOK
	out, err := s.ConnectCall(connectCtx(), http.MethodGet, "/x", nil)
	if err != nil || len(out) != size {
		t.Fatalf("a response of exactly the limit: %d bytes, %v", len(out), err)
	}
	for _, st := range []int{http.StatusOK, http.StatusInternalServerError} {
		size, status = 4<<20+1, st
		out, err = s.ConnectCall(connectCtx(), http.MethodGet, "/x", nil)
		if err == nil || !strings.HasPrefix(err.Error(), "collab_response_too_large:") || out != nil {
			t.Fatalf("status %d over the limit: %d bytes, %v", st, len(out), err)
		}
	}
}

func TestConnectLoopbackDeadlineBounds(t *testing.T) {
	for _, s := range []*mctlmcp.Server{mctlmcp.NewServer("", ""), mctlmcp.NewInProcessServer("1", "https://api.example")} {
		if got := s.ConnectTimeout(); got != 20*time.Second {
			t.Fatalf("Connect loopback deadline = %s, want 20s", got)
		}
	}
	if mctlmcp.ConnectCallTimeout >= api.ConnectRequestTimeout || mctlmcp.ConnectCallTimeout >= api.ServerWriteTimeout {
		t.Fatalf("loopback deadline %s is not below the request timeout %s and WriteTimeout %s",
			mctlmcp.ConnectCallTimeout, api.ConnectRequestTimeout, api.ServerWriteTimeout)
	}
}

// slowBackend answers nothing until the caller gives up or the delay passes.
func slowBackend(r *http.Request, delay time.Duration) {
	select {
	case <-r.Context().Done():
	case <-time.After(delay):
	}
}

// A slow loopback ends with an answer on the caller's connection, which a real
// server with a WriteTimeout would otherwise drop.
func TestConnectSlowLoopbackReportsTransportTimeout(t *testing.T) {
	e := newCollabEnv(t, envOpts{writeTimeout: 2 * time.Second})
	e.srv.SetConnectTimeout(200 * time.Millisecond)
	e.rewire = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/mcp" {
			return false
		}
		slowBackend(r, 4*time.Second)
		w.WriteHeader(http.StatusCreated)
		return true
	}
	isErr, text := e.call(e.token(cPrnA), "mctl_create_collab_project", validArgs("mctl_create_collab_project"))
	if !isErr || !strings.HasPrefix(text, "collab_transport_timeout:") || !strings.Contains(text, "outcome is unknown") {
		t.Fatalf("slow loopback: error=%v text=%s", isErr, text)
	}
}

// The WriteTimeout runs from the end of the request headers, so time spent
// before the loopback call, in authentication or on a slow upload, shortens the
// call: the answer still arrives. The numbers are about a tenth of the real ones.
func TestConnectSlowRequestStillAnswersBeforeWriteTimeout(t *testing.T) {
	const writeTimeout, budget, call, spent = 3 * time.Second, 2 * time.Second, 2 * time.Second, 1500 * time.Millisecond
	for name, c := range map[string]struct{ auth, upload time.Duration }{
		"slow upload":         {upload: spent},
		"slow authentication": {auth: spent},
	} {
		t.Run(name, func(t *testing.T) {
			e := newCollabEnv(t, envOpts{writeTimeout: writeTimeout, answerBudget: budget, authDelay: c.auth, streamMCP: true})
			e.srv.SetConnectTimeout(call)
			e.rewire = func(w http.ResponseWriter, r *http.Request) bool {
				slowBackend(r, 5*time.Second)
				w.WriteHeader(http.StatusCreated)
				return true
			}
			pr, pw := io.Pipe()
			go func() {
				time.Sleep(c.upload)
				_, err := pw.Write(createCall("t"))
				pw.CloseWithError(err)
			}()
			req, err := http.NewRequest(http.MethodPost, e.ts.URL+"/mcp", pr)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = auth.ConnectHost
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			req.Header.Set("Authorization", "Bearer "+e.token(cPrnA))
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("the connection was dropped: %v", err)
			}
			defer resp.Body.Close() //nolint:errcheck
			b, err := io.ReadAll(resp.Body)
			if err != nil || !strings.Contains(string(b), "collab_transport_timeout:") {
				t.Fatalf("= %d %s %v, want collab_transport_timeout", resp.StatusCode, b, err)
			}
		})
	}
}

// The answer-by time only ever shortens a loopback call.
func TestConnectLoopbackAnswerBy(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		slowBackend(r, 4*time.Second)
	}))
	defer ts.Close()
	s := mctlmcp.NewServer(ts.URL, "")
	for name, c := range map[string]struct{ call, by time.Duration }{
		"answer-by first":    {call: 10 * time.Second, by: 200 * time.Millisecond},
		"call timeout first": {call: 200 * time.Millisecond, by: 10 * time.Second},
	} {
		s.SetConnectTimeout(c.call)
		start := time.Now()
		_, err := s.ConnectCall(mctlmcp.WithConnectAnswerBy(connectCtx(), start.Add(c.by)), http.MethodGet, "/x", nil)
		if took := time.Since(start); err == nil || !strings.HasPrefix(err.Error(), "collab_transport_timeout:") || took > 2*time.Second {
			t.Errorf("%s: %v after %s", name, err, took)
		}
	}
}

func TestConnectLoopbackTimeoutVersusOtherFailures(t *testing.T) {
	var mode string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "stalled body":
			w.Header().Set("Content-Length", "10")
			_, _ = w.Write([]byte("{"))
			w.(http.Flusher).Flush()
			slowBackend(r, 4*time.Second)
		case "cut body":
			w.Header().Set("Content-Length", "10")
			_, _ = w.Write([]byte("{"))
		case "refusal":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"no","code":"collab_access_denied"}`))
		}
	}))
	defer ts.Close()
	s := mctlmcp.NewServer(ts.URL, "")
	s.SetConnectTimeout(300 * time.Millisecond)
	for m, want := range map[string]string{
		"stalled body": "collab_transport_timeout:",
		"cut body":     "reading response failed",
		"refusal":      "collab_access_denied: no",
	} {
		mode = m
		out, err := s.ConnectCall(connectCtx(), http.MethodGet, "/x", nil)
		if err == nil || !strings.HasPrefix(err.Error(), want) || out != nil {
			t.Errorf("%s: %q %v, want %s", m, out, err, want)
		}
	}
	// A caller that went away is not a timeout.
	ctx, cancel := context.WithCancel(connectCtx())
	cancel()
	if _, err := s.ConnectCall(ctx, http.MethodGet, "/x", nil); err == nil || err.Error() != "request failed" {
		t.Errorf("cancelled caller: %v", err)
	}
}
