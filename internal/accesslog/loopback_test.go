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

package accesslog

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
)

type stampingTransport struct{}

func (stampingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	ForwardLoopback(req)
	return http.DefaultTransport.RoundTrip(req)
}

// A redirect keeps the caller's meta only while it stays on the host and port
// first asked: another loopback port may be something other than this API.
func TestForwardLoopback_Redirect(t *testing.T) {
	// The handlers run on server goroutines.
	var mu sync.Mutex
	var stamped []bool
	record := func(r *http.Request) {
		_, ok := Forwarded(r)
		mu.Lock()
		defer mu.Unlock()
		stamped = append(stamped, ok)
	}
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { record(r) }))
	defer other.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record(r)
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/done", http.StatusFound)
		case "/away":
			http.Redirect(w, r, other.URL, http.StatusFound)
		}
	}))
	defer api.Close()

	client := &http.Client{Transport: stampingTransport{}}
	ctx := WithClientMeta(context.Background(), ClientMeta{IP: "198.51.100.7"})
	for _, tc := range []struct {
		url  string
		want []bool // what each recording server saw
	}{
		{api.URL + "/same", []bool{true, true}},
		{api.URL + "/away", []bool{true, false}},
	} {
		mu.Lock()
		stamped = nil
		mu.Unlock()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, tc.url, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		mu.Lock()
		if !slices.Equal(stamped, tc.want) {
			t.Errorf("%s: stamped = %v, want %v", tc.url, stamped, tc.want)
		}
		mu.Unlock()
	}
}

// The same host and port under another scheme is another listener to the
// client, so it is not stamped either.
func TestRedirectedAway(t *testing.T) {
	first := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/a", nil)
	for url, want := range map[string]bool{
		"http://127.0.0.1:8080/b":  false,
		"https://127.0.0.1:8080/b": true,
		"http://127.0.0.1:8081/b":  true,
	} {
		req := httptest.NewRequest(http.MethodGet, url, nil)
		req.Response = &http.Response{Request: first}
		if got := redirectedAway(req); got != want {
			t.Errorf("redirectedAway(%s) = %v, want %v", url, got, want)
		}
	}
}
