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

package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/mctlhq/mctl-api/internal/auth"
)

// A fake ZITADEL for the decide pages: discovery, JWKS and a token endpoint
// that checks the client, the redirect URI and PKCE and signs an ID token for
// the person who signed in. It is the minimum of the one in the tests of
// internal/api, which cannot be imported.

const (
	collabIdPClientID     = "collab-page-client"
	collabIdPClientSecret = "collab-page-secret" //nolint:gosec // a fake client of a test server
	collabIdPProvider     = "zitadel"
	collabIdPCallback     = auth.ConnectBaseURL + "/collab/callback"
)

type collabIdPSignIn struct {
	subject, nonce, challenge string
}

type collabFakeIdP struct {
	srv    *httptest.Server
	signer jose.Signer
	key    jose.JSONWebKey

	mu    sync.Mutex
	codes map[string]collabIdPSignIn
	next  int
}

func newCollabFakeIdP(t *testing.T) *collabFakeIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &collabFakeIdP{key: jose.JSONWebKey{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"},
		codes: map[string]collabIdPSignIn{}}
	f.signer, err = jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": f.srv.URL, "authorization_endpoint": f.srv.URL + "/authorize",
			"token_endpoint": f.srv.URL + "/token", "jwks_uri": f.srv.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{f.key}})
	})
	mux.HandleFunc("/token", f.token)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// providers is the MCTL_OIDC_PROVIDERS value naming this provider.
func (f *collabFakeIdP) providers() string {
	return fmt.Sprintf(`[{"name":%q,"issuer":%q,"audiences":["api"]}]`, collabIdPProvider, f.srv.URL)
}

// signIn is subject signing in at the address the page sent the browser to. It
// returns the state and code ZITADEL would redirect back with. The page must
// have asked for a fresh sign-in with PKCE.
func (f *collabFakeIdP) signIn(t *testing.T, authURL, subject string) (state, code string) {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil || !strings.HasPrefix(authURL, f.srv.URL+"/authorize?") {
		t.Fatalf("not sent to the provider: %q", authURL)
	}
	q := u.Query()
	if q.Get("client_id") != collabIdPClientID || q.Get("redirect_uri") != collabIdPCallback ||
		q.Get("code_challenge_method") != "S256" || q.Get("prompt") != "login" || q.Get("max_age") != "0" ||
		q.Get("state") == "" || q.Get("nonce") == "" || q.Get("code_challenge") == "" {
		t.Fatalf("authorize parameters: %v", q)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next++
	code = fmt.Sprintf("code-%d", f.next)
	f.codes[code] = collabIdPSignIn{subject: subject, nonce: q.Get("nonce"), challenge: q.Get("code_challenge")}
	return q.Get("state"), code
}

func (f *collabFakeIdP) token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	if err := r.ParseForm(); err != nil {
		http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
		return
	}
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	f.mu.Lock()
	in, known := f.codes[r.PostForm.Get("code")]
	delete(f.codes, r.PostForm.Get("code"))
	f.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !known || id != collabIdPClientID || secret != collabIdPClientSecret ||
		r.PostForm.Get("redirect_uri") != collabIdPCallback ||
		base64.RawURLEncoding.EncodeToString(sum[:]) != in.challenge {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	now := time.Now()
	payload, err := json.Marshal(map[string]any{
		"iss": f.srv.URL, "sub": in.subject, "aud": collabIdPClientID, "nonce": in.nonce,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "auth_time": now.Unix(),
		"preferred_username": in.subject,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	signed, err := f.signer.Sign(payload)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	idToken, err := signed.CompactSerialize()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 3600, "id_token": idToken})
}

// collabIdPPrincipals resolves the people of the fake provider.
type collabIdPPrincipals map[string]string

func (p collabIdPPrincipals) ResolvePrincipal(_ context.Context, id auth.Identity) (string, error) {
	if prn := p[id.Subject]; prn != "" && id.Provider == collabIdPProvider {
		return prn, nil
	}
	return "", auth.ErrIdentityRefused
}
