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
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"
)

// Only a separately provisioned client may request the single installation
// selected by operator policy. Never register this handler on the public mux.
func (g Gate) handler(load func() (Enrollment, error)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.PeerCertificates[0].DNSNames) != 1 || r.TLS.PeerCertificates[0].DNSNames[0] != "streamline-relay.labs.svc" ||
			r.Method != http.MethodGet || r.RequestURI != "/v1/streamline/decision" || r.ContentLength != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		e, err := load()
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		result, err := g.Decide(ctx, e)
		if errors.Is(err, errUnavailable) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if err != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(result)
	})
}

// Read the protected projection on every request, including after revocation.
// Bind device keys to exact lengths rather than allowing array truncation.
func loadEnrollment(root *os.Root) (Enrollment, error) {
	f, err := root.Open("enrollment.json")
	if err != nil {
		return Enrollment{}, ErrDenied
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(raw) > 65536 {
		return Enrollment{}, ErrDenied
	}
	var e Enrollment
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&e) != nil || dec.Decode(new(any)) != io.EOF {
		return Enrollment{}, ErrDenied
	}
	canonical, err := json.Marshal(e)
	if err != nil || !bytes.Equal(bytes.TrimSpace(raw), canonical) {
		return Enrollment{}, ErrDenied
	}
	return e, nil
}

func (g Gate) ServePrivate(ctx context.Context, dir string) error {
	if g.Directory == nil || g.Memberships == nil {
		return ErrDenied
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return ErrDenied
	}
	defer func() { _ = root.Close() }()
	chain, err := root.ReadFile("tls.crt")
	if err != nil {
		return ErrDenied
	}
	key, err := root.ReadFile("tls.key")
	if err != nil {
		return ErrDenied
	}
	cert, err := tls.X509KeyPair(chain, key)
	if err != nil {
		return ErrDenied
	}
	roots := x509.NewCertPool()
	ca, err := root.ReadFile("ca.crt")
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return ErrDenied
	}
	server := &http.Server{
		Handler:     g.handler(func() (Enrollment, error) { return loadEnrollment(root) }),
		ReadTimeout: 3 * time.Second, WriteTimeout: 4 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192,
		ErrorLog:  log.New(io.Discard, "", 0),
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert, SessionTicketsDisabled: true},
	}
	server.SetKeepAlivesEnabled(false)
	var lc net.ListenConfig
	listener, err := lc.Listen(ctx, "tcp", ":9443")
	if err != nil {
		return ErrDenied
	}
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	if err = server.ServeTLS(listener, "", ""); errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
		return nil
	}
	return ErrDenied
}

// EnrollmentScope selects the single subject to prepare during Git refresh.
// Each decision still reads the current projection and checks its exact scope.
func EnrollmentScope(dir string) (string, string) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", ""
	}
	defer func() { _ = root.Close() }()
	e, err := loadEnrollment(root)
	if err != nil {
		return "", ""
	}
	return e.Tenant, e.Principal
}
