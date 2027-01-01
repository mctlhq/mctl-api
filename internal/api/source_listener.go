package api

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"net"
	"sync"

	"github.com/mctlhq/mctl-api/internal/workitems"
)

const sourceConnectionLimit = 4

// ServeSourceAuthority owns a dedicated listener for one investigation job.
// The controller must keep credentials immutable until this method returns.
// Cancel and wait before retiring the job or switching identities.
func (h *Handlers) ServeSourceAuthority(ctx context.Context, ln net.Listener, a SourceAuthority) error {
	if ln == nil {
		return workitems.ErrSourceForbidden
	}
	if ctx.Err() != nil || !h.opts.SourceSchemaRequired || h.opts.WorkItems == nil ||
		!a.Job.Valid() || a.Job.Scope != "investigate" || !a.validKeys() {
		_ = ln.Close()
		return workitems.ErrSourceForbidden
	}
	if _, ok := h.sourceJobSpec(a.Job); !ok {
		_ = ln.Close()
		return workitems.ErrSourceForbidden
	}
	return serveSourceConnections(ctx, ln, func(ctx context.Context, c net.Conn) {
		h.ServeSourceGrant(ctx, c, a)
	})
}

func (a SourceAuthority) validKeys() bool {
	if len(a.Server.Certificate) == 0 {
		return false
	}
	signer, ok := a.Server.PrivateKey.(crypto.Signer)
	if !ok {
		return false
	}
	key, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return false
	}
	for _, pair := range []struct {
		der   []byte
		usage x509.ExtKeyUsage
	}{
		{a.Server.Certificate[0], x509.ExtKeyUsageServerAuth},
		{a.PeerDER, x509.ExtKeyUsageClientAuth},
	} {
		leaf, err := x509.ParseCertificate(pair.der)
		if err != nil || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || bytes.Equal(key, leaf.RawSubjectPublicKeyInfo) != (pair.usage == x509.ExtKeyUsageServerAuth) {
			return false
		}
		roots := x509.NewCertPool()
		roots.AddCert(leaf)
		if _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{pair.usage}}); err != nil {
			return false
		}
	}
	return true
}

// Never queue accepted sockets behind a stalled TLS handshake. A listener
// error retires this instance and interrupts every outstanding read.
func serveSourceConnections(parent context.Context, ln net.Listener, serve func(context.Context, net.Conn)) error {
	ctx, cancel := context.WithCancel(parent)
	closed := make(chan struct{})
	context.AfterFunc(ctx, func() { _ = ln.Close(); close(closed) })
	var workers sync.WaitGroup
	defer func() { cancel(); <-closed; workers.Wait() }()
	slots := make(chan struct{}, sourceConnectionLimit)
	for {
		c, err := ln.Accept()
		if err != nil {
			if parent.Err() != nil {
				return parent.Err()
			}
			return errors.New("source authority listener stopped")
		}
		if ctx.Err() != nil {
			_ = c.Close()
			return ctx.Err()
		}
		select {
		case slots <- struct{}{}:
			workers.Go(func() {
				defer func() { <-slots }()
				done := make(chan struct{})
				stop := context.AfterFunc(ctx, func() { _ = c.Close(); close(done) })
				defer func() {
					if !stop() {
						<-done
					}
				}()
				serve(ctx, c)
			})
		default:
			_ = c.Close()
		}
	}
}
