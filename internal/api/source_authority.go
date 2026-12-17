package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"time"

	"github.com/google/uuid"
	"github.com/mctlhq/mctl-api/internal/workitems"
)

const sourceGrantProtocol = "mctl-source-grant/1"

// SourceAuthority is provisioned for a single verified job. The job and
// authority leaf must come from trusted configuration outside the request.
type SourceAuthority struct {
	Job     workitems.SourceJob
	Server  tls.Certificate
	PeerDER []byte
}

// ServeSourceGrant serves one lookup on an already accepted connection.
// Only the first 48 bytes form a request. A truncated frame is denied.
// Trailing bytes are discarded on close and never start another lookup.
// It owns raw and closes without diagnostics on any denial. No public route.
func (h *Handlers) ServeSourceGrant(ctx context.Context, raw net.Conn, a SourceAuthority) bool {
	defer func() { _ = raw.Close() }()
	if !h.opts.SourceSchemaRequired || h.opts.WorkItems == nil || !a.Job.Valid() || a.Job.Scope != "investigate" || !a.validKeys() {
		return false
	}
	peer, err := x509.ParseCertificate(a.PeerDER)
	if err != nil {
		return false
	}
	roots := x509.NewCertPool()
	roots.AddCert(peer)
	conn := tls.Server(raw, &tls.Config{
		MinVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{a.Server},
		ClientAuth:             tls.RequireAndVerifyClientCert,
		ClientCAs:              roots,
		SessionTicketsDisabled: true,
		NextProtos:             []string{sourceGrantProtocol},
	})
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if raw.SetDeadline(deadline) != nil || conn.HandshakeContext(ctx) != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	state := conn.ConnectionState()
	if state.NegotiatedProtocol != sourceGrantProtocol || len(state.PeerCertificates) == 0 || !bytes.Equal(state.PeerCertificates[0].Raw, peer.Raw) {
		return false
	}
	var request [48]byte // run UUID followed by a fresh 32-byte challenge
	if _, err = io.ReadFull(conn, request[:]); err != nil {
		return false
	}
	run := uuid.UUID(request[:16])
	spec, ok := h.sourceJobSpec(a.Job)
	if !ok || run == uuid.Nil {
		return false
	}
	ctx = workitems.WithSourceRecheck(ctx, func() bool {
		current, exists := h.sourceJobSpec(a.Job)
		return exists && current == spec
	})
	grant, err := h.opts.WorkItems.SourceRunForJob(ctx, spec, a.Job, run.String())
	if err != nil || ctx.Err() != nil {
		return false
	}
	body, err := json.Marshal(grant)
	if err != nil {
		return false
	}
	size := len(body)
	if size < 1 || size > 8192 {
		return false
	}
	tag := sha256.Sum256(request[:])
	reply := binary.BigEndian.AppendUint32(tag[:], uint32(size))
	reply = append(reply, body...)
	n, err := conn.Write(reply)
	return err == nil && n == len(reply)
}
