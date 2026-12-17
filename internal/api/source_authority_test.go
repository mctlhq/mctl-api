package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/mctlhq/mctl-api/internal/workitems"
)

func sourceLeaf(t *testing.T, name string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return sourceLeafWithKey(t, name, key)
}

func sourceLeafWithKey(t *testing.T, name string, key *ecdsa.PrivateKey) tls.Certificate {
	t.Helper()
	return sourceLeafWithUsage(t, name, key, x509.KeyUsageDigitalSignature)
}

func sourceLeafWithUsage(t *testing.T, name string, key *ecdsa.PrivateKey, usage x509.KeyUsage) tls.Certificate {
	t.Helper()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: usage}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestSourceListenerSigningKeys(t *testing.T) {
	server, peer := sourceLeaf(t, "server"), sourceLeaf(t, "client")
	for _, usage := range []x509.KeyUsage{0, x509.KeyUsageKeyEncipherment, x509.KeyUsageKeyAgreement} {
		badServer := sourceLeafWithUsage(t, "server", server.PrivateKey.(*ecdsa.PrivateKey), usage)
		badPeer := sourceLeafWithUsage(t, "client", peer.PrivateKey.(*ecdsa.PrivateKey), usage)
		if (SourceAuthority{Server: badServer, PeerDER: peer.Certificate[0]}).validKeys() ||
			(SourceAuthority{Server: server, PeerDER: badPeer.Certificate[0]}).validKeys() {
			t.Errorf("non-signing authority accepted: %v", usage)
		}
	}
}

func checkSourceAuthority(t *testing.T, h *Handlers, job workitems.SourceJob, run uuid.UUID) {
	t.Helper()
	server, client := sourceLeaf(t, "server"), sourceLeaf(t, "client")
	leaf, err := x509.ParseCertificate(server.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	original := h.opts.SourcePolicyFile
	for _, tc := range []string{"ok", "peer", "shared-key", "protocol", "job", "run", "zero", "policy", "disabled", "restored", "short", "second-frame"} {
		t.Run(tc, func(t *testing.T) {
			defer func() { h.opts.SourcePolicyFile = original; h.opts.SourceSchemaRequired = true }()
			a := SourceAuthority{Job: job, Server: server, PeerDER: client.Certificate[0]}
			cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: "server", Certificates: []tls.Certificate{client}, NextProtos: []string{sourceGrantProtocol}}
			id := run
			switch tc {
			case "peer":
				cfg.Certificates = []tls.Certificate{sourceLeaf(t, "client")}
			case "shared-key":
				other := sourceLeafWithKey(t, "client", server.PrivateKey.(*ecdsa.PrivateKey))
				a.PeerDER = other.Certificate[0]
				cfg.Certificates = []tls.Certificate{other}
			case "protocol":
				cfg.NextProtos = nil
			case "job":
				a.Job.PodUID = uuid.NewString()
			case "run":
				id = uuid.New()
			case "zero":
				id = uuid.Nil
			case "policy":
				h.opts.SourcePolicyFile = ""
			case "disabled":
				h.opts.SourceSchemaRequired = false
			}
			// Use a buffered TCP connection so simultaneous alerts and client
			// writes cannot turn a TLS denial into a pipe timeout.
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = listener.Close() }()
			right, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = right.Close() }()
			left, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan bool, 1)
			go func() { done <- h.ServeSourceGrant(t.Context(), left, a) }()
			if err := right.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			conn := tls.Client(right, cfg)
			req := bytes.Repeat([]byte{1}, 48)
			copy(req, id[:])
			payload := req
			if tc == "second-frame" {
				payload = append(payload, bytes.Repeat([]byte{2}, 48)...)
			} else if tc == "short" {
				payload = payload[:47]
			}
			_, writeErr := conn.Write(payload)
			if tc == "short" {
				if err := conn.CloseWrite(); err != nil {
					t.Fatal(err)
				}
			}
			data, readErr := io.ReadAll(conn)
			ok := <-done
			if errors.Is(writeErr, os.ErrDeadlineExceeded) || errors.Is(readErr, os.ErrDeadlineExceeded) {
				t.Fatal("lookup timed out")
			}
			if tc != "ok" && tc != "restored" && tc != "second-frame" {
				if ok || len(data) != 0 {
					t.Fatal("denial exposed grant")
				}
				return
			}
			tag := sha256.Sum256(req)
			if !ok || writeErr != nil || readErr != nil || len(data) <= 36 || !bytes.Equal(data[:32], tag[:]) || int(binary.BigEndian.Uint32(data[32:36])) != len(data)-36 {
				t.Fatalf("bad frame %v %v %v", ok, writeErr, readErr)
			}
			var grant workitems.SourceRunGrant
			if json.Unmarshal(data[36:], &grant) != nil || grant.Run != run.String() || grant.Route.JobUID != job.PodUID || len(grant.SourceDigest) != 64 {
				t.Fatal("wrong grant")
			}
		})
	}
}
