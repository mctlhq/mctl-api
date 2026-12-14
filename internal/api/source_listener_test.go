package api

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestSourceListenerKeys(t *testing.T) {
	server, peer := sourceLeaf(t, "server"), sourceLeaf(t, "authority")
	a := SourceAuthority{Server: server, PeerDER: peer.Certificate[0]}
	if !a.validKeys() {
		t.Fatal("valid pair refused")
	}
	a.Server.PrivateKey = peer.PrivateKey
	if a.validKeys() {
		t.Fatal("mismatched key")
	}
	a.Server = server
	a.PeerDER = server.Certificate[0]
	if a.validKeys() {
		t.Fatal("shared identity")
	}
	a.PeerDER = []byte{1}
	if a.validKeys() {
		t.Fatal("malformed peer")
	}
}

func TestSourceListener(t *testing.T) {
	for _, tc := range []string{"retire", "failure"} {
		t.Run(tc, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			ready := make(chan struct{}, sourceConnectionLimit+1)
			done := make(chan error, 1)
			go func() {
				done <- serveSourceConnections(ctx, ln, func(_ context.Context, c net.Conn) {
					defer func() { _ = c.Close() }()
					ready <- struct{}{}
					var b [1]byte
					_, _ = c.Read(b[:])
				})
			}()
			dial := func() net.Conn {
				c, e := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() { _ = c.Close() })
				return c
			}
			closed := func(c net.Conn) {
				if e := c.SetReadDeadline(time.Now().Add(time.Second)); e != nil {
					t.Fatal(e)
				}
				var b [1]byte
				_, e := c.Read(b[:])
				var ne net.Error
				if e == nil || (errors.As(e, &ne) && ne.Timeout()) {
					t.Fatal("socket still open")
				}
			}
			var clients []net.Conn
			for range sourceConnectionLimit {
				clients = append(clients, dial())
				select {
				case <-ready:
				case <-ctx.Done():
					t.Fatal("worker unavailable")
				}
			}
			closed(dial())
			if tc == "retire" {
				cancel()
			} else {
				_ = ln.Close()
			}
			select {
			case e := <-done:
				if e == nil || errors.Is(e, context.Canceled) != (tc == "retire") {
					t.Fatal(e)
				}
			case <-time.After(time.Second):
				t.Fatal("workers failed to drain")
			}
			for _, c := range clients {
				closed(c)
			}
		})
	}
}
