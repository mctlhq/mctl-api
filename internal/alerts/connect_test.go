package alerts

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
)

var testConnectPolicy = connectPolicy{
	window: 3 * time.Second,
	delay:  50 * time.Millisecond,
	max:    200 * time.Millisecond,
}

// reservedAddr returns a loopback address with nothing listening on it.
func reservedAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

// skipIfPortTaken skips when another process took the reserved port and fails on
// any other reason the delayed listener could not start.
func skipIfPortTaken(t *testing.T, err error) {
	t.Helper()
	if errors.Is(err, syscall.EADDRINUSE) {
		t.Skip("reserved port was taken")
	}
	t.Fatalf("listen: %v", err)
}

// serveStartup answers each startup message with reply, or with nothing when
// reply is nil, and counts the connections.
func serveStartup(l net.Listener, count *atomic.Int32, reply []pgproto3.BackendMessage) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		count.Add(1)
		go func() {
			defer func() { _ = c.Close() }()
			b := pgproto3.NewBackend(c, c)
			if _, err := b.ReceiveStartupMessage(); err != nil {
				return
			}
			for _, m := range reply {
				b.Send(m)
			}
			if err := b.Flush(); err != nil {
				return
			}
			_, _ = b.Receive() // Terminate, or the client giving up.
		}()
	}
}

var accepted = []pgproto3.BackendMessage{&pgproto3.AuthenticationOk{}, &pgproto3.ReadyForQuery{TxStatus: 'I'}}

func listen(t *testing.T, addr string) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func dsn(addr string) string { return "postgresql://u:p@" + addr + "/d?sslmode=disable" }

func TestConnectMigrationWaitsForRefusedDatabase(t *testing.T) {
	addr := reservedAddr(t)
	var count atomic.Int32
	opened := make(chan net.Listener, 1)
	listenErr := make(chan error, 1)
	go func() {
		time.Sleep(300 * time.Millisecond)
		l, err := net.Listen("tcp", addr)
		if err != nil {
			opened <- nil
			listenErr <- err
			return
		}
		opened <- l
		serveStartup(l, &count, accepted)
	}()
	c, err := connectMigration(context.Background(), dsn(addr), testConnectPolicy)
	l := <-opened
	if l == nil {
		skipIfPortTaken(t, <-listenErr)
	}
	defer func() { _ = l.Close() }()
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	_ = c.Close(context.Background())
}

func TestConnectMigrationGivesUpAfterWindow(t *testing.T) {
	p := testConnectPolicy
	p.window = 300 * time.Millisecond
	start := time.Now()
	_, err := connectMigration(context.Background(), dsn(reservedAddr(t)), p)
	var opErr *net.OpError
	if !errors.As(err, &opErr) {
		t.Fatalf("want the dial error, got %v", err)
	}
	if d := time.Since(start); d < 100*time.Millisecond || d > 2*time.Second {
		t.Fatalf("gave up after %s", d)
	}
}

func TestConnectMigrationRetriesSilentServer(t *testing.T) {
	l := listen(t, "127.0.0.1:0")
	var count atomic.Int32
	go serveStartup(l, &count, nil)
	p := testConnectPolicy
	p.window = 2500 * time.Millisecond
	if _, err := connectMigration(context.Background(), dsn(l.Addr().String())+"&connect_timeout=1", p); err == nil {
		t.Fatal("want an error")
	}
	if n := count.Load(); n < 2 {
		t.Fatalf("connections = %d, want a retry", n)
	}
}

// A server that accepts and then drops the connection, cleanly or with a reset,
// before or after reading the client's first message.
func TestConnectMigrationRetriesDroppedConnection(t *testing.T) {
	for _, sslmode := range []string{"disable", "require"} {
		for _, tc := range []struct {
			name        string
			read, reset bool
		}{{"close", false, false}, {"read then close", true, false}, {"reset", false, true}, {"read then reset", true, true}} {
			t.Run(sslmode+" "+tc.name, func(t *testing.T) {
				l := listen(t, "127.0.0.1:0")
				var count atomic.Int32
				go func() {
					for {
						c, err := l.Accept()
						if err != nil {
							return
						}
						count.Add(1)
						if tc.read {
							_, _ = c.Read(make([]byte, 512))
						}
						if tc.reset {
							_ = c.(*net.TCPConn).SetLinger(0)
						}
						_ = c.Close()
					}
				}()
				p := testConnectPolicy
				p.window = 500 * time.Millisecond
				url := "postgresql://u:p@" + l.Addr().String() + "/d?sslmode=" + sslmode
				if _, err := connectMigration(context.Background(), url, p); err == nil {
					t.Fatal("want an error")
				}
				if n := count.Load(); n < 2 {
					_, err := connectMigration(context.Background(), url, p)
					t.Fatalf("connections = %d, want a retry: %v", n, err)
				}
			})
		}
	}
}

func TestConnectMigrationServerReplies(t *testing.T) {
	for _, tc := range []struct {
		code  string
		retry bool
	}{{"28P01", false}, {"28000", false}, {"3D000", false}, {"57P03", true}, {"53300", true}} {
		t.Run(tc.code, func(t *testing.T) {
			l := listen(t, "127.0.0.1:0")
			var count atomic.Int32
			go serveStartup(l, &count, []pgproto3.BackendMessage{&pgproto3.ErrorResponse{Severity: "FATAL", Code: tc.code, Message: "no"}})
			p := testConnectPolicy
			p.window = 500 * time.Millisecond
			_, err := connectMigration(context.Background(), dsn(l.Addr().String()), p)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != tc.code {
				t.Fatalf("got %v", err)
			}
			if n := count.Load(); (n > 1) != tc.retry {
				t.Fatalf("connections = %d, retry = %v", n, tc.retry)
			}
		})
	}
}

// A final reply from one host must not hide that another is only starting.
func TestConnectMigrationRetriesIfAnyHostIsTransient(t *testing.T) {
	var counts [2]atomic.Int32
	var addrs [2]string
	for i, code := range []string{"XX000", "57P03"} {
		l := listen(t, "127.0.0.1:0")
		addrs[i] = l.Addr().String()
		go serveStartup(l, &counts[i], []pgproto3.BackendMessage{&pgproto3.ErrorResponse{Severity: "FATAL", Code: code, Message: "no"}})
	}
	p := testConnectPolicy
	p.window = 500 * time.Millisecond
	if _, err := connectMigration(context.Background(), dsn(addrs[0]+","+addrs[1]), p); err == nil {
		t.Fatal("want an error")
	}
	if n := counts[1].Load(); n < 2 {
		t.Fatalf("connections to the starting host = %d, want a retry", n)
	}
}

// connect_timeout stays a limit per host, as it is without the retry.
func TestConnectMigrationSilentHostDoesNotStarveTheNext(t *testing.T) {
	silent, healthy := listen(t, "127.0.0.1:0"), listen(t, "127.0.0.1:0")
	var silentCount, healthyCount atomic.Int32
	go serveStartup(silent, &silentCount, nil)
	go serveStartup(healthy, &healthyCount, accepted)
	c, err := connectMigration(context.Background(), dsn(silent.Addr().String()+","+healthy.Addr().String())+"&connect_timeout=1", testConnectPolicy)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	_ = c.Close(context.Background())
}

func TestConnectMigrationRetryLogOmitsServerText(t *testing.T) {
	var logged bytes.Buffer
	previous, output, flags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	// SetDefault also redirects the log package, and restoring the logger alone does not undo that.
	defer func() {
		slog.SetDefault(previous)
		log.SetOutput(output)
		log.SetFlags(flags)
	}()
	l := listen(t, "127.0.0.1:0")
	var count atomic.Int32
	go serveStartup(l, &count, []pgproto3.BackendMessage{&pgproto3.ErrorResponse{Severity: "FATAL", Code: "53300", Message: "echoed-secret", Detail: "echoed-secret"}})
	p := testConnectPolicy
	p.window = 500 * time.Millisecond
	_, _ = connectMigration(context.Background(), dsn(l.Addr().String()), p)
	if got := logged.String(); !strings.Contains(got, "SQLSTATE 53300") || strings.Contains(got, "echoed-secret") {
		t.Fatalf("retry log: %q", got)
	}
}

func TestConnectMigrationStopsWithContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	p := testConnectPolicy
	p.delay, p.max, p.window = time.Second, time.Second, time.Minute
	start := time.Now()
	if _, err := connectMigration(ctx, dsn(reservedAddr(t)), p); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("returned after %s", d)
	}
}

func TestConnectMigrationWindowCoversHostLookup(t *testing.T) {
	p := testConnectPolicy
	p.window = 500 * time.Millisecond
	p.lookup = func(ctx context.Context, _ string) ([]string, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	start := time.Now()
	if _, err := connectMigration(context.Background(), "postgresql://u:p@db.invalid:5432/d?sslmode=disable", p); err == nil {
		t.Fatal("want an error")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("returned after %s", d)
	}
}

// answerAfter accepts every startup once the pause has passed.
func answerAfter(l net.Listener, pause time.Duration) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = c.Close() }()
			b := pgproto3.NewBackend(c, c)
			if _, err := b.ReceiveStartupMessage(); err != nil {
				return
			}
			time.Sleep(pause)
			for _, m := range accepted {
				b.Send(m)
			}
			if err := b.Flush(); err != nil {
				return
			}
			_, _ = b.Receive()
		}()
	}
}

// A slow server connected before the retry existed and still must, also when
// the DSN names another host.
func TestConnectMigrationDoesNotCutShortASlowServer(t *testing.T) {
	slow := listen(t, "127.0.0.1:0")
	go answerAfter(slow, time.Second)
	spare := reservedAddr(t)
	for name, url := range map[string]string{
		"one host, no connect_timeout":   dsn(slow.Addr().String()),
		"two hosts, explicit the longer": dsn(slow.Addr().String()+","+spare) + "&connect_timeout=2",
		"two hosts, no connect_timeout":  dsn(slow.Addr().String() + "," + spare),
	} {
		t.Run(name, func(t *testing.T) {
			c, err := connectMigration(context.Background(), url, testConnectPolicy)
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			_ = c.Close(context.Background())
		})
	}
}

func TestConnectMigrationWindowCoversSilentHosts(t *testing.T) {
	var count atomic.Int32
	addrs := make([]string, 5)
	for i := range addrs {
		l := listen(t, "127.0.0.1:0")
		addrs[i] = l.Addr().String()
		go serveStartup(l, &count, nil)
	}
	p := testConnectPolicy
	p.window = time.Second
	start := time.Now()
	if _, err := connectMigration(context.Background(), dsn(strings.Join(addrs, ",")), p); err == nil {
		t.Fatal("want an error")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("returned after %s, window %s", d, p.window)
	}
}

// Migrate itself, with the production policy, must outlast a database that
// refuses connections at first. The server then rejects the login, so no schema
// statement is ever sent.
func TestMigrateWaitsForRefusedDatabase(t *testing.T) {
	addr := reservedAddr(t)
	var count atomic.Int32
	opened := make(chan net.Listener, 1)
	listenErr := make(chan error, 1)
	go func() {
		time.Sleep(2 * time.Second)
		l, err := net.Listen("tcp", addr)
		if err != nil {
			opened <- nil
			listenErr <- err
			return
		}
		opened <- l
		serveStartup(l, &count, []pgproto3.BackendMessage{&pgproto3.ErrorResponse{Severity: "FATAL", Code: "28P01", Message: "no"}})
	}()
	err := Migrate(context.Background(), dsn(addr))
	l := <-opened
	if l == nil {
		skipIfPortTaken(t, <-listenErr)
	}
	defer func() { _ = l.Close() }()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "28P01" {
		t.Fatalf("got %v", err)
	}
}

func TestTransientConnectError(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"dial":  {&net.OpError{Op: "dial", Err: errors.New("refused")}, true},
		"dns":   {&net.DNSError{Err: "no such host"}, true},
		"read":  {&net.OpError{Op: "read", Err: errors.New("refused by policy")}, false},
		"reset": {&net.OpError{Op: "read", Err: syscall.ECONNRESET}, true},
		"eof":   {io.ErrUnexpectedEOF, true},
		"alert": {&net.OpError{Op: "remote error", Err: errors.New("tls: bad certificate")}, false},
		"other": {errors.New("x509: certificate signed by unknown authority"), false},
	} {
		if got := transientReason(tc.err) != ""; got != tc.want {
			t.Errorf("%s: got %v", name, got)
		}
	}
}
