package alerts

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// connectPolicy bounds how long Migrate waits for the database to become
// reachable. A new pod can be refused for the first seconds of its life, until
// the network policy that admits it is programmed, and the migration Job does
// not restart (backoffLimit: 0).
type connectPolicy struct {
	window  time.Duration     // no attempt is started after this much time
	attempt time.Duration     // upper bound of one attempt
	delay   time.Duration     // first pause, doubled up to maxDelay
	max     time.Duration     // longest pause
	lookup  pgconn.LookupFunc // nil selects the resolver pgx uses
}

var migrationConnectPolicy = connectPolicy{
	window:  20 * time.Second,
	attempt: 5 * time.Second,
	delay:   500 * time.Millisecond,
	max:     4 * time.Second,
}

// connectMigration opens the migration connection, retrying only while the
// server cannot be reached. Nothing has been sent to the schema at this point,
// so repeating an attempt cannot repeat DDL.
func connectMigration(ctx context.Context, dsn string, p connectPolicy) (*pgx.Conn, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	if cfg.ConnectTimeout == 0 || cfg.ConnectTimeout > p.attempt {
		cfg.ConnectTimeout = p.attempt
	}
	if p.lookup != nil {
		cfg.LookupFunc = p.lookup
	}
	deadline := time.Now().Add(p.window)
	delay := p.delay
	for attempt := 1; ; attempt++ {
		// ConnectTimeout starts only after the host name is resolved, so the
		// attempt needs its own deadline to cover a resolver that stalls.
		attemptCtx, cancel := context.WithTimeout(ctx, p.attempt)
		c, err := pgx.ConnectConfig(attemptCtx, cfg)
		cancel()
		if err == nil {
			return c, nil
		}
		if ctx.Err() != nil || !transientConnectError(err) || !time.Now().Add(delay).Before(deadline) {
			return nil, fmt.Errorf("attempt %d: %w", attempt, err)
		}
		slog.Warn("alerts migration: database not reachable, retrying", "attempt", attempt, "delay", delay, "error", err)
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("attempt %d: %w", attempt, ctx.Err())
		case <-time.After(delay):
		}
		// A suspended or starved process can wake long after the pause it asked for.
		if !time.Now().Before(deadline) {
			return nil, fmt.Errorf("attempt %d: %w", attempt, err)
		}
		delay = min(2*delay, p.max)
	}
}

// transientConnectError reports whether a later attempt could succeed without
// any change to the configuration. A reply from the server other than "not yet"
// is final: bad credentials, a missing database or a rejected certificate do
// not heal by waiting.
func transientConnectError(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		// cannot_connect_now (starting up or shutting down), too_many_connections.
		return pgErr.Code == "57P03" || pgErr.Code == "53300"
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return true
	}
	// Accepted and then closed or reset before startup completed: a server or
	// proxy that is restarting, or not yet forwarding. TLS alerts and
	// certificate errors are none of these.
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return true
	}
	var dnsErr *net.DNSError
	// The deadline is the attempt's own: the caller checks its context first.
	return errors.As(err, &dnsErr) || errors.Is(err, context.DeadlineExceeded) || pgconn.Timeout(err)
}
