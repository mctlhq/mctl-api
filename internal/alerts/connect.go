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
	attempt time.Duration     // upper bound of one name lookup and of each address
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
	// ConnectTimeout bounds each address but starts only after the host name is
	// resolved, so the lookup needs its own limit. One deadline around the whole
	// attempt would let a silent first host starve the ones after it.
	lookup := cfg.LookupFunc
	if p.lookup != nil {
		lookup = p.lookup
	}
	cfg.LookupFunc = func(ctx context.Context, host string) ([]string, error) {
		ctx, cancel := context.WithTimeout(ctx, p.attempt)
		defer cancel()
		return lookup(ctx, host)
	}
	deadline := time.Now().Add(p.window)
	delay := p.delay
	for attempt := 1; ; attempt++ {
		c, err := pgx.ConnectConfig(ctx, cfg)
		if err == nil {
			return c, nil
		}
		reason := transientReason(err)
		if ctx.Err() != nil || reason == "" || !time.Now().Add(delay).Before(deadline) {
			return nil, fmt.Errorf("attempt %d: %w", attempt, err)
		}
		// Never the error itself: it can quote whatever the server sent.
		slog.Warn("alerts migration: database not reachable, retrying", "attempt", attempt, "delay", delay, "reason", reason)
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

// transientReason says why a later attempt could succeed without any change to
// the configuration, or returns "" when it could not. The text is fixed apart
// from a checked SQLSTATE, so it is safe to log.
//
// pgx joins one error per host and address it tried. Any of them being
// transient is enough: that server may be the one that comes up.
func transientReason(err error) string {
	for e := err; e != nil; e = errors.Unwrap(e) {
		if joined, ok := e.(interface{ Unwrap() []error }); ok {
			for _, branch := range joined.Unwrap() {
				if reason := transientReason(branch); reason != "" {
					return reason
				}
			}
			return ""
		}
	}
	// A reply from the server other than "not yet" is final: bad credentials or
	// a missing database do not heal by waiting.
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		// cannot_connect_now (starting up or shutting down), too_many_connections.
		if pgErr.Code == "57P03" || pgErr.Code == "53300" {
			return "server replied SQLSTATE " + pgErr.Code
		}
		return ""
	}
	var opErr *net.OpError
	var dnsErr *net.DNSError
	switch {
	case errors.As(err, &opErr) && opErr.Op == "dial":
		return "dial failed"
	// Accepted and then closed or reset before startup completed: a server or
	// proxy that is restarting, or not yet forwarding. TLS alerts and
	// certificate errors are none of these.
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF),
		errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		return "connection dropped during startup"
	case errors.As(err, &dnsErr):
		return "host name lookup failed"
	// The deadline is the lookup's or the address's: the caller checks its context first.
	case errors.Is(err, context.DeadlineExceeded), pgconn.Timeout(err):
		return "attempt timed out"
	}
	return ""
}
