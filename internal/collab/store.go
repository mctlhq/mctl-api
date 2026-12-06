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

package collab

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mctlhq/mctl-api/internal/pgshared"
)

const (
	defaultTimeout = 5 * time.Second
	// rollbackTimeout bounds the rollback of a transaction that did not commit.
	rollbackTimeout = 2 * time.Second
)

// Store is the Postgres-backed collaboration store.
type Store struct {
	pool        *pgxpool.Pool
	releaseOnce sync.Once
	roles       OwnerRoleReader
	clock       func() time.Time
	timeout     time.Duration

	features     []featureDDL // set by options, applied by NewStore
	inboxSchema  error        // why the inbox schema step failed, if it did
	askEnabled   atomic.Bool
	snapshotGate SnapshotGate
	slots        *fenceSlots        // shared by the stores of one pool
	fenceHook    func(point string) // tests only; nil in production
	// listCandidates is the most projects one list of shared snapshots
	// decides; zero is maxListCandidates. Tests lower it.
	listCandidates int
}

// Option configures a Store. Options are applied before the store connects, so
// they must not depend on the pool.
type Option func(*Store)

// WithOwnerRoleReader sets the reader Access uses for the owner's standing.
func WithOwnerRoleReader(r OwnerRoleReader) Option { return func(s *Store) { s.roles = r } }

// WithClock replaces the clock (tests).
func WithClock(f func() time.Time) Option { return func(s *Store) { s.clock = f } }

// WithTimeout bounds every call (tests).
func WithTimeout(d time.Duration) Option { return func(s *Store) { s.timeout = d } }

// WithSnapshots creates the snapshot tables (mctl-api#1231).
func WithSnapshots() Option {
	return func(s *Store) { s.features = append(s.features, featureDDL{featureSnapshots, schemaSnapshot}) }
}

// WithInbox creates the inbox tables (mctl-api#1232). It does not allow
// OperationAsk; see EnableAskOperation. Unlike the other schema steps a failure
// of this one does not fail NewStore: see InboxSchemaError.
func WithInbox() Option {
	return func(s *Store) { s.features = append(s.features, featureDDL{featureInbox, schemaInbox}) }
}

// NewStore connects and creates the schema idempotently, including the tables
// of the features the options select.
func NewStore(ctx context.Context, connStr string, opts ...Option) (*Store, error) {
	s := &Store{clock: time.Now, timeout: defaultTimeout}
	for _, o := range opts {
		o(s)
	}
	pool, err := pgshared.Open(ctx, connStr)
	if err != nil {
		return nil, fmt.Errorf("collab: connect: %w", err)
	}
	inbox, err := createSchema(ctx, pool, s.features)
	if err != nil {
		pgshared.Release(pool)
		return nil, err
	}
	s.pool, s.inboxSchema = pool, inbox
	s.slots = fenceSlotsFor(pool)
	return s, nil
}

// InboxSchemaError is why the inbox schema step of NewStore failed, nil if it
// did not or was not asked for. Such a store must not mount the inbox. What it
// does with an inbox table that already exists is unchanged: ending a published
// snapshot still voids what is pinned to it, and fails if that cannot be done.
func (s *Store) InboxSchemaError() error { return s.inboxSchema }

// Close releases the pool.
func (s *Store) Close() {
	s.releaseOnce.Do(func() {
		pgshared.Release(s.pool)
	})
}

// now is the store clock in UTC at the precision Postgres keeps.
func (s *Store) now() time.Time { return s.clock().UTC().Truncate(time.Microsecond) }

func (s *Store) begin(ctx context.Context, opts pgx.TxOptions) (context.Context, context.CancelFunc, pgx.Tx, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	tx, err := s.pool.BeginTx(ctx, opts)
	if err != nil {
		cancel()
		return nil, nil, nil, fmt.Errorf("collab: begin: %w", err)
	}
	return ctx, cancel, tx, nil
}

// rollback ends tx unless it already committed. The caller's context may be
// cancelled by then, and a rollback sent on it fails and destroys the
// connection. Without a deadline of its own, though, a rollback on a stalled
// connection blocks for as long as the socket does, holding the connection and,
// in a bounded fence, its slots.
func rollback(ctx context.Context, tx pgx.Tx) {
	_ = tryRollback(ctx, tx)
}

// tryRollback is rollback for a caller that must know whether the transaction
// ended.
func tryRollback(ctx context.Context, tx pgx.Tx) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()
	err := tx.Rollback(ctx)
	// Only a failure other than ErrTxClosed means the rollback ran on the
	// connection: after a commit the connection is back in the pool, perhaps
	// in use, and must not be touched.
	if err != nil && !errors.Is(err, pgx.ErrTxClosed) {
		closeSocket(pgConnOf(tx))
	}
	return err
}

// commit commits tx. A commit that failed in a way that made pgx close the
// connection closes its socket too, for the reason closeSocket gives: a server
// that never got the commit keeps the transaction and its locks until then.
//
// The connection is taken before the commit, because once Commit returns a
// pool connection is back in the pool, perhaps in use by another call. A
// failure the server answered, a *pgconn.PgError or ErrTxCommitRollback,
// leaves the connection open and usable, and ErrTxClosed sent nothing: those
// leave it alone. Every other failure closed it in pgx; IsClosed, read only
// then, confirms that before the socket is touched.
func commit(ctx context.Context, tx pgx.Tx) error {
	pc := pgConnOf(tx)
	err := tx.Commit(ctx)
	if err != nil && !commitKeepsConn(err) && pc != nil && pc.IsClosed() {
		closeSocket(pc)
	}
	return err
}

// commitKeepsConn reports a commit failure after which pgx keeps the
// connection open.
func commitKeepsConn(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) || errors.Is(err, pgx.ErrTxCommitRollback) || errors.Is(err, pgx.ErrTxClosed)
}

func pgConnOf(tx pgx.Tx) *pgconn.PgConn {
	if c := tx.Conn(); c != nil {
		return c.PgConn()
	}
	return nil
}

// closeSocket closes the socket of a connection whose rollback or commit
// failed. pgx has already closed the connection then, but since v5.11.0 it
// keeps the socket open after Terminate until the server closes it, for up to
// 15 seconds (jackc/pgx#2584). When the statement failed because the server
// stopped getting the client's bytes, the server never gets Terminate either,
// so its backend keeps the transaction, and the row locks, until the socket
// closes. Closing it here ends them as soon as the call gives up, as pgx did
// before. A TLS connection is closed underneath, without the close_notify a
// tls.Conn would first try to write to that same socket.
func closeSocket(pc *pgconn.PgConn) {
	if pc == nil {
		return
	}
	nc := pc.Conn()
	if t, ok := nc.(*tls.Conn); ok {
		nc = t.NetConn()
	}
	_ = nc.Close()
}

func (s *Store) run(ctx context.Context, lock func(context.Context, pgx.Tx) error, fn func(context.Context, pgx.Tx) error) error {
	ctx, cancel, tx, err := s.begin(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer cancel()
	defer rollback(ctx, tx)
	if err := lock(ctx, tx); err != nil {
		return err
	}
	if err := fn(ctx, tx); err != nil {
		return err
	}
	if err := commit(ctx, tx); err != nil {
		return fmt.Errorf("collab: commit: %w", err)
	}
	return nil
}

// withOwnerTx serializes project creation per owner principal.
func (s *Store) withOwnerTx(ctx context.Context, owner string, fn func(context.Context, pgx.Tx) error) error {
	return s.run(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('collab_owner:' || $1, 0))`, owner); err != nil {
			return fmt.Errorf("collab: owner lock: %w", err)
		}
		return nil
	}, fn)
}

// lockProject takes the project row FOR UPDATE, the one lock mode of the
// package. A missing project is ErrNotFound.
func lockProject(ctx context.Context, tx pgx.Tx, projectID string) (Project, error) {
	p, err := scanProject(tx.QueryRow(ctx, `SELECT `+projectCols+` FROM collab_projects WHERE id = $1 FOR UPDATE`, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return Project{}, ErrNotFound
	}
	if err != nil {
		return Project{}, fmt.Errorf("collab: lock project: %w", err)
	}
	return p, nil
}

// withProjectTx locks the project row FOR UPDATE and runs fn. A missing
// project is ErrNotFound.
func (s *Store) withProjectTx(ctx context.Context, projectID string, fn func(context.Context, pgx.Tx, *Project) error) error {
	var p Project
	return s.run(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		p, err = lockProject(ctx, tx, projectID)
		return err
	}, func(ctx context.Context, tx pgx.Tx) error { return fn(ctx, tx, &p) })
}

// bumpRevision increments the project's authority revision by one.
func bumpRevision(ctx context.Context, tx pgx.Tx, p *Project) error {
	if err := tx.QueryRow(ctx, `UPDATE collab_projects SET authority_revision = authority_revision + 1
		WHERE id = $1 RETURNING authority_revision`, p.ID).Scan(&p.AuthorityRevision); err != nil {
		return fmt.Errorf("collab: bump revision: %w", err)
	}
	return nil
}

// appendEvent appends one event under the project lock; seq is the next
// number of the project, guarded by the primary key.
func (s *Store) appendEvent(ctx context.Context, tx pgx.Tx, p *Project, kind, actor, recipient string, detail map[string]any) error {
	if detail == nil {
		detail = map[string]any{}
	}
	b, err := json.Marshal(detail)
	if err != nil {
		return fmt.Errorf("collab: event detail: %w", err)
	}
	var rcpt *string
	if recipient != "" {
		rcpt = &recipient
	}
	if _, err := tx.Exec(ctx, `INSERT INTO collab_events
		(project_id, seq, kind, actor_principal, owner_principal, recipient_principal, revision_after, detail, created_at)
		VALUES ($1, (SELECT COALESCE(MAX(seq), 0) + 1 FROM collab_events WHERE project_id = $1), $2, $3, $4, $5, $6, $7::jsonb, $8)`,
		p.ID, kind, actor, p.OwnerPrincipal, rcpt, p.AuthorityRevision, string(b), s.now()); err != nil {
		return fmt.Errorf("collab: append event: %w", err)
	}
	return nil
}

func isUniqueViolation(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

// uniqueViolationOn reports a unique violation raised by a constraint whose
// name contains frag. The (actor, idempotency_key) constraints are global per
// actor while the project lock is per project, so two projects of one owner can
// race to the same key; the loser must see an idempotency conflict, not the
// error of an unrelated constraint.
func uniqueViolationOn(err error, frag string) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505" && strings.Contains(pe.ConstraintName, frag)
}

func validPrincipal(p string) bool { return prnRe.MatchString(p) }

func validKey(k string) bool { return k != "" && len(k) <= MaxIdempotencyKeyBytes }

func validTitle(t string) bool {
	n := utf8.RuneCountInString(t)
	return n >= 1 && n <= MaxProjectTitleRunes
}

func effective(state string, expiresAt, now time.Time, pending ...string) string {
	for _, p := range pending {
		if state == p && !expiresAt.After(now) {
			return StateExpired
		}
	}
	return state
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
