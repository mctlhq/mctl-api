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
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The fence. Every operation that releases protected content or changes
// snapshot or request state runs in one READ COMMITTED transaction that first
// takes the project row FOR UPDATE and decides everything again after the lock.
// Releases and revocations hold the same row lock, so once a revoke, removal,
// archive or unshare has returned success no release linearized later
// succeeds. Content of an earlier release may still be in transit.
//
// Rules for fn: do no network or file I/O, take no other project lock and never acquire
// a second pool connection (that includes calling Access or another Store
// method that opens its own transaction). Lock order is the ask principal
// advisory locks (sorted), the project row, then child rows.

const (
	// fenceSlotWait bounds the total wait for both slots of a bounded fence.
	fenceSlotWait = 2 * time.Second
	// fenceLockTimeoutSQL bounds each lock wait inside a bounded fence.
	fenceLockTimeoutSQL = `SET LOCAL lock_timeout = '1500ms'`
	// fenceReservedConns are the pool connections bounded fences never use, so
	// that revocations and other calls cannot be starved by releases.
	fenceReservedConns = 2
	pgLockNotAvailable = "55P03"
)

// fenceClass selects the waiting discipline. The zero value is the bounded one.
type fenceClass int

const (
	// fenceBounded is everything that releases content or creates state: it
	// waits for a per-project and a global slot and for each lock only briefly,
	// and fails with ErrBusy.
	fenceBounded fenceClass = iota
	// fenceDeescalate only takes authority or content away (unshare, discard,
	// refuse, cancel, reject): no slot and no lock timeout.
	fenceDeescalate
)

// Points at which the test hook runs.
const (
	fencePointAskPrincipal = "ask_principal_locked" // after the first ask principal lock
	fencePointLocked       = "locked"               // after the project row lock, before the clock is read
	fencePointBeforeCommit = "before_commit"
)

type fenceFunc func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error

// withFence runs fn under the project row lock. now is read after the lock. A
// missing project is ErrNotFound. fn's writes are committed only if it returns
// nil; what fn read may be released only if withFence returns nil.
func (s *Store) withFence(ctx context.Context, projectID string, class fenceClass, fn func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error) error {
	return s.fenced(ctx, projectID, class, nil, fn)
}

// withAskFence is a bounded fence that first takes the advisory locks of the
// sender and of the project owner, in sorted order, so that mutual and chained
// asks across projects serialize without deadlocking.
func (s *Store) withAskFence(ctx context.Context, projectID, sender string, fn func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error) error {
	if !validPrincipal(sender) {
		return ErrInvalid
	}
	return s.fenced(ctx, projectID, fenceBounded, func(ctx context.Context, tx pgx.Tx) (string, error) {
		return s.lockAskPrincipals(ctx, tx, projectID, sender)
	}, fn)
}

// lockAskPrincipals takes both principal locks and returns the owner it locked.
// The owner of a project never changes, so reading it before the project lock
// is safe; fenced still compares it with the locked row.
func (s *Store) lockAskPrincipals(ctx context.Context, tx pgx.Tx, projectID, sender string) (string, error) {
	var owner string
	err := tx.QueryRow(ctx, `SELECT owner_principal FROM collab_projects WHERE id = $1`, projectID).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("collab: ask owner: %w", err)
	}
	principals := []string{sender, owner}
	slices.Sort(principals)
	for i, prn := range slices.Compact(principals) {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('collab_ask:' || $1, 0))`, prn); err != nil {
			return "", fmt.Errorf("collab: ask lock: %w", err)
		}
		if i == 0 {
			s.hook(fencePointAskPrincipal)
		}
	}
	return owner, nil
}

// fenced implements both fences. before, if set, runs in the transaction ahead
// of the project lock and returns the owner the locked row must have.
func (s *Store) fenced(ctx context.Context, projectID string, class fenceClass, before func(context.Context, pgx.Tx) (string, error), fn fenceFunc) error {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	bounded := class != fenceDeescalate
	if bounded {
		// The owner role is decided under the lock, from memory. Whatever has
		// to be read for that is read here, where a stalled file system holds
		// no slot, connection or lock. De-escalations read no role.
		if s.roles != nil {
			s.roles.LoadPrincipalMembership()
		}
		// Slots come before the pool connection: a waiter holds none.
		release, err := s.slots.acquire(ctx, projectID, s.globalFenceSlots)
		if err != nil {
			return err
		}
		defer release()
	}
	err := s.fenceTx(ctx, projectID, bounded, before, fn)
	if bounded && isLockTimeout(err) {
		return fmt.Errorf("%w: lock timeout", ErrBusy)
	}
	return err
}

func (s *Store) fenceTx(ctx context.Context, projectID string, bounded bool, before func(context.Context, pgx.Tx) (string, error), fn fenceFunc) error {
	ctx, cancel, tx, err := s.begin(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	defer cancel()
	defer rollback(ctx, tx)
	if bounded {
		if _, err := tx.Exec(ctx, fenceLockTimeoutSQL); err != nil {
			return fmt.Errorf("collab: lock timeout setting: %w", err)
		}
	}
	var owner string
	if before != nil {
		if owner, err = before(ctx, tx); err != nil {
			return err
		}
	}
	p, err := lockProject(ctx, tx, projectID)
	if err != nil {
		return err
	}
	if before != nil && p.OwnerPrincipal != owner {
		return errors.New("collab: project owner changed while locking")
	}
	s.hook(fencePointLocked)
	if err := fn(ctx, tx, &p, s.now()); err != nil {
		return err
	}
	s.hook(fencePointBeforeCommit)
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("collab: commit: %w", err)
	}
	return nil
}

func (s *Store) hook(point string) {
	if s.fenceHook != nil {
		s.fenceHook(point)
	}
}

func isLockTimeout(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == pgLockNotAvailable
}

// globalFenceSlots is how many bounded fences of one replica may hold a pool
// connection at once.
func (s *Store) globalFenceSlots() int {
	return max(1, int(s.pool.Config().MaxConns)-fenceReservedConns)
}

// fenceSlots limits the bounded fences on one pool in this process: one per
// project and a global number below the pool size. The zero value is ready to
// use.
type fenceSlots struct {
	mu       sync.Mutex
	global   chan struct{}
	projects map[string]*projectSlot
	now      func() time.Time // tests only; nil is time.Now
	stores   int              // open stores on the pool, guarded by poolSlots
}

// poolSlots holds the limiter of each pool. The reserved connections are a
// property of the pool, so stores that share one (pgshared) share its limiter.
var poolSlots = struct {
	sync.Mutex
	byPool map[*pgxpool.Pool]*fenceSlots
}{byPool: map[*pgxpool.Pool]*fenceSlots{}}

// openFenceSlots returns the limiter of pool. Each call is paired with one
// closeFenceSlots.
func openFenceSlots(pool *pgxpool.Pool) *fenceSlots {
	poolSlots.Lock()
	defer poolSlots.Unlock()
	f := poolSlots.byPool[pool]
	if f == nil {
		f = &fenceSlots{}
		poolSlots.byPool[pool] = f
	}
	f.stores++
	return f
}

func closeFenceSlots(pool *pgxpool.Pool) {
	poolSlots.Lock()
	defer poolSlots.Unlock()
	if f := poolSlots.byPool[pool]; f != nil {
		if f.stores--; f.stores == 0 {
			delete(poolSlots.byPool, pool)
		}
	}
}

type projectSlot struct {
	ch   chan struct{}
	refs int // holders and waiters; the entry is dropped at zero
}

// acquire takes the project slot, then a global one, waiting at most
// fenceSlotWait for both together. No slot in time is ErrBusy; a cancelled
// caller gets its context error.
func (f *fenceSlots) acquire(ctx context.Context, projectID string, size func() int) (func(), error) {
	deadline := f.clock().Add(fenceSlotWait)
	wait := time.NewTimer(fenceSlotWait)
	defer wait.Stop()
	p, global := f.ref(projectID, size)
	if err := takeSlot(ctx, p.ch, wait.C); err != nil {
		f.unref(projectID, p)
		return nil, err
	}
	if err := takeSlot(ctx, global, wait.C); err != nil {
		<-p.ch
		f.unref(projectID, p)
		return nil, err
	}
	release := func() {
		<-global
		<-p.ch
		f.unref(projectID, p)
	}
	// A select picks at random among ready cases, so a slot may have been
	// taken by a caller that is already late or gone.
	if err := ctx.Err(); err != nil {
		release()
		return nil, fmt.Errorf("collab: fence slot: %w", err)
	}
	if !f.clock().Before(deadline) {
		release()
		return nil, fmt.Errorf("%w: fence slot too late", ErrBusy)
	}
	return release, nil
}

func (f *fenceSlots) clock() time.Time {
	if f.now != nil {
		return f.now()
	}
	return time.Now()
}

func takeSlot(ctx context.Context, slot chan struct{}, expired <-chan time.Time) error {
	select {
	case slot <- struct{}{}:
		return nil
	case <-expired:
		return fmt.Errorf("%w: no fence slot", ErrBusy)
	case <-ctx.Done():
		return fmt.Errorf("collab: fence slot: %w", ctx.Err())
	}
}

func (f *fenceSlots) ref(projectID string, size func() int) (*projectSlot, chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.global == nil {
		f.global = make(chan struct{}, size())
		f.projects = map[string]*projectSlot{}
	}
	p := f.projects[projectID]
	if p == nil {
		p = &projectSlot{ch: make(chan struct{}, 1)}
		f.projects[projectID] = p
	}
	p.refs++
	return p, f.global
}

func (f *fenceSlots) unref(projectID string, p *projectSlot) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p.refs--; p.refs == 0 {
		delete(f.projects, projectID)
	}
}

// requireGrantInTx is the grantee path of a fence: a live grant of operation,
// decided by accessInTx. A project the caller cannot see is ErrNotFound, an
// archived one ErrArchived and any other denial a DeniedError.
func (s *Store) requireGrantInTx(ctx context.Context, tx pgx.Tx, p *Project, caller, operation string, now time.Time) (AccessEvidence, error) {
	d, err := s.accessInTx(ctx, tx, p, caller, operation, now)
	if err != nil {
		return AccessEvidence{}, err
	}
	if d.Allowed {
		return AccessEvidence{GrantID: d.GrantID, AuthorityRevision: d.AuthorityRevision, ExpiresAt: d.ExpiresAt}, nil
	}
	switch d.Reason {
	case ReasonProjectNotFound:
		return AccessEvidence{}, ErrNotFound
	case ReasonProjectArchived:
		return AccessEvidence{}, ErrArchived
	}
	return AccessEvidence{}, &DeniedError{Reason: d.Reason}
}

// requireOwnerInTx is the owner path of a fence, which needs no grant: actor
// must be the stored owner. With needRole (publishing, and every recipient step
// of a request) the project must also not be archived and the owner must hold
// the tenant owner role now. A de-escalation passes needRole false.
//
// It reads no membership, so it answers ErrNotOwner to every other principal.
// A route or page that must not reveal the record to a stranger maps that
// before calling.
func (s *Store) requireOwnerInTx(p *Project, actor string, needRole bool) error {
	if actor != p.OwnerPrincipal {
		return ErrNotOwner
	}
	if !needRole {
		return nil
	}
	if p.ArchivedAt != nil {
		return ErrArchived
	}
	ok, err := s.ownerHasRole(p.OwnerTenant, p.OwnerPrincipal, OwnerRoleReader.LoadedMemberRolesForPrincipal)
	if err != nil {
		return err
	}
	if !ok {
		return &DeniedError{Reason: ReasonOwnerRoleLost}
	}
	return nil
}
