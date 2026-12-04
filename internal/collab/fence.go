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
	"runtime"
	"slices"
	"sync"
	"time"
	"weak"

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
// What a bounded call reads from the pool outside a fence, to find the project or
// to learn the caller's relation to it, goes through boundedLookup, so that it
// cannot use the reserved connections either.
//
// A bounded fence that finds the owner role not loaded rolls back, loads it
// holding nothing and runs fn once more, so fn must set its results afresh on
// every run and have no effect outside tx.
//
// Rules for fn: do no network or file I/O, take no other project lock and never acquire
// a second pool connection (that includes calling Access or another Store
// method that opens its own transaction).
//
// Lock order:
//  1. the ask principal advisory locks, in sorted order (asks only);
//  2. the one project row;
//  3. the ask admission advisory lock, one for all projects: exclusive for an
//     ask (only one that passed its quotas), shared for a step on a request
//     stored as running (only one for which R held). No SnapshotGate runs under
//     it (lockStillAllowed);
//  4. child rows of the locked project, and the new rows of it.
//
// An ask may write child rows of its project before it takes 3; a step takes 3
// before it writes any. No deadlock can pass through 3: no holder of it, in
// either mode, waits for a lock that another taker of 3 can hold. Each has 2
// already (an ask 1 too), takes no further project or principal lock, only
// reads the other projects, without row locks, and writes only rows of its own
// project, whose row lock it holds; a unique (sender, key) cannot be
// contended, because asks of one sender are serialized by 1. Everything else
// (revocations, de-escalations, steps on other requests, snapshot ends,
// purges) never takes 1 or 3.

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
	return s.fenced(ctx, projectID, class, fenceSlotWait, nil, fn)
}

// withAskFence is a bounded fence that first takes the advisory locks of the
// sender and of the project owner, in sorted order, so that asks that share a
// principal serialize across projects without deadlocking. Asks that share none
// meet at the ask admission lock.
func (s *Store) withAskFence(ctx context.Context, projectID, sender string, fn func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error) error {
	return s.askFence(ctx, projectID, sender, fenceSlotWait, fn)
}

// askFence is withAskFence for a call that has wait left of its slot wait.
func (s *Store) askFence(ctx context.Context, projectID, sender string, wait time.Duration, fn fenceFunc) error {
	if !validPrincipal(sender) {
		return ErrInvalid
	}
	return s.fenced(ctx, projectID, fenceBounded, wait, func(ctx context.Context, tx pgx.Tx) (string, error) {
		return s.lockAskPrincipals(ctx, tx, projectID, sender)
	}, fn)
}

// lockAskAdmissionSQL is the one lock every ask admission takes, whoever asks
// whom. lockRunningStepSQL is the same lock in shared mode.
const (
	lockAskAdmissionSQL = `SELECT pg_advisory_xact_lock(hashtextextended('collab_ask_admission', 0))`
	lockRunningStepSQL  = `SELECT pg_advisory_xact_lock_shared(hashtextextended('collab_ask_admission', 0))`
)

// lockAskAdmission serializes the admission of all asks until tx ends. Only a
// fence of withAskFence may call it, after the project row lock; see the lock
// order above. The wait is bounded by the lock timeout of that fence.
func lockAskAdmission(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, lockAskAdmissionSQL); err != nil {
		return fmt.Errorf("collab: ask admission lock: %w", err)
	}
	return nil
}

// lockRunningStep keeps ask admissions out until tx ends, without excluding
// other steps. A running request whose lease lapsed is over, and an ask of any
// project counts it so without its project lock; a step that keeps it open
// must therefore not commit beside an admission. The caller holds the project
// row lock and decides on a clock read afterwards: an admission it waited for
// may have taken the lease for lapsed. The wait is bounded by the lock timeout
// of a bounded fence.
func lockRunningStep(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, lockRunningStepSQL); err != nil {
		return fmt.Errorf("collab: running step admission lock: %w", err)
	}
	return nil
}

// admissionWindow is how far ahead of the clock the snapshot has to stay current
// for a call to take the admission lock: more than it may wait for the lock.
const admissionWindow = 2 * time.Second

// lockStillAllowed takes the admission lock with lock, for a call that has just
// found reader allowed to read ref, under grants that end at expires, and
// returns a time read after the lock at which all of that holds.
//
// The lock is one for all projects, so no gate runs under it. With the project
// row held a snapshot changes only by ending (see SnapshotGate): the gate is
// asked ahead of the lock about the end of the admission window, and the time
// read after the lock has to fall inside it. The grants cannot change either,
// so their end is compared, and the owner role is read from memory.
//
// A DeniedError is a definitive loss of a grant or of the owner role. A
// snapshot that ends within the window, or a lock that came after it, leaves the
// question open and is ErrBusy: the snapshot may still be current, and a later
// call sees. Any other error is a failed read or lock.
func (s *Store) lockStillAllowed(ctx context.Context, tx pgx.Tx, p *Project, reader string, ref SnapshotRef, expires time.Time,
	lock func(context.Context, pgx.Tx) error) (time.Time, error) {
	until := s.now().Add(admissionWindow)
	err := s.gate().CheckForReader(ctx, tx, *p, reader, ref, until)
	if errors.Is(err, ErrSnapshotNotFound) || errors.Is(err, ErrSnapshotSuperseded) {
		return time.Time{}, fmt.Errorf("%w: the snapshot is about to end", ErrBusy)
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("collab: snapshot ahead of admission: %w", err)
	}
	if err := lock(ctx, tx); err != nil {
		return time.Time{}, err
	}
	now := s.now()
	if !expires.After(now) {
		return now, &DeniedError{Reason: ReasonGrantExpired}
	}
	if err := s.requireOwnerInTx(p, p.OwnerPrincipal, true); err != nil {
		return now, err
	}
	if now.After(until) {
		return time.Time{}, fmt.Errorf("%w: the admission lock came too late", ErrBusy)
	}
	return now, nil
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

// boundedLookup runs one read that a bounded call makes outside a fence, such
// as finding the project to fence. It takes a pool connection, so it takes a
// global slot first and gives it back before it returns: reads that stall or
// queue leave the reserved connections alone, like fences. wait is what is left
// of the slot wait of the whole call; the fence that follows gets the rest.
func (s *Store) boundedLookup(ctx context.Context, wait *time.Duration, read func(ctx context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	start := time.Now()
	release, err := s.slots.acquireGlobal(ctx, s.globalFenceSlots, *wait)
	*wait -= time.Since(start)
	if err != nil {
		return err
	}
	defer release()
	return read(ctx)
}

// fenced implements both fences. wait is the slot wait a bounded one has.
// before, if set, runs in the transaction ahead of the project lock and returns
// the owner the locked row must have.
func (s *Store) fenced(ctx context.Context, projectID string, class fenceClass, wait time.Duration, before func(context.Context, pgx.Tx) (string, error), fn fenceFunc) error {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	if class == fenceDeescalate {
		_, err := s.fenceTx(ctx, projectID, false, before, fn)
		return err
	}
	ended, err := s.boundedFence(ctx, projectID, &wait, before, fn)
	// A transaction that is not known to have ended may still hold the project
	// lock on the server, so nothing is read or run again after it.
	if !ended || !roleNotLoaded(err) || ctx.Err() != nil {
		return err
	}
	// The owner role is decided under the lock, from memory, and none was
	// loaded that may answer. Load it here, where a stalled file system holds
	// no slot, connection or lock, and decide everything again, once. A fence
	// that needs no role, or finds one loaded, reads no file.
	s.roles.LoadPrincipalMembership()
	_, err = s.boundedFence(context.WithValue(ctx, roleLoadTried{}, true), projectID, &wait, before, fn)
	return err
}

// roleLoadTried marks the context of the run of a bounded fence that follows a
// role load.
type roleLoadTried struct{}

// roleLoadAhead reports a role miss that the fence of ctx still answers with a
// load and another run.
func roleLoadAhead(ctx context.Context, err error) bool {
	return roleNotLoaded(err) && ctx.Value(roleLoadTried{}) == nil
}

// boundedFence is one attempt of a bounded fence. wait is what is left of the
// slot wait of the whole call. ended is as for fenceTx.
func (s *Store) boundedFence(ctx context.Context, projectID string, wait *time.Duration, before func(context.Context, pgx.Tx) (string, error), fn fenceFunc) (ended bool, err error) {
	// Slots come before the pool connection: a waiter holds none.
	start := time.Now()
	release, err := s.slots.acquire(ctx, projectID, s.globalFenceSlots, *wait)
	*wait -= time.Since(start)
	if err != nil {
		return true, err
	}
	defer release()
	ended, err = s.fenceTx(ctx, projectID, true, before, fn)
	if isLockTimeout(err) {
		err = fmt.Errorf("%w: lock timeout", ErrBusy)
	}
	return ended, err
}

// fenceTx runs one fence transaction. ended reports that it is over on the
// server: committed, rolled back or never begun.
func (s *Store) fenceTx(ctx context.Context, projectID string, bounded bool, before func(context.Context, pgx.Tx) (string, error), fn fenceFunc) (ended bool, err error) {
	ctx, cancel, tx, err := s.begin(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return true, err
	}
	defer cancel()
	// After a commit, confirmed or not, the rollback finds the transaction
	// closed, which says nothing about the server.
	defer func() {
		if !ended {
			ended = tryRollback(ctx, tx) == nil
		}
	}()
	if bounded {
		if _, err := tx.Exec(ctx, fenceLockTimeoutSQL); err != nil {
			return false, fmt.Errorf("collab: lock timeout setting: %w", err)
		}
	}
	var owner string
	if before != nil {
		if owner, err = before(ctx, tx); err != nil {
			return false, err
		}
	}
	p, err := lockProject(ctx, tx, projectID)
	if err != nil {
		return false, err
	}
	if before != nil && p.OwnerPrincipal != owner {
		return false, errors.New("collab: project owner changed while locking")
	}
	s.hook(fencePointLocked)
	if err := fn(ctx, tx, &p, s.now()); err != nil {
		return false, err
	}
	s.hook(fencePointBeforeCommit)
	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("collab: commit: %w", err)
	}
	return true, nil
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
}

// poolSlots holds the limiter of each pool. The reserved connections are a
// property of the pool, so stores that share one (pgshared) share its limiter,
// and it lasts as long as the pool does: fences of a closing store still hold
// connections of a pool that others go on using.
var poolSlots = struct {
	sync.Mutex
	byPool map[weak.Pointer[pgxpool.Pool]]*fenceSlots
}{byPool: map[weak.Pointer[pgxpool.Pool]]*fenceSlots{}}

// fenceSlotsFor returns the limiter of pool.
func fenceSlotsFor(pool *pgxpool.Pool) *fenceSlots {
	key := weak.Make(pool)
	poolSlots.Lock()
	defer poolSlots.Unlock()
	f := poolSlots.byPool[key]
	if f == nil {
		f = &fenceSlots{}
		poolSlots.byPool[key] = f
		runtime.AddCleanup(pool, dropFenceSlots, key)
	}
	return f
}

func dropFenceSlots(key weak.Pointer[pgxpool.Pool]) {
	poolSlots.Lock()
	defer poolSlots.Unlock()
	delete(poolSlots.byPool, key)
}

type projectSlot struct {
	ch   chan struct{}
	refs int // holders and waiters; the entry is dropped at zero
}

// acquire takes the project slot, then a global one, waiting at most budget for
// both together. No slot in time is ErrBusy; a cancelled caller gets its
// context error.
func (f *fenceSlots) acquire(ctx context.Context, projectID string, size func() int, budget time.Duration) (func(), error) {
	deadline := f.clock().Add(budget)
	// Armed once, before either wait: a caller paused in between does not get
	// the time again.
	wait := time.NewTimer(time.Until(deadline))
	defer wait.Stop()
	p, global := f.ref(projectID, size)
	if err := f.takeSlot(ctx, p.ch, deadline, wait.C); err != nil {
		f.unref(projectID, p)
		return nil, err
	}
	if err := f.takeSlot(ctx, global, deadline, wait.C); err != nil {
		<-p.ch
		f.unref(projectID, p)
		return nil, err
	}
	return f.stillInTime(ctx, deadline, func() {
		<-global
		<-p.ch
		f.unref(projectID, p)
	})
}

// acquireGlobal takes a global slot alone, for a read that has no project yet.
// It waits and fails as acquire does.
func (f *fenceSlots) acquireGlobal(ctx context.Context, size func() int, budget time.Duration) (func(), error) {
	deadline := f.clock().Add(budget)
	wait := time.NewTimer(time.Until(deadline))
	defer wait.Stop()
	global := f.globalSlots(size)
	if err := f.takeSlot(ctx, global, deadline, wait.C); err != nil {
		return nil, err
	}
	return f.stillInTime(ctx, deadline, func() { <-global })
}

// stillInTime hands out the slots release gives back, unless the caller got
// them too late. A free slot is taken without looking at the caller, and a
// select picks at random among ready cases, so the caller may be late or gone.
func (f *fenceSlots) stillInTime(ctx context.Context, deadline time.Time, release func()) (func(), error) {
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

// takeSlot waits for slot until deadline, which expired signals and one call
// shares between its waits. A deadline already passed is refused without
// waiting.
func (f *fenceSlots) takeSlot(ctx context.Context, slot chan struct{}, deadline time.Time, expired <-chan time.Time) error {
	if !f.clock().Before(deadline) {
		return fmt.Errorf("%w: no fence slot", ErrBusy)
	}
	select {
	case slot <- struct{}{}:
		return nil
	default:
	}
	select {
	case slot <- struct{}{}:
		return nil
	case <-expired:
		return fmt.Errorf("%w: no fence slot", ErrBusy)
	case <-ctx.Done():
		return fmt.Errorf("collab: fence slot: %w", ctx.Err())
	}
}

// globalSlots returns the global slots, made on first use.
func (f *fenceSlots) globalSlots(size func() int) chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.init(size)
	return f.global
}

// init makes the limiter ready. The caller holds mu.
func (f *fenceSlots) init(size func() int) {
	if f.global == nil {
		f.global = make(chan struct{}, size())
		f.projects = map[string]*projectSlot{}
	}
}

func (f *fenceSlots) ref(projectID string, size func() int) (*projectSlot, chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.init(size)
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
