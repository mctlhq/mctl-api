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
	"maps"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The hop limit of contract C9: no three distinct open requests, each one's
// recipient being the next one's sender.

// edge is a request that can be asked: from one principal to another, in a
// project of the recipient made for it.
type edge struct {
	from, to string
	p        Project
}

func (e *inboxEnv) edge(from, to string) edge {
	e.t.Helper()
	p := e.shared(to)
	e.join(p, from)
	e.allow(p, from)
	return edge{from: from, to: to, p: p}
}

func (e *inboxEnv) askEdge(x edge) (Request, error) {
	return e.s.Ask(context.Background(), askInput(x.p, x.from))
}

func (e *inboxEnv) mustAsk(x edge) Request {
	e.t.Helper()
	return e.ask(x.p, x.from)
}

// wantHopLimit asks x and checks that it is refused and leaves nothing behind.
func (e *inboxEnv) wantHopLimit(x edge) {
	e.t.Helper()
	before := e.dump()
	_, err := e.askEdge(x)
	wantErr(e.t, err, ErrHopLimit)
	if got := e.dump(); got != before {
		e.t.Fatalf("a refused ask changed something:\n%s", got)
	}
}

// completesChain is the contract rule, spelled out: among have and add there
// are three distinct requests, add one of them, each one's recipient being the
// next one's sender.
func completesChain(have []edge, add edge) bool {
	all := append(slices.Clone(have), add)
	last := len(all) - 1
	for i := range all {
		for j := range all {
			for k := range all {
				if i != j && j != k && i != k && (i == last || j == last || k == last) &&
					all[i].to == all[j].from && all[j].to == all[k].from {
					return true
				}
			}
		}
	}
	return false
}

func permutations(n int) [][]int {
	if n == 0 {
		return [][]int{nil}
	}
	var out [][]int
	for _, p := range permutations(n - 1) {
		for at := 0; at <= len(p); at++ {
			out = append(out, slices.Insert(slices.Clone(p), at, n-1))
		}
	}
	return out
}

// askInOrder asks the requests of shape, a walk over fresh principals, in
// order and holds every answer and stored hop against the rule. It returns how
// many were accepted.
func (e *inboxEnv) askInOrder(shape []int, order []int) int {
	e.t.Helper()
	prns := map[int]string{}
	for _, v := range shape {
		if prns[v] == "" {
			prns[v] = e.prn()
		}
	}
	edges := make([]edge, len(shape)-1)
	for i := range edges {
		edges[i] = e.edge(prns[shape[i]], prns[shape[i+1]])
	}
	var accepted []edge
	for _, i := range order {
		x := edges[i]
		if completesChain(accepted, x) {
			e.wantHopLimit(x)
			continue
		}
		want := 1
		if slices.ContainsFunc(accepted, func(o edge) bool { return o.to == x.from }) {
			want = 2
		}
		r, err := e.askEdge(x)
		if err != nil || r.Hop != want || e.row(r.ID).hop != want {
			e.t.Fatalf("order %v, request %d: hop %d want %d: %v", order, i, r.Hop, want, err)
		}
		accepted = append(accepted, x)
	}
	return len(accepted)
}

// A->B->C->A is refused whichever of the three is asked last.
func TestPGHopsEveryOrderOfACycle(t *testing.T) {
	e := newInbox(t)
	for _, order := range permutations(3) {
		t.Run(fmt.Sprint(order), func(t *testing.T) {
			e.t = t
			if n := e.askInOrder([]int{0, 1, 2, 0}, order); n != 2 {
				t.Fatalf("accepted %d", n)
			}
		})
	}
}

// A->B->C->D->E in every order of creation: what stays open never holds a chain
// of three, whether the last request would be its head, middle or tail.
func TestPGHopsEveryOrderOfAFourRequestChain(t *testing.T) {
	e := newInbox(t)
	for _, order := range permutations(4) {
		t.Run(fmt.Sprint(order), func(t *testing.T) {
			e.t = t
			// Two or three of the four fit, as the order has it.
			if n := e.askInOrder([]int{0, 1, 2, 3, 4}, order); n < 2 || n > 3 {
				t.Fatalf("accepted %d", n)
			}
		})
	}
}

func TestPGHopsMiddleInsertion(t *testing.T) {
	e := newInbox(t)
	a, b, c, d := e.prn(), e.prn(), e.prn(), e.prn()
	ab, bc, cd := e.edge(a, b), e.edge(b, c), e.edge(c, d)
	first := e.mustAsk(ab)
	e.mustAsk(cd)
	e.wantHopLimit(bc)
	if _, err := e.s.CancelRequest(context.Background(), first.ID, a); err != nil {
		t.Fatal(err)
	}
	if r := e.mustAsk(bc); r.Hop != 1 {
		t.Fatalf("hop %d", r.Hop)
	}
}

// Two principals may ask each other. A third open request between them makes a
// walk of three distinct requests, whichever way it points.
func TestPGHopsMutualPair(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	a, b := e.prn(), e.prn()
	ab, ba := e.edge(a, b), e.edge(b, a)
	e.mustAsk(ab)
	back := e.mustAsk(ba)
	if back.Hop != 2 {
		t.Fatalf("hop %d", back.Hop)
	}
	e.wantHopLimit(ab)
	e.wantHopLimit(ba)
	if _, err := e.s.CancelRequest(ctx, back.ID, b); err != nil {
		t.Fatal(err)
	}
	// Two requests the same way are no chain; one back would sit between them.
	if r := e.mustAsk(ab); r.Hop != 1 {
		t.Fatalf("hop %d", r.Hop)
	}
	e.wantHopLimit(ba)
}

// Wherever the new request would sit, a neighbour or the far end of the chain
// that is not effectively open, or is of an earlier revision of its project,
// makes no chain.
func TestPGHopsCountsOnlyOpenRequestsOfTheCurrentRevision(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	ways := map[string]func(x edge, r Request){
		"earlier revision": func(x edge, _ Request) {
			if _, err := e.s.RemoveMember(ctx, x.p.ID, e.member(x.p), x.to); err != nil {
				e.t.Fatal(err)
			}
		},
		"running lease lapsed": func(_ edge, r Request) {
			e.start(e.claim(r))
			e.exec(`UPDATE collab_requests SET lease_expires_at = $2 WHERE id = $1`, r.ID, e.clock())
		},
		"past the deadline": func(_ edge, r Request) {
			e.exec(`UPDATE collab_requests SET deadline = $2 WHERE id = $1`, r.ID, e.clock())
		},
		"cancelled": func(x edge, r Request) {
			if _, err := e.s.CancelRequest(ctx, r.ID, x.from); err != nil {
				e.t.Fatal(err)
			}
		},
	}
	for place, added := range []string{"new first", "new middle", "new last"} {
		for gone := range 3 {
			if gone == place {
				continue
			}
			for way, drop := range ways {
				t.Run(fmt.Sprintf("%s, request %d %s", added, gone, way), func(t *testing.T) {
					e.t = t
					prns := []string{e.prn(), e.prn(), e.prn(), e.prn()}
					edges := []edge{e.edge(prns[0], prns[1]), e.edge(prns[1], prns[2]), e.edge(prns[2], prns[3])}
					var asked [3]Request
					for i, x := range edges {
						if i != place {
							asked[i] = e.mustAsk(x)
						}
					}
					e.wantHopLimit(edges[place])
					drop(edges[gone], asked[gone])
					want := 1
					if place > 0 && gone != place-1 {
						want = 2
					}
					if r := e.mustAsk(edges[place]); r.Hop != want {
						t.Fatalf("hop %d want %d", r.Hop, want)
					}
				})
			}
		}
	}
}

// raceAsks runs two asks on two replicas, as raceAtCommit.
func (e *inboxEnv) raceAsks(other *Store, firstIn, secondIn AskInput) (first, second Request, firstErr, secondErr error) {
	e.t.Helper()
	ctx := context.Background()
	firstErr, secondErr = e.raceAtCommit(nil, func() (err error) {
		first, err = e.s.Ask(ctx, firstIn)
		return err
	}, func() (err error) {
		second, err = other.Ask(ctx, secondIn)
		return err
	})
	return first, second, firstErr, secondErr
}

// raceAtCommit runs first, a call on e.s, and holds it just before its commit,
// where held, if set, runs; then second, a call on another replica, until it
// either waits for an advisory lock or has finished.
func (e *inboxEnv) raceAtCommit(held func(), first, second func() error) (firstErr, secondErr error) {
	e.t.Helper()
	atCommit, proceed := make(chan struct{}), make(chan struct{})
	var once sync.Once
	e.s.fenceHook = func(point string) {
		if point == fencePointBeforeCommit {
			once.Do(func() { close(atCommit); <-proceed })
		}
	}
	defer func() { e.s.fenceHook = nil }()
	firstDone, secondDone := make(chan error, 1), make(chan error, 1)
	go func() { firstDone <- first() }()
	select {
	case <-atCommit:
	case err := <-firstDone:
		e.t.Fatalf("first call did not reach its commit: %v", err)
	}
	if held != nil {
		held()
	}
	go func() { secondDone <- second() }()
	var early bool
	for deadline := time.Now().Add(5 * time.Second); ; {
		waiting := e.advisoryWaiters()
		select {
		case secondErr = <-secondDone:
			early = true
		default:
		}
		if waiting > 0 || early || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(proceed)
	firstErr = recv(e.t, firstDone)
	if !early {
		secondErr = recv(e.t, secondDone)
	}
	return firstErr, secondErr
}

func (e *inboxEnv) advisoryWaiters() int {
	e.t.Helper()
	var n int
	if err := e.s.pool.QueryRow(context.Background(), `SELECT count(*) FROM pg_locks
		WHERE locktype = 'advisory' AND NOT granted AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// With B->C open, A->B and C->D share no principal and no project, and each is
// allowed alone. Together they would make a chain of three.
func TestPGConcurrentAsksCannotJointlyCompleteAChain(t *testing.T) {
	e := newInbox(t)
	other := e.replica(true)
	for _, headFirst := range []bool{true, false} {
		a, b, c, d := e.prn(), e.prn(), e.prn(), e.prn()
		e.mustAsk(e.edge(b, c))
		ab, cd := e.edge(a, b), e.edge(c, d)
		inputs := []AskInput{askInput(ab.p, a), askInput(cd.p, c)}
		if !headFirst {
			slices.Reverse(inputs)
		}
		_, _, firstErr, secondErr := e.raceAsks(other, inputs[0], inputs[1])
		if firstErr != nil || !errors.Is(secondErr, ErrHopLimit) {
			t.Fatalf("head first %v: %v, %v", headFirst, firstErr, secondErr)
		}
		var n int
		if err := e.s.pool.QueryRow(context.Background(), `SELECT count(*) FROM collab_requests
			WHERE sender_principal = ANY($1)`, []string{a, c}).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("head first %v: %d of the two stored", headFirst, n)
		}
	}
}

// runningMiddle is the chain A->B->C->D with B->C running and C->D open, so
// that A->B, which it returns unasked, is refused.
func (e *inboxEnv) runningMiddle() (ab edge, running Request) {
	e.t.Helper()
	a, b, c, d := e.prn(), e.prn(), e.prn(), e.prn()
	ab, bc, cd := e.edge(a, b), e.edge(b, c), e.edge(c, d)
	running = e.start(e.claim(e.mustAsk(bc)))
	e.mustAsk(cd)
	e.wantHopLimit(ab)
	return ab, running
}

// toLeaseEnd moves the clock to d before the end of the lease of r.
func (e *inboxEnv) toLeaseEnd(r Request, d time.Duration) {
	e.t.Helper()
	e.advance(r.LeaseExpiresAt.Sub(e.clock()) - d)
}

// A start decided just before the running lease ends has not committed when an
// ask, just after that end, counts the chain. The ask waits for it: taking the
// old lease for lapsed would leave the three requests of a chain open.
func TestPGHopsStartAcrossALeaseEnd(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	other := e.replica(true)
	ab, running := e.runningMiddle()
	e.toLeaseEnd(running, time.Second)
	startErr, askErr := e.raceAtCommit(func() { e.advance(2 * time.Second) }, func() error {
		_, err := e.s.StartRequest(ctx, running.ID, running.RecipientPrincipal, running.ClaimFence)
		return err
	}, func() error {
		_, err := other.Ask(ctx, askInput(ab.p, ab.from))
		return err
	})
	if startErr != nil || !errors.Is(askErr, ErrHopLimit) {
		t.Fatalf("start %v, ask %v", startErr, askErr)
	}
	if row := e.row(running.ID); !row.leaseExpiresAt.After(e.clock()) {
		t.Fatalf("the start did not extend the lease: %v", row.leaseExpiresAt)
	}
}

// The other order: a start that read its clock before the lease ended and then
// waited for an admission reads it again, and does not revive the request the
// admission may have taken for over.
func TestPGRunningStepReadsTheClockAfterAdmission(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	_, running := e.runningMiddle()
	e.toLeaseEnd(running, time.Second)
	// An admission in flight.
	tx, err := e.s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	if err := lockAskAdmission(ctx, tx); err != nil {
		t.Fatal(err)
	}
	before := e.dump()
	done := make(chan error, 1)
	go func() {
		_, err := e.s.StartRequest(ctx, running.ID, running.RecipientPrincipal, running.ClaimFence)
		done <- err
	}()
	for deadline := time.Now().Add(5 * time.Second); e.advisoryWaiters() == 0; {
		if time.Now().After(deadline) {
			t.Fatal("the start did not wait for the admission")
		}
		time.Sleep(10 * time.Millisecond)
	}
	e.advance(2 * time.Second)
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	wantErr(t, recv(t, done), ErrRequestClosed)
	if got := e.dump(); got != before {
		t.Fatalf("a closed request changed:\n%s", got)
	}
}

// Steps share the admission lock with each other, and their wait for an
// admission is bounded.
func TestPGRunningStepSharesTheAdmissionLock(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	_, running := e.runningMiddle()
	start := func() error {
		_, err := e.s.StartRequest(ctx, running.ID, running.RecipientPrincipal, running.ClaimFence)
		return err
	}
	for _, c := range []struct {
		lock string
		want error
	}{{lockRunningStepSQL, nil}, {lockAskAdmissionSQL, ErrBusy}} {
		tx, err := e.s.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		if _, err := tx.Exec(ctx, c.lock); err != nil {
			t.Fatal(err)
		}
		before := e.dump()
		e.advance(time.Second)
		if err := start(); !errors.Is(err, c.want) {
			t.Fatalf("beside %s: %v, want %v", c.lock, err, c.want)
		}
		if changed := e.dump() != before; changed != (c.want == nil) {
			t.Fatalf("beside %s: changed %v", c.lock, changed)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

// The admission lock is taken after the project row, its wait is bounded like
// any lock of a bounded fence, and of the other calls only a step on a running
// request needs it.
func TestPGAskAdmissionLock(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	in := askInput(p, b)
	r, err := e.s.Ask(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := e.s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	if err := lockAskAdmission(ctx, tx); err != nil {
		t.Fatal(err)
	}
	// A replay, a status, a claim and a de-escalation admit nothing.
	if _, err := e.s.Ask(ctx, in); err != nil {
		t.Fatalf("replay: %v", err)
	}
	if _, err := e.s.RequestStatus(ctx, r.ID, b); err != nil {
		t.Fatalf("status: %v", err)
	}
	e.claim(r)
	if _, err := e.s.CancelRequest(ctx, r.ID, b); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	before := e.dump()
	done := make(chan error, 1)
	go func() {
		_, err := e.s.Ask(ctx, askInput(p, b))
		done <- err
	}()
	for deadline := time.Now().Add(5 * time.Second); e.advisoryWaiters() == 0; {
		if time.Now().After(deadline) {
			t.Fatal("the ask did not wait for the admission lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	sp, err := tx.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = sp.Exec(ctx, `SELECT 1 FROM collab_projects WHERE id = $1 FOR UPDATE NOWAIT`, p.ID)
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != pgLockNotAvailable {
		t.Fatalf("the waiting ask does not hold its project row: %v", err)
	}
	if err := sp.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	wantErr(t, recv(t, done), ErrBusy)
	if got := e.dump(); got != before {
		t.Fatalf("a busy ask changed something:\n%s", got)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	e.ask(p, b)
}

// The other chain reads happen at the time the admission is taken: a running
// lease that ended while the ask waited for it counts for nothing, as for what
// committed beside the wait.
func TestPGAskReadsTheClockAfterAdmission(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	ab, running := e.runningMiddle()
	e.toLeaseEnd(running, time.Second)
	// An admission in flight.
	tx, err := e.s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	if err := lockAskAdmission(ctx, tx); err != nil {
		t.Fatal(err)
	}
	var got Request
	done := make(chan error, 1)
	go func() {
		var err error
		got, err = e.s.Ask(ctx, askInput(ab.p, ab.from))
		done <- err
	}()
	for deadline := time.Now().Add(5 * time.Second); e.advisoryWaiters() == 0; {
		if time.Now().After(deadline) {
			t.Fatal("the ask did not wait for the admission")
		}
		time.Sleep(10 * time.Millisecond)
	}
	e.advance(2 * time.Second)
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := recv(t, done); err != nil || got.Hop != 1 {
		t.Fatalf("ask after the lease ended: hop %d, %v", got.Hop, err)
	}
}

// admissionRows records how many rows the largest read returned that ran while
// an ask held the admission lock.
type admissionRows struct {
	mu      sync.Mutex
	holding bool
	reads   int
	largest int64
}

type admissionSQL struct{}

func (a *admissionRows) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, admissionSQL{}, d.SQL)
}

func (a *admissionRows) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryEndData) {
	sql, _ := ctx.Value(admissionSQL{}).(string)
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case sql == lockAskAdmissionSQL:
		a.holding = true
	case sql == "commit" || sql == "rollback":
		a.holding = false
	case a.holding && d.CommandTag.Select():
		a.reads++
		a.largest = max(a.largest, d.CommandTag.RowsAffected())
	}
}

// Quotas are per project, so the open requests of a principal have no bound.
// None of them is transferred while the one admission lock is held.
func TestPGAdmissionTransfersNoRequests(t *testing.T) {
	e := newInbox(t)
	a, b, c := e.prn(), e.prn(), e.prn()
	ab, bc, ca := e.edge(a, b), e.edge(b, c), e.edge(c, a)
	const many = 200
	e.clone(e.mustAsk(bc).ID, many)
	seen := &admissionRows{}
	s := e.ownStore(2, func(cfg *pgxpool.Config) {
		maps.Copy(cfg.ConnConfig.RuntimeParams, e.params)
		cfg.ConnConfig.Tracer = seen
	})
	s.snapshotGate = e.gate
	s.EnableAskOperation()
	// B has 200 open requests and nothing follows them: A may ask it.
	if _, err := s.Ask(context.Background(), askInput(ab.p, a)); err != nil {
		t.Fatal(err)
	}
	// Now C's ask would close the cycle.
	_, err := s.Ask(context.Background(), askInput(ca.p, c))
	wantErr(t, err, ErrHopLimit)
	if seen.reads == 0 || seen.largest > 1 {
		t.Fatalf("%d reads under the admission lock, the largest of %d rows", seen.reads, seen.largest)
	}
}

// A list of requests is read for what it says about them: no content travels
// with it, however many rows there are.
func TestPGRequestListsCarryNoContent(t *testing.T) {
	e := newInbox(t)
	p, b := e.pair()
	r := e.ask(p, b)
	rows, err := queryRequests(context.Background(), e.s.pool, `WHERE id = $1`, r.ID)
	if err != nil || len(rows) != 1 || rows[0].question != nil || !e.hasContent(r.ID) {
		t.Fatalf("list read: %+v %v", rows, err)
	}
}

// The chain read puts effectiveState into a predicate of its own. The two agree
// on every stored state, on both sides of every deadline and lease, and a
// request of an earlier revision never counts.
func TestPGChainCountsWhatIsEffectivelyOpen(t *testing.T) {
	e := newInbox(t)
	p, b := e.pair()
	r := e.ask(p, b)
	now := e.clock()
	at := func(d time.Duration) *time.Time { u := now.Add(d); return &u }
	states := append(slices.Clone(voidableRequestStates), RequestStateRefused, RequestStateCancelled, RequestStateAuthorityLost)
	counted := 0
	for _, state := range states {
		for _, deadline := range []*time.Time{at(-time.Microsecond), at(0), at(time.Microsecond)} {
			for _, lease := range []*time.Time{nil, at(-time.Microsecond), at(0), at(time.Microsecond)} {
				for _, fence := range []int{0, 1} {
					e.exec(`UPDATE collab_requests SET state = $2, deadline = $3, lease_expires_at = $4, claim_fence = $5 WHERE id = $1`,
						r.ID, state, deadline, lease, fence)
					row := e.row(r.ID)
					want := isOpenState(row.effective(now))
					// The one request there is leads to its recipient.
					got, completes, err := readChain(context.Background(), e.s.pool, p.OwnerPrincipal, e.prn(), now)
					if err != nil || completes || got != want {
						t.Fatalf("%s, deadline %s, lease %v, fence %d: counted %v, effectively open %v: %v",
							state, deadline.Sub(now), lease, fence, got, want, err)
					}
					if got {
						counted++
					}
				}
			}
		}
	}
	if counted == 0 {
		t.Fatal("nothing counted")
	}
	e.exec(`UPDATE collab_requests SET state = 'pending', deadline = $2, authority_revision = authority_revision + 1 WHERE id = $1`,
		r.ID, at(time.Hour))
	if got, _, err := readChain(context.Background(), e.s.pool, p.OwnerPrincipal, e.prn(), now); err != nil || got {
		t.Fatalf("a request of another revision counted: %v", err)
	}
}

// beside runs call while an admission is in flight, runs meanwhile once call
// waits for it, ends the admission and returns what call answered.
func (e *inboxEnv) beside(meanwhile func(), call func() error) error {
	e.t.Helper()
	ctx := context.Background()
	tx, err := e.s.pool.Begin(ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	if err := lockAskAdmission(ctx, tx); err != nil {
		e.t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- call() }()
	for deadline := time.Now().Add(5 * time.Second); e.advisoryWaiters() == 0; {
		select {
		case err := <-done:
			e.t.Fatalf("the call did not wait for the admission: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			e.t.Fatal("the call did not wait for the admission")
		}
		time.Sleep(10 * time.Millisecond)
	}
	meanwhile()
	if err := tx.Rollback(ctx); err != nil {
		e.t.Fatal(err)
	}
	return recv(e.t, done)
}

// expireAt sets the end of a grant to d after now.
func (e *inboxEnv) expireAt(g Grant, d time.Duration) {
	e.t.Helper()
	e.exec(`UPDATE collab_grants SET expires_at = $2 WHERE id = $1`, g.ID, e.clock().Add(d))
}

// An ask decides at one instant, read after its last lock: a grant, role or
// snapshot that ran out while it waited for the admission lock refuses it, just
// as the running lease that ended in the same wait no longer does. A refusal
// keeps what was voided on the way; a read that fails changes nothing.
func TestPGAskDecidesAgainAfterAdmission(t *testing.T) {
	boom := errors.New("read broke")
	denied := func(reason Reason) func(error) bool {
		return func(err error) bool {
			var de *DeniedError
			return errors.As(err, &de) && de.Reason == reason
		}
	}
	is := func(want error) func(error) bool {
		return func(err error) bool { return errors.Is(err, want) }
	}
	for name, c := range map[string]struct {
		// before prepares the wait, during happens in it.
		before     func(e *inboxEnv, query, ask Grant)
		during     func(e *inboxEnv, p Project)
		refused    func(error) bool
		definitive bool
	}{
		"ask grant expired": {
			before:  func(e *inboxEnv, _, ask Grant) { e.expireAt(ask, 1500*time.Millisecond) },
			refused: denied(ReasonGrantExpired), definitive: true,
		},
		"query grant expired": {
			before:  func(e *inboxEnv, query, _ Grant) { e.expireAt(query, 1500*time.Millisecond) },
			refused: denied(ReasonGrantExpired), definitive: true,
		},
		"owner role lost": {
			during:  func(e *inboxEnv, _ Project) { e.roles.set([][]string{{"viewer"}}, nil) },
			refused: denied(ReasonOwnerRoleLost), definitive: true,
		},
		"snapshot gone": {
			during:  func(e *inboxEnv, p Project) { e.gate.unpublish(p.ID) },
			refused: is(ErrSnapshotNotFound), definitive: true,
		},
		"owner role unreadable": {
			during:  func(e *inboxEnv, _ Project) { e.roles.set(nil, boom) },
			refused: is(ErrOwnerRoleUnavailable),
		},
		"snapshot unreadable": {
			during:  func(e *inboxEnv, p Project) { e.gate.failProject(p.ID, boom) },
			refused: is(boom),
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newInbox(t)
			ctx := context.Background()
			a, b, cc, d := e.prn(), e.prn(), e.prn(), e.prn()
			ab, bc, cd := e.edge(a, b), e.edge(b, cc), e.edge(cc, d)
			// A request of A in ab's project that lost its authority before
			// the ask, which voids it on its way.
			stale := e.mustAsk(ab)
			// It is set aside while the others are asked: the three would be a
			// chain.
			e.exec(`UPDATE collab_requests SET ask_grant_id = 'cgr_gone', deadline = $2 WHERE id = $1`, stale.ID, e.clock())
			running := e.start(e.claim(e.mustAsk(bc)))
			e.mustAsk(cd)
			e.exec(`UPDATE collab_requests SET deadline = $2 WHERE id = $1`, stale.ID, stale.Deadline)
			e.toLeaseEnd(running, time.Second)
			var query, ask Grant
			for op, g := range map[string]*Grant{OperationQuery: &query, OperationAsk: &ask} {
				if err := e.s.pool.QueryRow(ctx, `SELECT id FROM collab_grants
					WHERE project_id = $1 AND grantee_principal = $2 AND operation = $3 AND state = 'active'`,
					ab.p.ID, ab.from, op).Scan(&g.ID); err != nil {
					t.Fatal(err)
				}
			}
			if c.before != nil {
				c.before(e, query, ask)
			}
			var requests int
			count := func() (n int) {
				if err := e.s.pool.QueryRow(ctx, `SELECT count(*) FROM collab_requests`).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}
			requests = count()
			var got Request
			before := e.dump()
			err := e.beside(func() {
				// Past the lease of B->C and past a grant set to end.
				e.advance(2 * time.Second)
				if c.during != nil {
					c.during(e, ab.p)
				}
			}, func() (err error) {
				got, err = e.s.Ask(ctx, askInput(ab.p, ab.from))
				return err
			})
			if !c.refused(err) || got != (Request{}) {
				t.Fatalf("ask: %+v %v", got, err)
			}
			if n := count(); n != requests {
				t.Fatalf("a refused ask stored a request: %d, had %d", n, requests)
			}
			if c.definitive {
				e.wantLost(stale.ID)
			} else if got := e.dump(); got != before {
				t.Fatalf("a failed ask changed something:\n%s\n%s", before, got)
			}
		})
	}
}

// What an ask stores and reports is of the instant it decided at.
func TestPGAskStoresTheTimeItDecidedAt(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	var got Request
	var want time.Time
	if err := e.beside(func() {
		e.advance(time.Second)
		want = e.clock()
	}, func() (err error) {
		got, err = e.s.Ask(ctx, askInput(p, b))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	row := e.row(got.ID)
	if !got.CreatedAt.Equal(want) || !row.createdAt.Equal(want) ||
		!got.Deadline.Equal(want.Add(DefaultRequestDeadline)) || !row.deadline.Equal(got.Deadline) {
		t.Fatalf("created %v/%v deadline %v/%v, decided at %v", got.CreatedAt, row.createdAt, got.Deadline, row.deadline, want)
	}
}

// A running step reads R, not only its lease, after the admission it waited
// for.
func TestPGRunningStepRunsRAfterAdmission(t *testing.T) {
	e := newInbox(t)
	ctx := context.Background()
	p, b := e.pair()
	running := e.start(e.claim(e.ask(p, b)))
	e.exec(`UPDATE collab_grants SET expires_at = $3 WHERE project_id = $1 AND grantee_principal = $2 AND operation = $4`,
		p.ID, b, e.clock().Add(time.Second), OperationAsk)
	err := e.beside(func() { e.advance(2 * time.Second) }, func() error {
		_, err := e.s.StartRequest(ctx, running.ID, p.OwnerPrincipal, running.ClaimFence)
		return err
	})
	wantErr(t, err, ErrAuthorityLost)
	e.wantLost(running.ID)
}
