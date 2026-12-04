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
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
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

// raceAsks runs two asks on two replicas: the first is held just before its
// commit until the second either waits for an advisory lock or has finished.
func (e *inboxEnv) raceAsks(other *Store, firstIn, secondIn AskInput) (first, second Request, firstErr, secondErr error) {
	e.t.Helper()
	ctx := context.Background()
	atCommit, proceed := make(chan struct{}), make(chan struct{})
	var once sync.Once
	e.s.fenceHook = func(point string) {
		if point == fencePointBeforeCommit {
			once.Do(func() { close(atCommit); <-proceed })
		}
	}
	defer func() { e.s.fenceHook = nil }()
	firstDone, secondDone := make(chan error, 1), make(chan error, 1)
	go func() {
		var err error
		first, err = e.s.Ask(ctx, firstIn)
		firstDone <- err
	}()
	select {
	case <-atCommit:
	case err := <-firstDone:
		e.t.Fatalf("first ask did not reach its commit: %v", err)
	}
	go func() {
		var err error
		second, err = other.Ask(ctx, secondIn)
		secondDone <- err
	}()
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
	return first, second, firstErr, secondErr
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

// The admission lock is taken after the project row, its wait is bounded like
// any lock of a bounded fence, and nothing but an ask admission needs it.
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
