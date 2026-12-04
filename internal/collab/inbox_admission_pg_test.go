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
	"strings"
	"sync"
	"testing"
	"time"
)

// running is a request that is being worked on, between principals and in a
// project of its own.
func (e *inboxEnv) running() Request {
	e.t.Helper()
	p, b := e.pair()
	return e.start(e.claim(e.ask(p, b)))
}

// stallEachGateCall runs call once for every gate call it makes about p, holds
// that one call and runs beside meanwhile. prepare gives a fresh call and its
// project.
func (e *inboxEnv) stallEachGateCall(prepare func() (p Project, call func() error), beside func()) {
	e.t.Helper()
	for n := 1; ; n++ {
		p, call := prepare()
		reached, release := make(chan struct{}), make(chan struct{})
		var mu sync.Mutex
		seen := 0
		e.gate.onCall(func(projectID string) {
			if projectID != p.ID {
				return
			}
			mu.Lock()
			seen++
			nth := seen == n
			mu.Unlock()
			if nth {
				close(reached)
				<-release
			}
		})
		done := make(chan error, 1)
		go func() { done <- call() }()
		select {
		case <-reached:
		case err := <-done:
			e.gate.onCall(nil)
			if err != nil || n == 1 {
				e.t.Fatalf("a call that makes %d gate calls: %v", n-1, err)
			}
			return
		}
		beside()
		close(release)
		if err := recv(e.t, done); err != nil {
			e.t.Errorf("the call held in gate call %d: %v", n, err)
		}
		e.gate.onCall(nil)
	}
}

// A snapshot lookup that stalls, in an ask of one project, holds up no renewal
// of a lease elsewhere: no gate call runs under the one admission lock.
func TestPGStalledGateInAnAskLetsLeasesBeRenewed(t *testing.T) {
	e := newInbox(t)
	other := e.running()
	e.stallEachGateCall(func() (Project, func() error) {
		p, b := e.pair()
		// An open request of the sender, which the quotas run R on.
		e.ask(p, b)
		return p, func() error {
			_, err := e.s.Ask(context.Background(), askInput(p, b))
			return err
		}
	}, func() {
		if _, err := e.s.StartRequest(context.Background(), other.ID, other.RecipientPrincipal, other.ClaimFence); err != nil {
			e.t.Errorf("renewal beside a stalled ask: %v", err)
		}
	})
}

// The same of a step on a running request, which shares that lock: a stall
// under it would hold up the next ask, and every renewal queued behind the ask.
func TestPGStalledGateInARunningStepHoldsUpNobody(t *testing.T) {
	for name, step := range runningSteps() {
		t.Run(name, func(t *testing.T) { stalledGateInARunningStep(t, step) })
	}
}

// runningSteps are the steps that keep a running request open.
func runningSteps() map[string]func(e *inboxEnv, r Request) error {
	return map[string]func(*inboxEnv, Request) error{
		"start": func(e *inboxEnv, r Request) error {
			_, err := e.s.StartRequest(context.Background(), r.ID, r.RecipientPrincipal, r.ClaimFence)
			return err
		},
		"stage reply": func(e *inboxEnv, r Request) error {
			_, err := e.s.StageReply(context.Background(), e.sentinelReply(r))
			return err
		},
	}
}

func stalledGateInARunningStep(t *testing.T, step func(e *inboxEnv, r Request) error) {
	t.Helper()
	e := newInbox(t)
	ctx := context.Background()
	other := e.running()
	e.stallEachGateCall(func() (Project, func() error) {
		p, b := e.pair()
		r := e.start(e.claim(e.ask(p, b)))
		return p, func() error { return step(e, r) }
	}, func() {
		p, b := e.pair()
		asked := make(chan error, 1)
		go func() {
			_, err := e.s.Ask(ctx, askInput(p, b))
			asked <- err
		}()
		var err error
		finished := false
		for deadline := time.Now().Add(5 * time.Second); !finished && e.advisoryWaiters() == 0 && time.Now().Before(deadline); {
			select {
			case err = <-asked:
				finished = true
			case <-time.After(10 * time.Millisecond):
			}
		}
		if _, err := e.s.StartRequest(ctx, other.ID, other.RecipientPrincipal, other.ClaimFence); err != nil {
			e.t.Errorf("renewal beside a stalled step: %v", err)
		}
		if !finished {
			err = recv(e.t, asked)
		}
		if err != nil {
			e.t.Errorf("ask beside a stalled step: %v", err)
		}
	})
}

// A role that is not in memory is loaded before the snapshot is asked: a
// snapshot read that takes the whole budget of the fence must not stand between
// the call and a role that is gone.
func TestPGRoleMissIsLoadedAheadOfAStalledSnapshot(t *testing.T) {
	ctx := context.Background()
	for _, name := range []string{"purge", "status", "claim"} {
		t.Run(name, func(t *testing.T) {
			e := newInbox(t)
			p, b := e.pair()
			r := e.ask(p, b)
			e.gate.check = func(ctx context.Context, _ string) error {
				<-ctx.Done()
				return fmt.Errorf("%w: %w", ErrSnapshotUnavailable, ctx.Err())
			}
			e.s = e.store(e.params, WithInbox(), WithSnapshotGate(e.gate), WithTimeout(time.Second))
			e.s.EnableAskOperation()
			// What the load brings into memory no longer names an owner.
			roles := &fileRoles{answer: [][]string{{"viewer"}}}
			e.s.roles = roles
			switch name {
			case "purge":
				if n, err := e.s.PurgeRequestContent(ctx); err != nil || n != 1 {
					t.Fatalf("purge: %d %v", n, err)
				}
			case "status":
				if got, err := e.s.RequestStatus(ctx, r.ID, b); err != nil || got.State != RequestStateAuthorityLost {
					t.Fatalf("status: %+v %v", got, err)
				}
			case "claim":
				_, err := e.s.Claim(ctx, ClaimInput{RequestID: r.ID, Recipient: p.OwnerPrincipal, IdempotencyKey: key()})
				wantErr(t, err, ErrAuthorityLost)
			}
			e.wantLost(r.ID)
		})
	}
}

// A role that the load did not bring into memory hides no loss of the snapshot,
// and with a snapshot that holds the request is left undecided.
func TestPGRoleStillMissingAfterTheLoadAsksTheSnapshot(t *testing.T) {
	ctx := context.Background()
	e := newInbox(t)
	p, b := e.pair()
	r := e.ask(p, b)
	roles := &fileRoles{}
	roles.broken.Store(true)
	e.s.roles = roles
	before := e.dump()
	_, err := e.s.RequestStatus(ctx, r.ID, b)
	wantErr(t, err, ErrOwnerRoleUnavailable)
	if got := e.dump(); got != before || roles.loads.Load() != 1 {
		t.Fatalf("undecided, %d loads:\n%s", roles.loads.Load(), got)
	}
	e.gate.publish(p.ID)
	if got, err := e.s.RequestStatus(ctx, r.ID, b); err != nil || got.State != RequestStateAuthorityLost || roles.loads.Load() != 2 {
		t.Fatalf("superseded beside a missing role, %d loads: %+v %v", roles.loads.Load(), got, err)
	}
	e.wantLost(r.ID)
}

// The snapshot is asked ahead of the admission lock about the end of the
// admission window. One that ends within it is not pinned, and the ask does not
// wait; one that outlasts it is, if the lock comes inside the window. Neither a
// snapshot about to end nor a late lock is reported as a snapshot that is gone.
func TestPGAskPinsOnlyASnapshotThatOutlastsAdmission(t *testing.T) {
	ctx := context.Background()
	e := newInbox(t)
	for _, c := range []struct {
		name       string
		ends, wait time.Duration
		want       error
	}{
		{"outlasts the window", admissionWindow + time.Microsecond, admissionWindow, nil},
		{"lock after the window", time.Hour, admissionWindow + time.Microsecond, ErrBusy},
	} {
		p, b := e.pair()
		e.gate.endAt(p.ID, e.clock().Add(c.ends))
		before := e.dump()
		var got Request
		err := e.beside(func() { e.advance(c.wait) }, func() (err error) {
			got, err = e.s.Ask(ctx, askInput(p, b))
			return err
		})
		if !errors.Is(err, c.want) || (err != nil) != (got == (Request{})) || (err != nil) != (e.dump() == before) {
			t.Errorf("%s: %+v %v", c.name, got, err)
		}
	}
	// About to end: busy at once, beside an admission nobody ends.
	p, b := e.pair()
	e.gate.endAt(p.ID, e.clock().Add(admissionWindow))
	tx, err := e.s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	if err := lockAskAdmission(ctx, tx); err != nil {
		t.Fatal(err)
	}
	var asked int
	e.gate.onCall(func(string) { asked++ })
	before := e.dump()
	_, err = e.s.Ask(ctx, askInput(p, b))
	if !errors.Is(err, ErrBusy) || errors.Is(err, ErrSnapshotNotFound) || !strings.Contains(err.Error(), "about to end") ||
		asked != 2 || e.dump() != before {
		t.Fatalf("about to end, %d gate calls: %v", asked, err)
	}
}

// A snapshot read ahead of the admission lock that fails is a failed read: the
// ask stores nothing and a running step changes nothing.
func TestPGFailedReadAheadOfAdmissionChangesNothing(t *testing.T) {
	ctx := context.Background()
	e := newInbox(t)
	boom := errors.New("read broke")
	p, b := e.pair()
	r := e.start(e.claim(e.ask(p, b)))
	q, c := e.pair()
	for name, call := range map[string]struct {
		projectID string
		last      int // the gate call that is the one ahead of the lock
		run       func() error
	}{
		"ask": {q.ID, 2, func() error { _, err := e.s.Ask(ctx, askInput(q, c)); return err }},
		"start": {p.ID, 2, func() error {
			_, err := e.s.StartRequest(ctx, r.ID, p.OwnerPrincipal, r.ClaimFence)
			return err
		}},
	} {
		seen := 0
		e.gate.onCall(func(string) {
			if seen++; seen == call.last {
				e.gate.failProject(call.projectID, boom)
			}
		})
		// The hook runs ahead of the read, so the failure is that call's.
		before := e.dump()
		e.advance(time.Second)
		if err := call.run(); !errors.Is(err, boom) || seen != call.last || e.dump() != before {
			t.Errorf("%s, %d gate calls: %v", name, seen, err)
		}
		e.gate.onCall(nil)
		e.gate.failProject(call.projectID, nil)
	}
}

// What of R time can change is decided again for a running step after the lock
// it waited for: a grant or the role gone by then voids the request, a role that
// has to be loaded is loaded, and a snapshot that ends or a lock that comes late
// leaves it as it is.
func TestPGRunningStepDecidesAgainAfterAdmission(t *testing.T) {
	type kit struct {
		e     *inboxEnv
		p     Project
		query Grant
	}
	for name, c := range map[string]struct {
		before func(k kit)
		during func(k kit)
		want   error
		lost   bool
	}{
		"query grant expired": {
			before: func(k kit) { k.e.expireAt(k.query, time.Second) },
			want:   ErrAuthorityLost, lost: true,
		},
		"owner role lost": {
			during: func(k kit) { k.e.roles.set([][]string{{"viewer"}}, nil) },
			want:   ErrAuthorityLost, lost: true,
		},
		"owner role unreadable": {
			during: func(k kit) { k.e.roles.set(nil, errors.New("read broke")) },
			want:   ErrOwnerRoleUnavailable,
		},
		"snapshot ends within the window": {
			before: func(k kit) { k.e.gate.endAt(k.p.ID, k.e.clock().Add(admissionWindow)) },
			want:   ErrBusy,
		},
		"lock after the window": {
			during: func(k kit) { k.e.advance(admissionWindow) },
			want:   ErrBusy,
		},
	} {
		for stepName, step := range runningSteps() {
			t.Run(name+" / "+stepName, func(t *testing.T) {
				e := newInbox(t)
				p := e.shared(e.prn())
				b := e.member(p)
				query, _ := e.allow(p, b)
				r := e.start(e.claim(e.ask(p, b)))
				k := kit{e, p, query}
				if c.before != nil {
					c.before(k)
				}
				before := e.dump()
				call := func() error { return step(e, r) }
				var err error
				if name == "snapshot ends within the window" {
					err = call()
				} else {
					err = e.beside(func() {
						e.advance(time.Second)
						if c.during != nil {
							c.during(k)
						}
					}, call)
				}
				wantErr(t, err, c.want)
				if c.lost {
					e.wantLost(r.ID)
				} else if got := e.dump(); got != before {
					t.Fatalf("an undecided step changed something:\n%s\n%s", before, got)
				}
			})
		}
	}
}

// A role that leaves memory while a call waits for the admission lock is loaded
// and the call decided again, for an ask and for a running step.
func TestPGRoleMissAfterAdmissionIsLoaded(t *testing.T) {
	ctx := context.Background()
	e := newInbox(t)
	p, b := e.pair()
	r := e.start(e.claim(e.ask(p, b)))
	roles := &fileRoles{}
	e.s.roles = roles
	for name, call := range map[string]func() error{
		"ask":   func() error { _, err := e.s.Ask(ctx, askInput(p, b)); return err },
		"start": func() error { _, err := e.s.StartRequest(ctx, r.ID, p.OwnerPrincipal, r.ClaimFence); return err },
	} {
		roles.loaded.Store(true)
		before := roles.loads.Load()
		if err := e.beside(func() { roles.loaded.Store(false) }, call); err != nil || roles.loads.Load() != before+1 {
			t.Errorf("%s: %v, %d loads", name, err, roles.loads.Load()-before)
		}
	}
}
