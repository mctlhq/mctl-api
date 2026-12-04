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
	"fmt"
	"testing"
	"time"
)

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
