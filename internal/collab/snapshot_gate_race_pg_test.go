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
	"testing"
)

// Publishing a new version and unsharing, on another replica, against claim,
// approval and release, in both orders. Each order is forced by holding the first of the two at its
// commit until the other waits for the project row. Whichever goes first, the
// request is lost and holds no content once the publication has ended, and the
// ending did that itself, before anything asked again.
func TestPGSnapshotEndingVersusRequest(t *testing.T) {
	ctx := context.Background()
	type call struct {
		prepare func(e *gateEnv, p Project, sender string) (id string, run func() error)
		// after is what the call answers once the request is lost: a step finds
		// it closed, a read answers the lost record.
		after error
	}
	awaiting := func(e *gateEnv, p Project, sender string) (Request, string) {
		r := e.in.start(e.in.claim(e.in.ask(p, sender)))
		staged, err := e.s.StageReply(ctx, gateReply(p, r))
		if err != nil {
			e.t.Fatalf("StageReply: %v", err)
		}
		return r, staged.ReplyDigest
	}
	calls := map[string]call{
		"claim": {after: ErrRequestClosed, prepare: func(e *gateEnv, p Project, sender string) (string, func() error) {
			r := e.in.ask(p, sender)
			in := ClaimInput{RequestID: r.ID, Recipient: r.RecipientPrincipal, IdempotencyKey: key()}
			return r.ID, func() error {
				got, err := e.s.Claim(ctx, in)
				if err == nil && (got.State != RequestStateClaimed || got.Question == "") {
					return errors.New("a claim released no question")
				}
				return err
			}
		}},
		"approve": {after: ErrRequestClosed, prepare: func(e *gateEnv, p Project, sender string) (string, func() error) {
			r, digest := awaiting(e, p, sender)
			return r.ID, func() error {
				_, err := e.s.ApproveReply(ctx, r.ID, r.RecipientPrincipal, digest)
				return err
			}
		}},
		"release": {after: ErrAuthorityLost, prepare: func(e *gateEnv, p Project, sender string) (string, func() error) {
			r, digest := awaiting(e, p, sender)
			if _, err := e.s.ApproveReply(ctx, r.ID, r.RecipientPrincipal, digest); err != nil {
				e.t.Fatalf("ApproveReply: %v", err)
			}
			return r.ID, func() error {
				got, err := e.s.RequestStatus(ctx, r.ID, sender)
				switch {
				case err != nil:
					return err
				case got.State == RequestStateAuthorityLost:
					if got.Reply != nil || got.Question != "" || got.ReplyDigest != "" {
						return errors.New("a lost request released content")
					}
					return ErrAuthorityLost
				case got.Reply == nil:
					return errors.New("a completed request released no reply")
				}
				return nil
			}
		}},
	}
	endings := map[string]func(s *Store, p Project, next Snapshot) error{
		"publish": func(s *Store, _ Project, next Snapshot) error {
			_, err := tryPublish(s, next)
			return err
		},
		"unshare": func(s *Store, p Project, _ Snapshot) error {
			_, err := s.UnshareProject(ctx, p.ID, p.OwnerPrincipal)
			return err
		},
	}
	for name, c := range calls {
		for ending, end := range endings {
			setup := func(t *testing.T) (e *gateEnv, other *Store, id string, run, finish func() error) {
				t.Helper()
				e = newGateEnv(t)
				p, sender, _ := e.shared()
				id, run = c.prepare(e, p, sender)
				next := e.stage(p, sender)
				other = e.replica()
				return e, other, id, run, func() error { return end(other, p, next) }
			}
			// race holds first at its commit, starts second, and lets first go
			// once second waits for the row.
			race := func(t *testing.T, e *gateEnv, holder *Store, first, second func() error) (error, error) {
				t.Helper()
				entered, release := holdAt(t, holder, fencePointBeforeCommit)
				one, two := make(chan error, 1), make(chan error, 1)
				go func() { one <- first() }()
				await(t, entered, one)
				go func() { two <- second() }()
				e.waitForLockWaiter()
				select {
				case err := <-two:
					t.Fatalf("the second call finished while the first held the row: %v", err)
				default:
				}
				release()
				return recv(t, one), recv(t, two)
			}
			t.Run(name+" before "+ending, func(t *testing.T) {
				e, _, id, run, finish := setup(t)
				ran, ended := race(t, e, e.s, run, finish)
				if ran != nil || ended != nil {
					t.Fatalf("%s: %v, %s: %v", name, ran, ending, ended)
				}
				e.in.wantLost(id)
				wantErr(t, run(), c.after)
				e.in.wantLost(id)
			})
			t.Run(ending+" before "+name, func(t *testing.T) {
				e, other, id, run, finish := setup(t)
				ended, ran := race(t, e, other, finish, run)
				if ended != nil {
					t.Fatalf("%s: %v", ending, ended)
				}
				wantErr(t, ran, c.after)
				e.in.wantLost(id)
			})
		}
	}
}
