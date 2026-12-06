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
	"testing"
	"time"
)

func TestPGGetInvitationForAndGrantFor(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.project(e.owner)
	b, stranger := e.prn(), e.prn()
	exp := e.clock().Add(time.Hour)

	inv, err := e.s.RequestInvitation(ctx, p.ID, e.owner, b, exp, key())
	if err != nil {
		t.Fatal(err)
	}
	for _, signer := range []string{e.owner, b} {
		d, err := e.s.GetInvitationFor(ctx, inv.ID, signer)
		if err != nil || d.Project.Title != p.Title || d.Project.OwnerTenant != p.OwnerTenant || d.Project.Archived {
			t.Fatalf("read as %s: %+v %v", signer, d, err)
		}
	}
	_, err = e.s.GetInvitationFor(ctx, inv.ID, stranger)
	wantErr(t, err, ErrWrongSigner)
	_, err = e.s.GetInvitationFor(ctx, "cinv_00000000000000000000000000", b)
	wantErr(t, err, ErrNotFound)
	_, err = e.s.GetInvitationFor(ctx, "bad", b)
	wantErr(t, err, ErrNotFound)

	member := e.member(p)
	g := e.grant(p, member)
	d, err := e.s.GetGrantFor(ctx, g.ID, e.owner)
	if err != nil || d.Project.ID != p.ID {
		t.Fatalf("grant read: %+v %v", d, err)
	}
	for _, signer := range []string{member, stranger} {
		_, err = e.s.GetGrantFor(ctx, g.ID, signer)
		wantErr(t, err, ErrWrongSigner)
	}
	_, err = e.s.GetGrantFor(ctx, "cgr_00000000000000000000000000", e.owner)
	wantErr(t, err, ErrNotFound)

	if _, err := e.s.ArchiveProject(ctx, p.ID, e.owner); err != nil {
		t.Fatal(err)
	}
	if d, err := e.s.GetInvitationFor(ctx, inv.ID, b); err != nil || !d.Project.Archived {
		t.Fatalf("archived as data: %+v %v", d, err)
	}
	_, err = e.s.GetInvitationFor(ctx, inv.ID, stranger)
	wantErr(t, err, ErrWrongSigner)
	_, err = e.s.GetGrantFor(ctx, g.ID, member)
	wantErr(t, err, ErrWrongSigner)
}
