// Copyright 2025 MCTL Authors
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

package streamline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/mctlhq/mctl-api/internal/principals"
)

type directory struct {
	tenure    string
	principal principals.Principal
	ids       []principals.ExternalIdentity
	roles     [][]string
	sync      time.Time
	rev       int
	change    bool
	refreshed bool
}

func (d *directory) ActiveHumanIdentities(_ context.Context, pid, provider, iss string) ([]principals.ExternalIdentity, error) {
	if d.principal.ID != pid || d.principal.Status != "active" || d.principal.Kind != "human" || provider != "zitadel" || iss != issuer {
		return nil, nil
	}
	return d.ids, nil
}
func (d *directory) LoadedMemberRolesForPrincipal(tenant, pid string) ([][]string, error) {
	if tenant != "labs" || pid != d.principal.ID {
		return nil, ErrDenied
	}
	return d.roles, nil
}
func (d *directory) OwnerRevision() (string, time.Time, error) {
	d.rev++
	if d.change && d.rev > 1 {
		return "new", d.sync, nil
	}
	if d.refreshed && d.rev > 1 {
		return "old", d.sync.Add(time.Second), nil
	}
	return "old", d.sync, nil
}

func (d *directory) OwnerSince(context.Context, string, string, string) (string, error) {
	return d.tenure, nil
}
func fixture() (Gate, *directory, Enrollment) {
	now := time.Unix(2000000000, 0)
	const pid = "prn_00000000000000000000000001"
	d := &directory{tenure: "initial", principal: principals.Principal{ID: pid, Kind: "human", Status: "active"},
		ids:   []principals.ExternalIdentity{{ID: "identity1", AuthorityGeneration: "first", PrincipalID: pid, Issuer: issuer, Provider: "zitadel", VerifiedAt: now.Add(-time.Hour), Subject: "private-subject"}},
		roles: [][]string{{"owner"}}, sync: now.Add(-time.Minute)}
	e := Enrollment{Principal: pid, Tenant: "labs", Installation: "home", Generation: "policy1", ClientID: "pilot", Binding: fingerprint(issuer + "\npilot\nprivate-subject"), Permission: "bridge:full", CanConnect: true, InstallationActive: true, Until: now.Add(time.Hour),
		Devices: map[string]Device{chatGPT: {Key: [32]byte{1}, Generation: "g1"}, claude: {Key: [32]byte{2}, Generation: "g2"}}}
	return Gate{Directory: d, Memberships: d, now: func() time.Time { return now }}, d, e
}

func TestDecision(t *testing.T) {
	g, d, e := fixture()
	out, err := g.Decide(t.Context(), e)
	if err != nil || out.ValidUntil != g.clock().Unix()+30 || out.Owner != e.Binding || len(out.Devices) != 2 || !out.Records.Memberships[0].CanConnect {
		t.Fatal("projection", err)
	}
	raw, err := json.Marshal(out)
	if err != nil || bytes.Contains(raw, []byte("private-subject")) {
		t.Fatal("identity leak")
	}
	delete(e.Devices, claude)
	single, err := g.Decide(t.Context(), e)
	if err != nil || len(out.Devices) != 2 || len(single.Devices) != 1 || single.Epoch != out.Epoch {
		t.Fatal("independent device")
	}
	e.Generation = "restored"
	restored, err := g.Decide(t.Context(), e)
	if err != nil || restored.Epoch == out.Epoch {
		t.Fatal("permission epoch")
	}
	d.ids[0].ID = "relinked"
	changed, err := g.Decide(t.Context(), e)
	if err != nil || changed.Epoch == restored.Epoch {
		t.Fatal("identity epoch")
	}
}

func TestDeny(t *testing.T) {
	for name, mutate := range map[string]func(*directory, *Enrollment){
		"wrong tenant":          func(_ *directory, e *Enrollment) { e.Tenant = "other" },
		"inactive installation": func(_ *directory, e *Enrollment) { e.InstallationActive = false },
		"missing installation":  func(_ *directory, e *Enrollment) { e.Installation = "" },
		"role alone":            func(_ *directory, e *Enrollment) { e.CanConnect = false },
		"no owner":              func(d *directory, _ *Enrollment) { d.roles = [][]string{{"member"}} },
		"ambiguous":             func(d *directory, _ *Enrollment) { d.roles = append(d.roles, d.roles[0]) },
		"stale":                 func(d *directory, _ *Enrollment) { d.sync = d.sync.Add(-time.Minute) },
		"concurrent refresh":    func(d *directory, _ *Enrollment) { d.refreshed = true },
		"revision":              func(d *directory, _ *Enrollment) { d.change = true },
		"unlinked":              func(d *directory, _ *Enrollment) { d.ids[0].RevokedAt = &d.sync },
		"duplicate":             func(d *directory, _ *Enrollment) { d.ids = append(d.ids, d.ids[0]) },
		"subject":               func(d *directory, _ *Enrollment) { d.ids[0].Subject = "other" },
		"disabled":              func(d *directory, _ *Enrollment) { d.principal.Status = "disabled" },
		"service":               func(d *directory, _ *Enrollment) { d.principal.Kind = "service" },
		"expired":               func(d *directory, e *Enrollment) { e.Until = d.sync },
		"shared key":            func(_ *directory, e *Enrollment) { e.Devices[claude] = e.Devices[chatGPT] },
		"missing generation":    func(_ *directory, e *Enrollment) { e.Generation = "" },
	} {
		t.Run(name, func(t *testing.T) {
			g, d, e := fixture()
			mutate(d, &e)
			result, err := g.Decide(t.Context(), e)
			if !errors.Is(err, ErrDenied) || result.ValidUntil != 0 || len(result.Devices) != 0 {
				t.Fatal("unexpected approval")
			}
		})
	}
}

func TestTenure(t *testing.T) {
	g, d, e := fixture()
	before, err := g.Decide(t.Context(), e)
	if err != nil {
		t.Fatal(err)
	}
	d.ids[0].VerifiedAt = d.sync
	again, err := g.Decide(t.Context(), e)
	if err != nil || again.Epoch != before.Epoch {
		t.Fatal("ordinary verification broke grant")
	}
	d.ids[0].AuthorityGeneration = "reactivated"
	active, err := g.Decide(t.Context(), e)
	if err != nil || active.Epoch == before.Epoch {
		t.Fatal("old principal rights restored")
	}
	before = active
	d.tenure = "restored"
	after, err := g.Decide(t.Context(), e)
	if err != nil || after.Epoch == before.Epoch {
		t.Fatal("stale rights restored")
	}
	d.tenure = ""
	if _, err = g.Decide(t.Context(), e); !errors.Is(err, errUnavailable) {
		t.Fatal("missing tenure accepted")
	}
}
