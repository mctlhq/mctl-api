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

// Package streamline projects an explicitly enrolled home into a short-lived
// authorization decision. It does not provision identities or grant roles.
package streamline

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/mctlhq/mctl-api/internal/gitops"
	"github.com/mctlhq/mctl-api/internal/principals"
)

const (
	issuer  = "https://auth.mctl.ai"
	chatGPT = "https://chatgpt.com/oauth/client.json"
	claude  = "https://claude.ai/oauth/mcp-oauth-client-metadata"
)

var errUnavailable = errors.New("authority unavailable")
var ErrDenied = errors.New("streamline authorization unavailable")

type Device struct {
	Key        [32]byte
	Generation string
}

// Enrollment comes only from protected operator policy. Generation must
// change on removal and restoration of a right, even for the same owner.
// No field is read from an MCP request or the browser.
type Enrollment struct {
	Principal, Tenant, Installation, Generation string
	ClientID, Binding, Permission               string
	CanConnect, InstallationActive              bool
	Until                                       time.Time
	Devices                                     map[string]Device
}

type identity struct{ Issuer, Subject string }
type principal struct {
	Identity identity
	ID       string
}
type membership struct {
	Principal, Tenant  string
	Active, CanConnect bool
}
type installation struct {
	Tenant, ID string
	Active     bool
}
type records struct {
	Principals    []principal
	Memberships   []membership
	Installations []installation
}

// Decision matches the private pilot decision format. No raw provider
// subjects, login names, private keys or bearer credentials leave the API.
type Decision struct {
	Owner, Tenant, Installation, Epoch, Permission string
	ValidUntil                                     int64
	Records                                        records
	Devices                                        map[string]Device
}

type Directory interface {
	ActiveHumanIdentities(context.Context, string, string, string) ([]principals.ExternalIdentity, error)
}
type Memberships interface {
	OwnerSince(context.Context, string, string, string) (string, error)
	LastSync() time.Time
	Revision() (string, error)
	MemberRolesForPrincipal(string, string) ([][]string, error)
}

var _ Directory = (*principals.AuthorityDirectory)(nil)
var _ Memberships = (*gitops.Reader)(nil)

type Gate struct {
	Directory   Directory
	Memberships Memberships
	now         func() time.Time
}

func (g Gate) clock() time.Time {
	if g.now != nil {
		return g.now()
	}
	return time.Now()
}
func fingerprint(s string) string {
	h := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func (g Gate) Decide(ctx context.Context, e Enrollment) (Decision, error) {
	start := g.clock()
	if g.Directory == nil || g.Memberships == nil || ctx.Err() != nil || !e.InstallationActive || !e.CanConnect || e.Tenant != "labs" || !gitops.ValidPrincipalID(e.Principal) ||
		e.Generation == "" || e.Installation == "" || e.Binding == "" || e.ClientID == "" || (e.Permission != "bridge:read" && e.Permission != "bridge:full") ||
		!start.Before(e.Until) || e.Until.After(start.Add(365*24*time.Hour)) || len(e.Devices) == 0 || len(e.Devices) > 2 {
		return Decision{}, ErrDenied
	}
	devices := make(map[string]Device, len(e.Devices))
	for name, d := range e.Devices {
		if (name != chatGPT && name != claude) || d.Generation == "" || d.Key == ([32]byte{}) {
			return Decision{}, ErrDenied
		}
		devices[name] = d
	}
	if devices[chatGPT].Key == devices[claude].Key {
		return Decision{}, ErrDenied
	}
	rev, err := g.Memberships.Revision()
	if err != nil || rev == "" {
		return Decision{}, errors.Join(ErrDenied, errUnavailable)
	}
	synced := g.Memberships.LastSync()
	if synced.IsZero() || synced.After(start) {
		return Decision{}, errors.Join(ErrDenied, errUnavailable)
	}
	// Never issue a fresh deadline from a stale membership read.
	deadline := min(start.Add(50*time.Second).Unix(), synced.Add(90*time.Second).Unix(), e.Until.Unix())
	if deadline <= start.Unix() {
		return Decision{}, errors.Join(ErrDenied, errUnavailable)
	}
	roles, err := g.Memberships.MemberRolesForPrincipal(e.Tenant, e.Principal)
	if err != nil {
		return Decision{}, errors.Join(ErrDenied, errUnavailable)
	}
	if len(roles) != 1 || len(roles[0]) != 1 || roles[0][0] != "owner" {
		return Decision{}, ErrDenied
	}
	tenure, err := g.Memberships.OwnerSince(ctx, rev, e.Tenant, e.Principal)
	if err != nil || tenure == "" {
		return Decision{}, errors.Join(ErrDenied, errUnavailable)
	}
	ids, err := g.Directory.ActiveHumanIdentities(ctx, e.Principal, "zitadel", issuer)
	if err != nil {
		return Decision{}, errors.Join(ErrDenied, errUnavailable)
	}
	if len(ids) != 1 {
		return Decision{}, ErrDenied
	}
	id := &ids[0]
	if id.RevokedAt != nil || id.Provider != "zitadel" || id.Issuer != issuer ||
		id.AuthorityGeneration == "" || id.ID == "" || id.Subject == "" || id.PrincipalID != e.Principal || id.VerifiedAt.IsZero() || id.VerifiedAt.After(start) ||
		fingerprint(issuer+"\n"+e.ClientID+"\n"+id.Subject) != e.Binding {
		return Decision{}, ErrDenied
	}
	link := id.ID
	endRev, err := g.Memberships.Revision()
	end := g.clock()
	if err != nil || endRev != rev || g.Memberships.LastSync().Before(synced) || ctx.Err() != nil || end.Before(start) || end.Unix() >= deadline {
		return Decision{}, errors.Join(ErrDenied, errUnavailable)
	}
	raw, err := json.Marshal([]string{e.Principal, e.Tenant, e.Installation, e.Generation, e.Permission, e.Binding, link, tenure, id.AuthorityGeneration})
	if err != nil {
		return Decision{}, ErrDenied
	}
	return Decision{Owner: e.Binding, Tenant: e.Tenant, Installation: e.Installation, Epoch: fingerprint(string(raw)), Permission: e.Permission, ValidUntil: deadline, Devices: devices,
		Records: records{
			Principals:    []principal{{Identity: identity{Issuer: issuer, Subject: e.Binding}, ID: e.Principal}},
			Memberships:   []membership{{Principal: e.Principal, Tenant: e.Tenant, Active: true, CanConnect: true}},
			Installations: []installation{{Tenant: e.Tenant, ID: e.Installation, Active: true}},
		}}, nil
}
