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

package glovoconsent

import (
	"context"
	"testing"
	"time"
)

// Version must equal mctl-glovo's linkflow.ConsentVersion, as a literal:
// comparing the constant with itself would never notice a drift.
func TestVersionMatchesMctlGlovo(t *testing.T) {
	if Version != "c2-link-v3" {
		t.Fatalf("Version = %q, want the text version mctl-glovo shows (c2-link-v3)", Version)
	}
}

// A consent recorded to an earlier text is not a consent to the current
// text: it grants nothing and starts no personal grant. Re-consent is
// required.
func TestPreviousTextConsentIsNotCurrent(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	for _, version := range []string{"c2-link-v1", "c2-link-v2"} {
		old := Record{ID: "gcn_1", PrincipalID: pidA, Version: version, RecordedAt: now}
		g := ConsentGrants{Store: rowStore{rec: old}}
		if ok, err := g.HasGrant(ctx, pidA, GrantC2); ok || err != nil {
			t.Fatalf("%s consent HasGrant = %v %v, want no grant", version, ok, err)
		}
		if ok, err := g.HeldSince(ctx, pidA, now.Add(time.Hour)); ok || err != nil {
			t.Fatalf("%s consent HeldSince = %v %v, want false", version, ok, err)
		}
	}
	cur := Record{ID: "gcn_1", PrincipalID: pidA, Version: Version, RecordedAt: now}
	if ok, err := (ConsentGrants{Store: rowStore{rec: cur}}).HasGrant(ctx, pidA, GrantC2); !ok || err != nil {
		t.Fatalf("current consent HasGrant = %v %v, want the grant", ok, err)
	}
}
