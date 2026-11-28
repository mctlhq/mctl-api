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

package principals

import (
	"context"
	"testing"

	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/glovoconsent"
)

// A customer who signs up with Google is stored with no display anywhere. The
// facts must still give a label, or the link preview refuses that customer.
func TestIdentityFactsLabelAGoogleCustomerWithNoName(t *testing.T) {
	s := newStoreForTest(t)
	ctx := context.Background()
	id := auth.CustomerProof{Provider: auth.ProviderGoogle, GoogleSub: "109876543210987654321"}.Identity()
	p, err := s.Provision(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	f, err := s.IdentityFacts(ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	got, err := glovoconsent.MaskIdentity(f)
	if want := "google:***" + p.ID[len(p.ID)-4:]; err != nil || got != want {
		t.Fatalf("label = %q, %v; want %q", got, err, want)
	}
}
