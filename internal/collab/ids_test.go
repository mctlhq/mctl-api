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
	"strings"
	"testing"
	"time"
)

func TestIDFormatAndRegexes(t *testing.T) {
	now := time.Now()
	for prefix, re := range map[string]interface{ MatchString(string) bool }{
		projectPrefix: projectRe, invitationPrefix: invRe, grantPrefix: grantRe, "prn_": prnRe,
	} {
		id, err := newID(prefix, now)
		if err != nil {
			t.Fatal(err)
		}
		if len(id) != len(prefix)+26 || !strings.HasPrefix(id, prefix) || !re.MatchString(id) {
			t.Fatalf("bad id %q for %s", id, prefix)
		}
	}
	if projectRe.MatchString("cinv_" + strings.Repeat("0", 26)) {
		t.Fatal("project regex accepted an invitation id")
	}
	if prnRe.MatchString("prn_" + strings.Repeat("I", 26)) {
		t.Fatal("regex accepted a character outside Crockford")
	}
}

func TestULIDOrdering(t *testing.T) {
	base := time.Now()
	a, _ := newULID(base)
	b, _ := newULID(base.Add(5 * time.Millisecond))
	if !(a < b) {
		t.Fatalf("ULIDs not ordered by time: %s %s", a, b)
	}
}

func TestIsAllowedOperation(t *testing.T) {
	if !IsAllowedOperation("agent.context.query") || IsAllowedOperation("agent.context.write") || IsAllowedOperation("") {
		t.Fatal("allowlist wrong")
	}
}

func TestEffectiveLazyExpiry(t *testing.T) {
	now := time.Now()
	if effective(StatePendingOwner, now, now, StatePendingOwner) != StateExpired {
		t.Fatal("expired pending not derived")
	}
	if effective(StateAccepted, now.Add(-time.Hour), now, StatePendingOwner) != StateAccepted {
		t.Fatal("terminal state must not become expired")
	}
	if effective(StatePendingOwner, now.Add(time.Hour), now, StatePendingOwner) != StatePendingOwner {
		t.Fatal("unexpired changed")
	}
}

// Access refuses before touching the database for these inputs, so a Store
// without a pool is enough.
func TestAccessPreDatabaseDenials(t *testing.T) {
	s := &Store{}
	prn, _ := newID("prn_", time.Now())
	pid, _ := newID(projectPrefix, time.Now())
	cases := []struct {
		name, project, caller, op string
		want                      Reason
	}{
		{"operation", pid, prn, "agent.context.write", ReasonOperationNotAllowed},
		{"bad project id", "nope", prn, OperationQuery, ReasonProjectNotFound},
		{"bad principal", pid, "nope", OperationQuery, ReasonProjectNotFound},
	}
	for _, c := range cases {
		d, err := s.Access(context.Background(), c.project, c.caller, c.op, time.Now())
		if err != nil || d.Allowed || d.Reason != c.want || d.AuthorityRevision != 0 {
			t.Errorf("%s: got %+v err=%v", c.name, d, err)
		}
	}
}
