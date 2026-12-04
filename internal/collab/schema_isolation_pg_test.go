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

// An inbox schema step that hangs on its table leaves the rest of the schema
// applied and the store usable within the budget of the boot.
func TestPGHangingInboxSchemaStepLeavesTheStore(t *testing.T) {
	base := newEnv(t)
	name, params := base.freshSchema()
	e := &testEnv{t: t, roles: &fakeRoles{roles: [][]string{{"owner"}}}, owner: base.prn()}
	e.now.Store(base.now.Load())
	first := e.store(params, WithInbox())
	if err := first.InboxSchemaError(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tx, err := first.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if _, err := tx.Exec(ctx, `LOCK TABLE collab_requests IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	budget, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	s, err := NewStore(budget, testConn(t, params), WithSnapshots(), WithInbox())
	if err != nil {
		t.Fatalf("the store of %s: %v", name, err)
	}
	defer s.Close()
	if s.InboxSchemaError() == nil || budget.Err() != nil {
		t.Fatalf("inbox schema error %v, budget %v", s.InboxSchemaError(), budget.Err())
	}
}
