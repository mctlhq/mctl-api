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

package registerlimit

import (
	"context"
	"os"
	"testing"
)

func TestPostgresAllowSharesTheDailyCap(t *testing.T) {
	connStr := os.Getenv("TEST_DB_URL")
	if connStr == "" {
		connStr = os.Getenv("TEST_DATABASE_URL")
	}
	if connStr == "" {
		t.Skip("TEST_DB_URL or TEST_DATABASE_URL not set; skipping Postgres tests")
	}
	s, err := NewPostgresStore(context.Background(), connStr)
	if err != nil {
		t.Fatal(err)
	}
	wipe := func() { _, _ = s.pool.Exec(context.Background(), "DELETE FROM oauth_register_daily") }
	wipe()
	t.Cleanup(func() {
		wipe()
		s.Close()
	})

	other, err := NewPostgresStore(context.Background(), connStr)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()

	for i := 0; i < 3; i++ {
		ok, err := s.Allow(context.Background(), "192.0.2.10", 3)
		if err != nil || !ok {
			t.Fatalf("request %d: ok=%v err=%v", i+1, ok, err)
		}
	}
	ok, err := other.Allow(context.Background(), "192.0.2.10", 3)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("second replica accepted a request past the shared daily cap")
	}
	ok, err = other.Allow(context.Background(), "192.0.2.11", 3)
	if err != nil || !ok {
		t.Fatalf("a different IP should have its own budget: ok=%v err=%v", ok, err)
	}
}
