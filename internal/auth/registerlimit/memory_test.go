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
	"testing"
	"time"
)

func TestMemoryDropsKeysFromEarlierDays(t *testing.T) {
	m := NewMemory()
	m.counts["192.0.2.1\x00"+time.Now().UTC().Add(-48*time.Hour).Format("2006-01-02")] = 9
	ok, err := m.Allow(context.Background(), "192.0.2.2", 1)
	if err != nil || !ok {
		t.Fatalf("Allow: ok=%v err=%v", ok, err)
	}
	if len(m.counts) != 1 {
		t.Fatalf("counts = %v, want only today's key", m.counts)
	}
}
