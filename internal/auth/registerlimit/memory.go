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
	"strings"
	"sync"
	"time"
)

// Memory is an in-process Store for tests. Two routers that share one
// Memory stand in for two replicas over one database.
type Memory struct {
	mu     sync.Mutex
	counts map[string]int
	// Err, when non-nil, is returned by Allow.
	Err error
}

// NewMemory returns an empty Memory store.
func NewMemory() *Memory {
	return &Memory{counts: map[string]int{}}
}

// Allow implements Store.
func (m *Memory) Allow(_ context.Context, ip string, limit int) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Err != nil {
		return false, m.Err
	}
	if limit <= 0 {
		return true, nil
	}
	day := time.Now().UTC().Format("2006-01-02")
	suffix := "\x00" + day
	for key := range m.counts {
		if !strings.HasSuffix(key, suffix) {
			delete(m.counts, key)
		}
	}
	key := ip + suffix
	m.counts[key]++
	return m.counts[key] <= limit, nil
}
