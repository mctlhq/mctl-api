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
	"regexp"
	"testing"
	"time"
)

// A call asks the snapshot gate ahead of the admission lock about a time
// admissionWindow away. If it could wait for the lock that long, a wait the
// fence still allows would end past the window and be refused as busy.
func TestAdmissionWindowExceedsTheFenceLockTimeout(t *testing.T) {
	m := regexp.MustCompile(`^SET LOCAL lock_timeout = '([0-9]+ms)'$`).FindStringSubmatch(fenceLockTimeoutSQL)
	if m == nil {
		t.Fatalf("the fence lock timeout cannot be read from %q", fenceLockTimeoutSQL)
	}
	timeout, err := time.ParseDuration(m[1])
	if err != nil || timeout <= 0 {
		t.Fatalf("fence lock timeout %q: %v", m[1], err)
	}
	if admissionWindow <= timeout {
		t.Fatalf("admission window %v does not exceed the fence lock timeout %v", admissionWindow, timeout)
	}
}
