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

package api

import (
	"errors"
	"fmt"
	"testing"

	"github.com/mctlhq/mctl-api/internal/collab"
)

// The typed refusals carry a reason or a rule and map like their sentinels.
func TestCollabTypedErrorMapping(t *testing.T) {
	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{&collab.DeniedError{Reason: collab.ReasonNoGrant}, 403, "collab_access_denied"},
		{&collab.ContentError{Index: 1, Rule: "r", Kind: collab.ErrUnsafePath}, 422, "collab_unsafe_path"},
		{&collab.ContentError{Index: 1, Rule: "r", Kind: collab.ErrProhibitedContent}, 422, "collab_prohibited_content"},
	} {
		for _, err := range []error{c.err, fmt.Errorf("wrapped: %w", c.err)} {
			if st, code := collabErrorCode(err, collabResProject, ""); st != c.status || code != c.code {
				t.Errorf("%v = %d %s, want %d %s", err, st, code, c.status, c.code)
			}
		}
	}
	// A new refusal is never mistaken for a failed store.
	if st, code := collabErrorCode(errors.Join(collab.ErrBusy), collabResGrant, ""); st != 503 || code != "collab_busy" {
		t.Errorf("busy = %d %s", st, code)
	}
}
