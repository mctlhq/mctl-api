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

package mcp

import (
	"slices"
	"testing"
)

// The snapshot rows of the frozen surface (contract C12): six routes, none of
// which publishes, and their classes.
func TestCollabSnapshotRouteTable(t *testing.T) {
	const p = "/api/v1/collab/projects/{id}"
	want := []collabRoute{
		{"mctl_stage_collab_snapshot", "POST", p + "/snapshots", "request"},
		{"mctl_list_collab_snapshots", "GET", "/api/v1/collab/snapshots", "read"},
		{"mctl_get_collab_snapshot", "GET", p + "/snapshot", "read"},
		{"mctl_search_collab_snapshot", "POST", p + "/snapshot/search", "read"},
		{"mctl_read_collab_source", "GET", p + "/snapshots/{snapshot_id}/sources/{source_id}", "read"},
		{"mctl_unshare_collab_snapshot", "DELETE", p + "/snapshot", "deescalate"},
	}
	if !slices.Equal(collabSnapshotRoutes, want) {
		t.Fatalf("snapshot routes = %+v", collabSnapshotRoutes)
	}
}
