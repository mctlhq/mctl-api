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
	"net/http"
	"slices"
	"testing"
)

// The inbox route table is the frozen surface of contract C12, and the hints
// of each tool agree with the class of its route.
func TestCollabInboxRouteTable(t *testing.T) {
	want := []collabRoute{
		{"mctl_ask_collab_question", http.MethodPost, "/api/v1/collab/projects/{id}/requests", "request"},
		{"mctl_get_collab_request", http.MethodGet, "/api/v1/collab/requests/{id}", "read"},
		{"mctl_list_collab_inbox", http.MethodGet, "/api/v1/collab/inbox", "request"},
		{"mctl_claim_collab_request", http.MethodPost, "/api/v1/collab/requests/{id}/claim", "request"},
		{"mctl_start_collab_request", http.MethodPost, "/api/v1/collab/requests/{id}/start", "request"},
		{"mctl_stage_collab_reply", http.MethodPost, "/api/v1/collab/requests/{id}/reply", "request"},
		{"mctl_refuse_collab_request", http.MethodPost, "/api/v1/collab/requests/{id}/refuse", "deescalate"},
		{"mctl_cancel_collab_request", http.MethodDelete, "/api/v1/collab/requests/{id}", "deescalate"},
	}
	if !slices.Equal(collabInboxRoutes, want) {
		t.Fatalf("inbox routes = %+v, want %+v", collabInboxRoutes, want)
	}
	tools := NewServer("", "").collabInboxTools()
	if len(tools) != len(want) {
		t.Fatalf("%d inbox tools for %d routes", len(tools), len(want))
	}
	for i, tool := range tools {
		a := tool.Tool.Annotations
		if tool.Tool.Name != want[i].tool || a.ReadOnlyHint == nil || a.DestructiveHint == nil {
			t.Fatalf("tool %d = %s %+v, want %s", i, tool.Tool.Name, a, want[i].tool)
		}
		if *a.ReadOnlyHint != (want[i].class == collabClassRead) || *a.DestructiveHint != (want[i].class == collabClassDeescalate) {
			t.Errorf("%s: readOnly=%v destructive=%v disagree with class %s", tool.Tool.Name, *a.ReadOnlyHint, *a.DestructiveHint, want[i].class)
		}
	}
}
