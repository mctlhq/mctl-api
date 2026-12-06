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

package mcp_test

import (
	"slices"
	"testing"

	mctlmcp "github.com/mctlhq/mctl-api/internal/mcp"
)

// connectToolNamesWith composes the pinned Connect tool set of one choice of
// features from the base list and the per-feature lists.
func connectToolNamesWith(snapshots, inbox bool) []string {
	out := slices.Clone(collabToolNames)
	if snapshots {
		out = append(out, collabSnapshotToolNames...)
	}
	if inbox {
		out = append(out, collabInboxToolNames...)
	}
	return out
}

func TestConnectRegistryToolSetByFeature(t *testing.T) {
	if got := mctlmcp.NewServer("", "").NewConnectMCPServer().ListTools(); len(got) != 11 {
		t.Fatalf("features off: %d tools, want 11: %v", len(got), toolNames(got))
	}
	for _, c := range []struct{ snapshots, inbox bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
		s := mctlmcp.NewServer("", "")
		if c.snapshots {
			s.EnableConnectSnapshots()
		}
		if c.inbox {
			s.EnableConnectInbox()
		}
		want := connectToolNamesWith(c.snapshots, c.inbox)
		if got := toolNames(s.NewConnectMCPServer().ListTools()); !sameSet(got, want) {
			t.Fatalf("snapshots=%v inbox=%v: registry = %v, want %v", c.snapshots, c.inbox, got, want)
		}
	}
}

func TestConnectEnableAfterBuildPanics(t *testing.T) {
	builds := map[string]func(*mctlmcp.Server){
		"registry": func(s *mctlmcp.Server) { s.NewConnectMCPServer() },
		"handler":  func(s *mctlmcp.Server) { s.NewConnectStreamableHTTPHandler() },
	}
	for build, run := range builds {
		for name, enable := range map[string]func(*mctlmcp.Server){
			"snapshots": (*mctlmcp.Server).EnableConnectSnapshots,
			"inbox":     (*mctlmcp.Server).EnableConnectInbox,
		} {
			t.Run(build+"/"+name, func(t *testing.T) {
				s := mctlmcp.NewServer("", "")
				enable(s) // before the build it is allowed
				run(s)
				defer func() {
					if recover() == nil {
						t.Fatal("enabling a feature after the Connect registry was built did not panic")
					}
				}()
				enable(s)
			})
		}
	}
	// The main registry is not the Connect one and does not close the switches.
	s := mctlmcp.NewServer("", "")
	s.NewMCPServer()
	s.EnableConnectSnapshots()
}
