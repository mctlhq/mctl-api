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
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	mctlmcp "github.com/mctlhq/mctl-api/internal/mcp"
)

// connectArgSchemas is the arguments of every tool of a Connect registry with
// the given features, as a client gets them: from the marshalled tools.
func connectArgSchemas(t *testing.T, snapshots, inbox bool) map[string]map[string]map[string]any {
	t.Helper()
	s := mctlmcp.NewServer("", "")
	if snapshots {
		s.EnableConnectSnapshots()
	}
	if inbox {
		s.EnableConnectInbox()
	}
	out := map[string]map[string]map[string]any{}
	for name, tool := range s.NewConnectMCPServer().ListTools() {
		raw, err := json.Marshal(tool.Tool)
		if err != nil {
			t.Fatal(err)
		}
		var listed struct {
			InputSchema struct {
				Properties map[string]map[string]any `json:"properties"`
			} `json:"inputSchema"`
		}
		if err := json.Unmarshal(raw, &listed); err != nil {
			t.Fatal(err)
		}
		out[name] = listed.InputSchema.Properties
	}
	return out
}

// Both tools that take an operation name the operations of their registry, with
// what each means: asking only where the inbox is mounted.
func TestConnectOperationSchemaByFeature(t *testing.T) {
	const query, ask = "agent.context.query", "agent.question.ask"
	for _, c := range []struct{ snapshots, inbox bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
		want := []any{query}
		if c.inbox {
			want = append(want, ask)
		}
		tools := connectArgSchemas(t, c.snapshots, c.inbox)
		for _, name := range []string{"mctl_check_collab_access", "mctl_request_collab_grant"} {
			arg := tools[name]["operation"]
			if !reflect.DeepEqual(arg["enum"], want) {
				t.Errorf("snapshots=%v inbox=%v: %s operation enum = %v, want %v", c.snapshots, c.inbox, name, arg["enum"], want)
			}
			d, _ := arg["description"].(string)
			if !strings.Contains(d, query+" reads") || strings.Contains(d, ask) != c.inbox {
				t.Errorf("snapshots=%v inbox=%v: %s operation description = %q", c.snapshots, c.inbox, name, d)
			}
		}
	}
}

// The limits and formats a client cannot learn from a value it was given are in
// the argument schemas.
func TestConnectArgumentLimitsAreDeclared(t *testing.T) {
	tools := connectArgSchemas(t, true, true)
	const key = "at most 200 bytes"
	const printable = "without control characters"
	for _, c := range []struct {
		tool, arg string
		phrases   []string
	}{
		{"mctl_create_collab_project", "title", []string{"1 to 200 characters"}},
		{"mctl_request_collab_invitation", "expires_at", []string{"RFC 3339", "in the future", "at most 7 days ahead"}},
		{"mctl_request_collab_grant", "expires_at", []string{"RFC 3339", "in the future", "at most 30 days ahead"}},
		{"mctl_request_collab_invitation", "idempotency_key", []string{key}},
		{"mctl_request_collab_grant", "idempotency_key", []string{key}},
		{"mctl_stage_collab_snapshot", "idempotency_key", []string{key, printable}},
		{"mctl_ask_collab_question", "idempotency_key", []string{key, printable}},
		{"mctl_claim_collab_request", "idempotency_key", []string{key, printable}},
		{"mctl_read_collab_source", "start_line", []string{"omit both, or give 0 for both"}},
	} {
		d, _ := tools[c.tool][c.arg]["description"].(string)
		for _, p := range c.phrases {
			if !strings.Contains(d, p) {
				t.Errorf("%s %s: description lacks %q: %q", c.tool, c.arg, p, d)
			}
		}
	}

	bounds := func(what string, node map[string]any, lo, hi float64) {
		t.Helper()
		if node["type"] != "integer" || node["minimum"] != lo || node["maximum"] != hi {
			t.Errorf("%s = %v, want an integer from %v to %v", what, node, lo, hi)
		}
	}
	bounds("retain_days", tools["mctl_stage_collab_snapshot"]["retain_days"], 1, 30)
	for _, arg := range []string{"start_line", "end_line"} {
		bounds(arg, tools["mctl_read_collab_source"][arg], 0, 65536)
	}

	documents := tools["mctl_stage_collab_snapshot"]["documents"]
	item, _ := documents["items"].(map[string]any)
	members, _ := item["properties"].(map[string]any)
	for member, phrase := range map[string]string{
		"path": "at most 255 bytes", "section": "at most 200 bytes", "revision": "at most 200 bytes", "content": "not empty",
	} {
		m, _ := members[member].(map[string]any)
		if d, _ := m["description"].(string); !strings.Contains(d, phrase) {
			t.Errorf("document %s: description lacks %q: %q", member, phrase, d)
		}
	}
}
