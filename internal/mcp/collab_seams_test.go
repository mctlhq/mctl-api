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
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	mcplib "github.com/mark3labs/mcp-go/mcp"

	"github.com/mctlhq/mctl-api/internal/auth"
)

const collabTestULID = "01ARZ3NDEKTSV4RRFFQ69G5FAV"

// collabTestPages is the decide page of each tool that must return one.
var collabTestPages = map[string]string{
	"mctl_request_collab_invitation": "https://connect.mctl.ai/collab/invitations/cinv_" + collabTestULID,
	"mctl_request_collab_grant":      "https://connect.mctl.ai/collab/grants/cgr_" + collabTestULID,
	"mctl_stage_collab_snapshot":     "https://connect.mctl.ai/collab/publications/csn_" + collabTestULID,
	"mctl_stage_collab_reply":        "https://connect.mctl.ai/collab/replies/creq_" + collabTestULID,
}

func TestCollabDecideURLPerTool(t *testing.T) {
	if len(collabDecidePages) != len(collabTestPages) {
		t.Fatalf("decide page table has %d entries, want %d", len(collabDecidePages), len(collabTestPages))
	}
	for tool, own := range collabTestPages {
		if !collabDecideURLValid(own, tool) {
			t.Errorf("%s refused its own page %s", tool, own)
		}
		id := own[strings.LastIndex(own, "/")+1:]
		page := strings.TrimSuffix(own, id)
		prefix := id[:strings.Index(id, "_")+1]
		bad := []string{
			page, page + prefix + "1", page + strings.ToLower(id), page + "x" + id,
			page + "cprj_" + collabTestULID, page + id + "/extra", page + id + "?next=x", page + id + "#x",
			strings.Replace(own, "https://", "http://", 1),
			strings.Replace(own, "connect.mctl.ai", "evil.example", 1),
			strings.Replace(own, "connect.mctl.ai", "connect.mctl.ai:443", 1),
		}
		for other, url := range collabTestPages {
			if other == tool {
				continue
			}
			otherID := url[strings.LastIndex(url, "/")+1:]
			// Another tool's page, its id on this page, and this id on its page.
			bad = append(bad, url, page+otherID, strings.TrimSuffix(url, otherID)+id)
		}
		for _, u := range bad {
			if collabDecideURLValid(u, tool) {
				t.Errorf("%s accepted %q", tool, u)
			}
		}
	}
	for _, url := range collabTestPages {
		for _, tool := range []string{"mctl_create_collab_project", "mctl_ask_collab_question"} {
			if collabDecideURLValid(url, tool) {
				t.Errorf("%s, which has no page, accepted %s", tool, url)
			}
		}
	}
}

// A tool with a decide page refuses a response without its page and appends the
// must-open note to one with it, whatever its route class.
func TestCollabDecideURLRequiredByTable(t *testing.T) {
	var body string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer ts.Close()
	s := NewServer(ts.URL, "")
	ctx := auth.WithToken(context.Background(), "t")
	call := func(tool, class string) *mcplib.CallToolResult {
		res, err := s.collabCall(ctx, collabRoute{tool, http.MethodPost, "/x", class}, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	for tool, url := range collabTestPages {
		for _, class := range []string{collabClassRequest, collabClassRead} {
			body = `{"id":"x"}`
			if res := call(tool, class); !res.IsError {
				t.Errorf("%s (%s) accepted a response without decide_url", tool, class)
			}
			body = `{"id":"x","decide_url":"` + url + `"}`
			if res := call(tool, class); res.IsError || len(res.Content) != 2 {
				t.Errorf("%s (%s) with its page: error=%v blocks=%d", tool, class, res.IsError, len(res.Content))
			}
		}
	}
	// A request tool without a page needs none and may return none.
	body = `{"id":"x"}`
	if res := call("mctl_ask_collab_question", collabClassRequest); res.IsError || len(res.Content) != 1 {
		t.Errorf("a tool without a page: error=%v blocks=%d", res.IsError, len(res.Content))
	}
	// No tool without a page relays one, whatever its class, wherever it is.
	own := `"decide_url":"` + collabTestPages["mctl_stage_collab_reply"] + `"`
	for _, class := range []string{collabClassRequest, collabClassRead, collabClassDeescalate} {
		for _, b := range []string{
			`{"id":"x",` + own + `}`,
			`{"decide_url":"https://evil.example/x"}`,
			`{"Decide_URL":"https://evil.example/x"}`,
			`{"items":[{"id":"x",` + own + `}]}`,
			`[{` + own + `}]`,
			`{"decide_url":7}`,
			`{"decide_url":null}`,
			// What cannot be read is not known to carry none.
			`{"decide_url":"https://evil.example/x"`,
			`{} {"decide_url":"https://evil.example/x"}`,
			`not json`,
		} {
			body = b
			if res := call("mctl_ask_collab_question", class); !res.IsError {
				t.Errorf("a tool without a page (%s) relayed %s", class, b)
			}
		}
		// A value that only mentions the name is not a member of that name.
		for _, b := range []string{``, `[]`, `{"title":"decide_url","a":["decide_url",{"b":"decide_url"}],"n":1e999}`} {
			body = b
			if res := call("mctl_ask_collab_question", class); res.IsError || len(res.Content) != 1 {
				t.Errorf("a tool without a page (%s) refused %q", class, b)
			}
		}
	}
	// A tool with a page takes its own page at the top level and nothing else:
	// not a second member of the name, not one deeper.
	for _, b := range []string{
		`{"decide_url":"https://evil.example/x",` + own + `}`,
		`{` + own + `,"decide_url":"https://evil.example/x"}`,
		`{` + own + `,"item":{` + own + `}}`,
		`{"item":{` + own + `}}`,
		``,
	} {
		body = b
		if res := call("mctl_stage_collab_reply", collabClassRequest); !res.IsError {
			t.Errorf("a tool with a page accepted %q", b)
		}
	}
}

func TestCollabRouteForSearchesFeatureTables(t *testing.T) {
	snapshots, inbox := collabSnapshotRoutes, collabInboxRoutes
	defer func() { collabSnapshotRoutes, collabInboxRoutes = snapshots, inbox }()
	collabSnapshotRoutes = []collabRoute{{tool: "probe_snapshot", path: "/s"}}
	collabInboxRoutes = []collabRoute{{tool: "probe_inbox", path: "/i"}}
	for tool, path := range map[string]string{"probe_snapshot": "/s", "probe_inbox": "/i", "mctl_get_collab_identity": "/api/v1/collab/identity"} {
		if got := collabRouteFor(tool); got.path != path {
			t.Errorf("collabRouteFor(%s) = %+v, want path %s", tool, got, path)
		}
	}
}

func TestConnectFeatureSwitchesAreIndependent(t *testing.T) {
	s := NewServer("", "")
	s.EnableConnectSnapshots()
	if snapshots, inbox := s.sealConnectFeatures(); !snapshots || inbox {
		t.Fatalf("after EnableConnectSnapshots: snapshots=%v inbox=%v", snapshots, inbox)
	}
	s = NewServer("", "")
	s.EnableConnectInbox()
	if snapshots, inbox := s.sealConnectFeatures(); snapshots || !inbox {
		t.Fatalf("after EnableConnectInbox: snapshots=%v inbox=%v", snapshots, inbox)
	}
}
