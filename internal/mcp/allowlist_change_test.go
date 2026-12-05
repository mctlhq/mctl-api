package mcp

import (
	"net/http"
	"strings"
	"testing"
)

func TestProposeAllowlistChangeCallOneRequestsTheGrant(t *testing.T) {
	ts, calls := workItemBackend(t, http.StatusCreated, `{"grant_id":"aar_x","decide_url":"https://api.example/d","pull_request_url":"https://github.com/mctlhq/mctl-api/pull/1"}`)
	r := callRoadmapTool(t, (*Server).toolProposeAllowlistChange, ts.URL, map[string]any{
		"enable": []any{"mctl_list_tenants"}, "disable": []any{"mctl_whoami"},
		"reason": "Reads the caller's own tenants and hides the identity probe.",
	})
	if r.IsError {
		t.Fatal(resultText(t, r))
	}
	c := (*calls)[len(*calls)-1]
	if c.line != "POST /api/v1/release/grants" || c.auth != "Bearer test-token" {
		t.Fatalf("called %q auth %q", c.line, c.auth)
	}
	if strings.Join(c.keys, ",") != "disable,enable,kind,reason" {
		t.Errorf("body keys %v", c.keys)
	}
	if c.body["kind"] != "cloudflare-apply" {
		t.Errorf("kind %v", c.body["kind"])
	}
	for _, forbidden := range []string{"root", "allow_destroy", "repository", "version"} {
		if _, ok := c.body[forbidden]; ok {
			t.Errorf("caller-supplied %s was forwarded", forbidden)
		}
	}
}

func TestProposeAllowlistChangeCallTwoExecutes(t *testing.T) {
	ts, calls := workItemBackend(t, http.StatusOK, `{"status":"dispatched","runs_url":"https://github.com/mctlhq/mctl-gitops/actions/workflows/cloudflare-apply.yml"}`)
	r := callRoadmapTool(t, (*Server).toolProposeAllowlistChange, ts.URL, map[string]any{"approval_id": "aar_0123456789abcdef0123456789abcdef"})
	if r.IsError {
		t.Fatal(resultText(t, r))
	}
	c := (*calls)[len(*calls)-1]
	if c.line != "POST /api/v1/release/grants/aar_0123456789abcdef0123456789abcdef/execute" || len(c.keys) != 0 {
		t.Fatalf("called %q with body keys %v", c.line, c.keys)
	}
}

func TestProposeAllowlistChangeCallTwoRefusesChangeFields(t *testing.T) {
	ts, calls := workItemBackend(t, http.StatusOK, `{}`)
	for _, k := range []string{"reason", "enable", "disable"} {
		r := callRoadmapTool(t, (*Server).toolProposeAllowlistChange, ts.URL, map[string]any{"approval_id": "aar_x", k: "mctl_whoami"})
		if !r.IsError {
			t.Errorf("approval_id with %s was accepted", k)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("a refused call reached the API: %v", *calls)
	}
}

func TestProposeAllowlistChangeSurfacesTheWaitingStatus(t *testing.T) {
	ts, _ := workItemBackend(t, http.StatusConflict, `{"error":"gitops main does not yet carry this allowlist","code":"cloudflare_apply_not_vendored"}`)
	r := callRoadmapTool(t, (*Server).toolProposeAllowlistChange, ts.URL, map[string]any{"approval_id": "aar_0123456789abcdef0123456789abcdef"})
	if !r.IsError || !strings.Contains(resultText(t, r), "cloudflare_apply_not_vendored") {
		t.Fatalf("refusal lost its code: %v", resultText(t, r))
	}
}
