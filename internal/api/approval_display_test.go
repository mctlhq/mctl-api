package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mctlhq/mctl-api/internal/workitems"
)

func TestApprovalPageRequesterAndExpiry(t *testing.T) {
	expires := time.Date(2026, 11, 21, 22, 41, 12, 0, time.UTC)
	const element = `<time datetime="2026-11-21T22:41:12Z">21 Nov 2026, 22:41 UTC</time>`

	for name, c := range map[string]struct {
		subject, kind, actor string
		now                  time.Time
		want                 []string
		absent               string
	}{
		"human, expiry ahead": {"github:alice", "human", "alice", expires.Add(-73 * time.Hour),
			[]string{"Requested by: alice · human</p>", "Requester subject: github:alice</p>", element + " (in 3 days)"}, ""},
		"agent, expiry passed": {"agent:implementer", "agent", "implementer", expires.Add(5 * time.Minute),
			[]string{"Requested by: implementer · agent</p>", "Requester subject: agent:implementer</p>", element + " (5 minutes ago)"}, ""},
		"service without a name": {"service:release-bot", "service", "", expires.Add(-time.Hour),
			[]string{"Requested by: service:release-bot · service</p>", element + " (in 60 minutes)"}, "Requester subject"},
		"no recorded kind": {"github:alice", "", "", expires,
			[]string{"Requested by: github:alice</p>", element + " (less than a minute ago)"}, "Requester subject"},
	} {
		t.Run(name, func(t *testing.T) {
			s := &releaseShown{approval: &workitems.ActionApprovalRequest{
				ID: "aar_1", State: workitems.ApprovalPending, ExpiresAt: expires,
				RequestedBy: c.subject, ActorKind: c.kind, ActorName: c.actor,
			}}
			rec := httptest.NewRecorder()
			var d *releaseDecider
			d.renderPage(rec, http.StatusOK, "t", s.lines("owner", c.now), releasePageData{Expiry: expires})
			body := rec.Body.String()
			for _, want := range c.want {
				if !strings.Contains(body, want) {
					t.Errorf("page lacks %q:\n%s", want, body)
				}
			}
			if c.absent != "" && strings.Contains(body, c.absent) {
				t.Errorf("page has %q:\n%s", c.absent, body)
			}
		})
	}
}

func TestExpiryTextUnits(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for d, want := range map[time.Duration]string{
		30 * time.Second:     "(in less than a minute)",
		time.Minute:          "(in 1 minute)",
		119 * time.Minute:    "(in 119 minutes)",
		2 * time.Hour:        "(in 2 hours)",
		47 * time.Hour:       "(in 47 hours)",
		48 * time.Hour:       "(in 2 days)",
		-2 * time.Hour:       "(2 hours ago)",
		-90 * 24 * time.Hour: "(90 days ago)",
	} {
		if got := expiryText(now.Add(d), now); !strings.HasSuffix(got, want) {
			t.Errorf("%s: got %q, want suffix %q", d, got, want)
		}
	}
}
