package api

import (
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mctlhq/mctl-api/internal/proposalreview"
	"github.com/mctlhq/mctl-api/internal/workitems"
)

func TestProposalReviewPanelRendering(t *testing.T) {
	d := (*devLoopDecider)(nil)
	for _, panel := range []*proposalreview.Panel{nil,
		{Title: "Could not check", Reason: "review_read_failed", Previous: &proposalreview.Job{Findings: []proposalreview.Finding{{Severity: "P3", Message: "<script>\u202e"}}}},
		{Title: "Ready", Current: true},
		{Title: "Not ready"},
	} {
		w := httptest.NewRecorder()
		d.renderPage(w, http.StatusOK, "Approve or reject", nil, decidePageData{Review: renderDecideReview(panel),
			Decide: &struct{ Action, Challenge, CSRF string }{Action: decideConfirmPath}})
		body := w.Body.String()
		if w.Code != http.StatusOK || !strings.Contains(body, `value="approve"`) || !strings.Contains(body, `value="reject"`) {
			t.Fatalf("advisory panel changed decision form: status %d", w.Code)
		}
		if (panel != nil) != strings.Contains(body, "Advisory proposal review") {
			t.Fatal("incorrect panel visibility")
		}
		if panel != nil && panel.Previous != nil {
			if strings.Contains(body, "<script>") || strings.ContainsRune(body, '\u202e') ||
				!strings.Contains(body, "&lt;script&gt;") || !strings.Contains(html.UnescapeString(body), "<mark>U+202E</mark>") {
				t.Fatal("untrusted finding was not escaped and marked")
			}
		}
	}
}

func TestProposalReviewUnavailableDoesNotChangeMFAOutcomes(t *testing.T) {
	for _, decision := range []string{"approve", "reject"} {
		t.Run(decision, func(t *testing.T) {
			d := newDecideEnv(t)
			d.h.opts.ProposalReview = proposalreview.NewService(proposalreview.Config{Observe: true}, nil, nil, nil, nil, proposalreview.GitHub{})
			run := d.run(decision)
			pre := d.do(http.MethodGet, decidePathPrefix+run.workflowID+"?"+run.link.Encode(), nil, nil)
			if strings.Contains(pre.Body.String(), "Advisory proposal review") {
				t.Fatal("panel visible before MFA")
			}
			ck, state := d.signIn(run)
			page, form := d.callback(ck, state)
			if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Could not check") {
				t.Fatal("unavailable review interfered with MFA callback")
			}
			result := d.confirm(ck, form, decision)
			if result.Code != http.StatusOK {
				t.Fatalf("confirmation %s returned %d", decision, result.Code)
			}
			expected := workitems.ApprovalDenied
			if decision == "approve" {
				expected = workitems.ApprovalApproved
			}
			if got := d.approvalState(run.grant)["state"]; got != expected {
				t.Fatalf("grant is %v, want %v", got, expected)
			}
			if signalled := d.fake.lastApprovePayload != nil; signalled != (decision == "approve") {
				t.Fatal("review state changed the approval signal")
			}
			for _, entry := range d.audit.List(1000) {
				if entry.Operation == decideAuditOp && entry.Status == "succeeded" {
					if entry.Parameters["review_mode"] != "observe" || entry.Parameters["review_state"] != "unavailable" {
						t.Fatal("decision audit did not capture the state shown at render")
					}
					return
				}
			}
			t.Fatal("missing decision audit")
		})
	}
}
