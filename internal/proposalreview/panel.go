package proposalreview

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"
)

type PanelData struct {
	Current, Previous *Job
	Check             Check
}

type Panel struct {
	State, Title, Reason, JobID string
	Review, Previous            *Job
	Current                     bool
}

func unavailablePanel(reason string) *Panel {
	return &Panel{State: "unavailable", Title: "Could not check", Reason: reason}
}

// Panel is called only while rendering an authenticated MFA decision page.
func (s *Service) Panel(ctx context.Context, ref, target, digest, workflow string) *Panel {
	if !s.Observing() {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	result := make(chan *Panel, 1)
	go func() {
		defer func() {
			if recover() != nil {
				result <- unavailablePanel("review_read_failed")
			}
		}()
		result <- s.readPanel(ctx, ref, target, digest, workflow)
	}()
	select {
	case <-ctx.Done():
		return unavailablePanel("review_read_timeout")
	case panel := <-result:
		return panel
	}
}

func (s *Service) readPanel(ctx context.Context, ref, target, digest, workflow string) *Panel {
	if s.store == nil {
		return unavailablePanel("review_store_unavailable")
	}
	data, err := s.store.panel(ctx, ref, target, digest)
	if err != nil {
		return unavailablePanel("review_read_failed")
	}
	var issueHash string
	failed := s.plannerFailed.Load()
	// A completed result is current only while anonymous source reads agree
	// with the reviewed issue. A transport error outranks any stale verdict.
	if data.Current != nil && data.Current.State == "completed" || data.Previous != nil {
		path := issuePath(workflow)
		if path == "" {
			failed = true
		} else {
			issue, err := s.panelGitHub.Issue(ctx, path)
			if err != nil {
				failed = true
			} else {
				encoded, err := json.Marshal(issue.Evidence)
				if err != nil {
					failed = true
				} else {
					issueHash = fmt.Sprintf("sha256:%x", sha256.Sum256(encoded))
				}
			}
		}
	}
	return projectPanel(data, digest, issueHash, failed)
}

func projectPanel(data PanelData, digest, issueHash string, failed bool) *Panel {
	p := &Panel{State: "pending", Title: "Not checked yet", Reason: "no_job", Previous: data.Previous}
	if j := data.Current; j != nil {
		p.JobID = j.ID
		if j.State == "completed" {
			p.Review = j
		}
	}
	switch {
	case failed:
		p.State, p.Title, p.Reason = "unavailable", "Could not check", "review_read_failed"
	case data.Current != nil:
		projectJob(p, data.Current, issueHash)
	case data.Check.Reason == "not_required":
		p.Reason = data.Check.Reason
	case data.Check.Reason != "":
		p.State, p.Title, p.Reason = "unavailable", "Could not check", data.Check.Reason
	case data.Previous != nil && data.Previous.Digest != digest:
		p.State, p.Title, p.Reason = "stale", "Stale", "digest_changed"
	}
	return p
}

func projectJob(p *Panel, j *Job, issueHash string) {
	p.Reason = j.State
	switch j.State {
	case "queued", "claimed":
		return
	case "completed":
		if issueHash == "" {
			p.State, p.Title, p.Reason = "unavailable", "Could not check", "review_read_failed"
			return
		}
		if issueHash != j.IssueHash {
			p.State, p.Title, p.Reason = "stale", "Stale", "issue_changed"
			return
		}
		p.Current = true
		p.Reason = j.Outcome
		switch j.Outcome {
		case "PASS":
			p.State, p.Title = "ready", "Ready"
			for _, finding := range j.Findings {
				if finding.Severity != "P3" {
					p.State, p.Title, p.Reason = "unavailable", "Could not check", "invalid_review_result"
					return
				}
				p.State, p.Title = "ready_with_notes", "Ready with notes"
			}
			for _, criterion := range j.Criteria {
				if criterion.Status != "met" {
					p.State, p.Title, p.Reason = "unavailable", "Could not check", "invalid_review_result"
					return
				}
			}
		case "CHANGES_REQUESTED":
			p.State, p.Title = "not_ready", "Not ready"
		default:
			p.State, p.Title = "unavailable", "Could not check"
		}
	default:
		p.State, p.Title = "unavailable", "Could not check"
	}
}
