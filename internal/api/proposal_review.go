package api

import (
	"context"
	"log/slog"
	"time"

	"github.com/mctlhq/mctl-api/internal/auth"
	"github.com/mctlhq/mctl-api/internal/temporalclient"
)

func (h *Handlers) proposalReviewStartContext(ctx context.Context, user *auth.User) (context.Context, string) {
	if !h.opts.ProposalReview.RecordsStarts() || user.PrincipalID() == "" || user.ViaPrincipalID() != "" {
		return ctx, ""
	}
	marker, err := randomLinkToken()
	if err != nil {
		slog.Warn("proposal review start marker unavailable", "error", err)
		return ctx, ""
	}
	return temporalclient.WithDevLoopStartMarker(ctx, marker), marker
}

func (h *Handlers) recordProposalReviewStart(ctx context.Context, user *auth.User, marker, workflow string, result devLoopStartResult) {
	if marker == "" || result.RunID == "" || result.Outcome != devLoopOutcomeStarted && result.Outcome != devLoopOutcomeRestartedAfterAbandon {
		return
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	run, err := h.opts.TemporalClient.DescribeDevLoopRun(bounded, workflow, result.RunID)
	if err != nil || run == nil {
		slog.Warn("proposal review could not verify DevLoop start", "error", err)
		return
	}
	// A call absorbed by USE_EXISTING can return "started" but its marker
	// never became the memo of that run.
	if run.RunID != result.RunID || run.StartMarker != marker || !run.StartTime.After(time.Unix(0, 0)) {
		return
	}
	if err := h.opts.ProposalReview.RecordStart(bounded, workflow, result.RunID, user.PrincipalID(), run.StartTime); err != nil {
		slog.Warn("proposal review could not record DevLoop start", "error", err)
	}
}
