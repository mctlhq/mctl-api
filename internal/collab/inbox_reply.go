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

package collab

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// The reply of a request (contract C9 and C10): its recipient stages a draft,
// reads it back as a preview and approves or rejects it; only an approved one is
// released to the sender, by RequestStatus.

var (
	_ InboxService         = (*Store)(nil)
	_ ReplyApprovalService = (*Store)(nil)
)

// replyDigestRe is the shape of a reply digest a decision names.
var replyDigestRe = regexp.MustCompile(`^` + digestPrefix + `[0-9a-f]{64}$`)

// replyShape checks what needs no database. Whether a citation names lines of a
// source of the snapshot is the gate's to say; a range that no source could have
// is refused here.
func replyShape(in ReplyInput) error {
	switch {
	case in.ClaimFence < 1, in.ClaimFence > maxExactInteger,
		in.Outcome != OutcomeAnswered && in.Outcome != OutcomeInsufficientEvidence,
		in.Text == "", !utf8.ValidString(in.Text),
		in.Outcome == OutcomeAnswered && len(in.Citations) == 0:
		return ErrInvalid
	case len(in.Text) > MaxReplyBytes, len(in.Citations) > MaxReplyCitations:
		return ErrContentTooLarge
	}
	for _, c := range in.Citations {
		whole := c.StartLine == 0 && c.EndLine == 0
		if !whole && (c.StartLine < 1 || c.EndLine < c.StartLine || int64(c.EndLine) > maxExactInteger) {
			return ErrCitationInvalid
		}
		if !utf8.ValidString(c.SourceID) || !utf8.ValidString(c.ContentSHA256) {
			return ErrCitationInvalid
		}
	}
	return nil
}

// replyDigest is the digest of reply as an answer to the request q under its
// claim fence.
func replyDigest(q Request, reply Reply) (string, error) {
	return ReplyDigest(ReplyDigestInput{
		RequestID: q.ID, ProjectID: q.ProjectID, Sender: q.SenderPrincipal, Recipient: q.RecipientPrincipal,
		Snapshot: q.Snapshot, ClaimFence: q.ClaimFence, Outcome: reply.Outcome, Text: reply.Text, Citations: reply.Citations,
	})
}

// errStoredCitations says that the stored citations of a reply are no citation
// array. It carries nothing of them: callers log it.
var errStoredCitations = errors.New("collab: stored citations are malformed")

// decodeCitations decodes the stored citations of a reply: an array, each of
// whose elements has all four members. Anything else is errStoredCitations,
// never an empty array or a zero member; what a decoder says would repeat stored
// values.
func decodeCitations(raw []byte) ([]Citation, error) {
	var stored []*struct {
		SourceID      *string `json:"source_id"`
		ContentSHA256 *string `json:"content_sha256"`
		StartLine     *int    `json:"start_line"`
		EndLine       *int    `json:"end_line"`
	}
	// An empty array decodes into an empty slice, a JSON null into a nil one.
	if json.Unmarshal(raw, &stored) != nil || stored == nil {
		return nil, errStoredCitations
	}
	out := make([]Citation, len(stored))
	for i, c := range stored {
		if c == nil || c.SourceID == nil || c.ContentSHA256 == nil || c.StartLine == nil || c.EndLine == nil {
			return nil, errStoredCitations
		}
		out[i] = Citation{SourceID: *c.SourceID, ContentSHA256: *c.ContentSHA256, StartLine: *c.StartLine, EndLine: *c.EndLine}
	}
	return out, nil
}

// replyMatches recomputes the digest of a stored reply from what was read. A
// reply that does not match is not released and not approved.
func replyMatches(q Request, reply Reply) error {
	digest, err := replyDigest(q, reply)
	// What cannot be digested is not what was digested when it was stored.
	if err != nil || digest != reply.Digest {
		return ErrDigestMismatch
	}
	// No answer without a citation was ever stored (replyShape).
	if reply.Outcome == OutcomeAnswered && len(reply.Citations) == 0 {
		return errStoredCitations
	}
	return nil
}

// readReply reads the stored reply of a request of the locked project. Nil says
// the request holds none: all its columns are NULL, in a state that has no
// reply, or once time has deleted the content of one that had. Anything in
// between, like a failed read, is an error and never a missing or shorter reply:
// a part of a reply, a reply in a state that holds none or without its question,
// a completed one without an approval, and no reply where one has to be.
func readReply(ctx context.Context, tx pgx.Tx, r *requestRow, now time.Time) (*Reply, error) {
	var outcome, text, digest *string
	var citations []byte
	var approvedAt *time.Time
	if err := tx.QueryRow(ctx, `SELECT reply_outcome, reply_text, reply_citations, reply_digest, reply_approved_at
		FROM collab_requests WHERE id = $1 AND project_id = $2`, r.id, r.projectID).
		Scan(&outcome, &text, &citations, &digest, &approvedAt); err != nil {
		return nil, fmt.Errorf("collab: read reply: %w", err)
	}
	holds := r.state == RequestStateAwaitingApproval || r.state == RequestStateCompleted
	if outcome == nil && text == nil && citations == nil && digest == nil {
		// Time deletes the question and the reply together.
		if holds && (r.question != nil || r.contentRetained(now)) {
			return nil, errors.New("collab: stored reply is missing")
		}
		return nil, nil
	}
	switch {
	case outcome == nil || text == nil || citations == nil || digest == nil:
		return nil, errors.New("collab: stored reply is incomplete")
	case !holds:
		return nil, errors.New("collab: a request in this state holds no reply")
	case r.question == nil:
		return nil, errors.New("collab: stored reply has no question")
	case r.state == RequestStateCompleted && approvedAt == nil:
		return nil, errors.New("collab: the reply of a completed request was never approved")
	}
	cites, err := decodeCitations(citations)
	if err != nil {
		return nil, err
	}
	return &Reply{Outcome: *outcome, Text: *text, Digest: *digest, ApprovedAt: utcTime(approvedAt), Citations: cites}, nil
}

// citedSources has the gate verify citations against the pinned snapshot of r
// and returns the source of each, once, in the order first cited. An answer of
// the gate that leaves a citation without its source is a failed read.
func (s *Store) citedSources(ctx context.Context, tx pgx.Tx, p *Project, r *requestRow, citations []Citation, now time.Time) ([]Source, error) {
	sources, err := s.gate().VerifyCitations(ctx, tx, *p, r.snapshot, slices.Clone(citations), now)
	if err != nil {
		return nil, fmt.Errorf("collab: reply citations: %w", err)
	}
	var out []Source
	for _, c := range citations {
		cited := func(src Source) bool { return src.SourceID == c.SourceID && src.ContentSHA256 == c.ContentSHA256 }
		if slices.ContainsFunc(out, cited) {
			continue
		}
		i := slices.IndexFunc(sources, cited)
		if i < 0 {
			return nil, errors.New("collab: reply citations: a cited source was not returned")
		}
		out = append(out, sources[i])
	}
	return out, nil
}

// screenReply refuses a reply text that appears to carry a credential.
func screenReply(text string) error {
	if rule, found := ScreenText(text); found {
		return &ContentError{Index: 0, Rule: rule, Kind: ErrProhibitedContent}
	}
	return nil
}

// StageReply stores a draft reply of the holder of the live claim of a running
// request, which then waits for the recipient's approval on the decide page. The
// text is screened and every citation verified against the pinned snapshot
// before anything is stored. The answer carries the reply digest, never the
// question or the reply.
//
// The same fence and the same reply replay while the draft waits and after it
// was approved, as long as the stored reply still matches its digest; another reply under that fence, while it waits, is
// ErrIdempotencyConflict.
func (s *Store) StageReply(ctx context.Context, in ReplyInput) (Request, error) {
	if err := replyShape(in); err != nil {
		return Request{}, err
	}
	// The content is checked ahead of the admission lock of a running step, so
	// that no gate read runs under it. What passes here still passes there: with
	// the project row held a snapshot changes only by ending, which the step
	// asks about again.
	check := func(ctx context.Context, tx pgx.Tx, p *Project, r *requestRow, now time.Time) error {
		eff := r.effective(now)
		if eff == RequestStateAwaitingApproval || eff == RequestStateCompleted {
			return nil // a replay or a conflict: nothing new to check
		}
		if err := claimRefusal(eff, r.claimFence, in.ClaimFence, RequestStateRunning); err != nil {
			return err
		}
		if err := screenReply(in.Text); err != nil {
			return err
		}
		_, err := s.citedSources(ctx, tx, p, r, in.Citations, now)
		return err
	}
	return s.step(ctx, in.RequestID, in.Recipient, check, func(ctx context.Context, tx pgx.Tx, p *Project, r *requestRow, ev AccessEvidence, now time.Time) (Request, error) {
		view := r.view(now)
		view.ClaimFence = in.ClaimFence
		digest, err := replyDigest(view, Reply{Outcome: in.Outcome, Text: in.Text, Citations: in.Citations})
		if err != nil {
			return Request{}, err
		}
		switch eff := r.effective(now); eff {
		case RequestStateAwaitingApproval, RequestStateCompleted:
			stored, err := readReply(ctx, tx, r, now)
			if err != nil {
				return Request{}, err
			}
			same := stored != nil && in.ClaimFence == r.claimFence && stored.Digest == digest
			switch {
			case same:
				// The stored digest says what was staged; the replay answers
				// for the stored reply only if that is still it.
				if err := replyMatches(r.view(now), *stored); err != nil {
					return Request{}, err
				}
			case eff == RequestStateCompleted:
				return Request{}, ErrRequestClosed
			case in.ClaimFence != r.claimFence:
				return Request{}, ErrStaleFence
			default:
				return Request{}, ErrIdempotencyConflict
			}
			out := r.view(now)
			out.ReplyDigest, out.Evidence, out.Replayed = digest, ev, true
			return out, nil
		default:
			if err := claimRefusal(eff, r.claimFence, in.ClaimFence, RequestStateRunning); err != nil {
				return Request{}, err
			}
		}
		citations := make([]replyCitation, len(in.Citations))
		for i, c := range in.Citations {
			citations[i] = replyCitation(c)
		}
		encoded, err := json.Marshal(citations)
		if err != nil {
			return Request{}, fmt.Errorf("collab: encode citations: %w", err)
		}
		next, err := updateRequest(ctx, tx, r, `state = 'awaiting_approval', reply_outcome = $4, reply_text = $5,
			reply_citations = $6, reply_digest = $7`, in.Outcome, in.Text, string(encoded), digest)
		if err != nil {
			return Request{}, err
		}
		if err := s.appendEvent(ctx, tx, p, "request_reply_staged", r.recipient, r.sender,
			map[string]any{"request_id": r.id, "claim_fence": r.claimFence, "citation_count": len(citations)}); err != nil {
			return Request{}, err
		}
		out := next.view(now)
		out.ReplyDigest, out.Evidence = digest, ev
		return out, nil
	})
}

// GetReplyPreviewFor is what the reply decide page shows the recipient. While
// the request is open or completed it runs R, persists a definitive failure and
// then answers AuthorityLost with no question, reply or citation. A refused or
// cancelled request is ErrRequestClosed and nothing else: it is over and holds
// no content, so nothing about it or its project is shown on no authority.
//
// The question is released with or without a draft, and the reply and the cited
// sources while the request holds one, only if it still matches its digest. All
// of it only if its time bounds still hold after the commit (releaseStands).
func (s *Store) GetReplyPreviewFor(ctx context.Context, requestID, signer string) (ReplyPreview, error) {
	var out ReplyPreview
	var until time.Time
	err := s.onRequest(ctx, requestID, signer, partyRecipient, fenceBounded, func(ctx context.Context, tx pgx.Tx, p *Project, r *requestRow, now time.Time) error {
		out, until = ReplyPreview{}, time.Time{}
		live := isOpenState(r.state) || r.state == RequestStateCompleted
		var ev AccessEvidence
		if live {
			var err error
			if ev, _, err = s.holdAuthority(ctx, tx, p, r, signer, now); err != nil {
				return err
			}
		}
		if r.state == RequestStateAuthorityLost {
			out = ReplyPreview{Request: r.authorityLostView(), AuthorityLost: true,
				Project: ProjectFacts{ID: p.ID, OwnerPrincipal: p.OwnerPrincipal}}
			return nil
		}
		if !live {
			return ErrRequestClosed
		}
		out.Request = r.view(now)
		out.Request.Evidence = ev
		out.Project = ProjectFacts{ID: p.ID, Title: p.Title, OwnerPrincipal: p.OwnerPrincipal, OwnerTenant: p.OwnerTenant,
			AuthorityRevision: p.AuthorityRevision, Archived: p.ArchivedAt != nil}
		question, err := r.storedQuestion(now)
		if err != nil {
			return err
		}
		reply, err := readReply(ctx, tx, r, now)
		if err != nil {
			return err
		}
		if reply != nil {
			if out.Cited, err = s.citedSources(ctx, tx, p, r, reply.Citations, now); err != nil {
				return err
			}
			out.Request.Reply, out.Request.ReplyDigest = reply, reply.Digest
		}
		out.Request.Question = question
		if question == "" && reply == nil {
			return nil
		}
		until, err = s.snapshotAhead(ctx, tx, p, r.sender, r.snapshot)
		return err
	})
	if err != nil {
		return ReplyPreview{}, err
	}
	if out.Request.Reply != nil {
		if err := replyMatches(out.Request, *out.Request.Reply); err != nil {
			return ReplyPreview{}, err
		}
	}
	if out.Request.Question != "" || out.Request.Reply != nil {
		if err := s.releaseStands(out.Request.Evidence, until); err != nil {
			return ReplyPreview{}, err
		}
	}
	return out, nil
}

// ApproveReply completes a request on the recipient's word for the draft with
// expectedReplyDigest: the stored digest, the one recomputed from the stored
// reply and the expected one have to be equal, R has to hold, and the text is
// screened and the citations verified again. A repeat with the same digest
// replays. The answer carries no content.
func (s *Store) ApproveReply(ctx context.Context, requestID, signer, expectedReplyDigest string) (Request, error) {
	if !replyDigestRe.MatchString(expectedReplyDigest) {
		return Request{}, ErrInvalid
	}
	return s.step(ctx, requestID, signer, nil, func(ctx context.Context, tx pgx.Tx, p *Project, r *requestRow, ev AccessEvidence, now time.Time) (Request, error) {
		eff := r.effective(now)
		switch {
		case eff == RequestStateAwaitingApproval, eff == RequestStateCompleted:
		case isOpenState(eff):
			return Request{}, ErrStateConflict
		default:
			return Request{}, ErrRequestClosed
		}
		reply, err := readReply(ctx, tx, r, now)
		if err != nil {
			return Request{}, err
		}
		if eff == RequestStateCompleted {
			// A reply deleted by time can no longer be compared.
			if reply == nil || reply.Digest != expectedReplyDigest {
				return Request{}, ErrRequestClosed
			}
		} else if reply == nil {
			return Request{}, errors.New("collab: a draft awaiting approval has no reply")
		}
		if err := replyMatches(r.view(now), *reply); err != nil {
			return Request{}, err
		}
		if reply.Digest != expectedReplyDigest {
			return Request{}, ErrDigestMismatch
		}
		if eff == RequestStateCompleted {
			out := r.view(now)
			out.ReplyDigest, out.Evidence, out.Replayed = reply.Digest, ev, true
			return out, nil
		}
		if err := screenReply(reply.Text); err != nil {
			return Request{}, err
		}
		if _, err := s.citedSources(ctx, tx, p, r, reply.Citations, now); err != nil {
			return Request{}, err
		}
		next, err := updateRequest(ctx, tx, r, `state = 'completed', reply_approved_at = $4, ended_at = $4,
			lease_expires_at = NULL, claim_key = NULL`, now)
		if err != nil {
			return Request{}, err
		}
		if err := s.appendEvent(ctx, tx, p, "request_completed", r.recipient, r.sender,
			map[string]any{"request_id": r.id, "claim_fence": r.claimFence}); err != nil {
			return Request{}, err
		}
		out := next.view(now)
		out.ReplyDigest, out.Evidence = reply.Digest, ev
		return out, nil
	})
}

// RejectReply deletes the draft with expectedReplyDigest and puts its request
// back to pending, without a lease, claim key or start time: the next claim,
// under whatever key, has a new fence. It only takes content away, so it needs
// no membership, grant, role or snapshot, runs no R and works in an archived
// project.
func (s *Store) RejectReply(ctx context.Context, requestID, signer, expectedReplyDigest string) (Request, error) {
	if !replyDigestRe.MatchString(expectedReplyDigest) {
		return Request{}, ErrInvalid
	}
	var out Request
	err := s.onRequest(ctx, requestID, signer, partyRecipient, fenceDeescalate, func(ctx context.Context, tx pgx.Tx, p *Project, r *requestRow, now time.Time) error {
		out = Request{}
		switch eff := r.effective(now); {
		case eff == RequestStateAwaitingApproval:
		case isOpenState(eff):
			return ErrStateConflict
		default:
			return ErrRequestClosed
		}
		// The stored digest alone: a draft that no longer matches it can still
		// be thrown away.
		var digest *string
		if err := tx.QueryRow(ctx, `SELECT reply_digest FROM collab_requests WHERE id = $1 AND project_id = $2`,
			r.id, p.ID).Scan(&digest); err != nil {
			return fmt.Errorf("collab: read reply digest: %w", err)
		}
		if deref(digest) != expectedReplyDigest {
			return ErrDigestMismatch
		}
		next, err := updateRequest(ctx, tx, r, `state = 'pending', lease_expires_at = NULL, claim_key = NULL, started_at = NULL,
			reply_outcome = NULL, reply_text = NULL, reply_citations = NULL, reply_digest = NULL`)
		if err != nil {
			return err
		}
		out = next.view(now)
		return s.appendEvent(ctx, tx, p, "request_reply_rejected", r.recipient, r.sender,
			map[string]any{"request_id": r.id, "claim_fence": r.claimFence})
	})
	if err != nil {
		return Request{}, err
	}
	return out, nil
}
