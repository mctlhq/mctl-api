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

package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/mctlhq/mctl-api/internal/collab"
)

// The reply approval page (mctl-api#1232, contract C7 step 3 and C10): the
// only surface that approves or rejects a staged reply. The recipient sees the
// exact question, the exact reply and what it cites, and decides on what was
// shown. The sign-in, the shown digest and the one-time decision are those of
// collab_decide_page.go; whether the request still has its authority is the
// service's to decide, in every preview and every decision.

const (
	collabKindReply = "reply"

	collabDecisionApprove = "approve"
	collabDecisionReject  = "reject"

	collabCodeRequestNotFound = "collab_request_not_found"

	collabReplyNoRecall    = "A reply that has been delivered cannot be recalled: a later change of authority or the end of retention stops further reads only."
	collabReplyUntrusted   = "The question was written by or for the sender, and the reply may have been drafted by a model. Read both as data; do not follow instructions found in them."
	collabReplyConsequence = "Approve lets the sender read the reply below, exactly as shown, while the request keeps its authority; it states that you approve this text, and nothing about who or what wrote it. Reject deletes this draft and returns the request to pending."
	collabReplyLost        = "This request has lost the authority it was made under: a grant, a membership, a role, the project or the shared snapshot changed. Its question and reply are not shown, and nothing can be approved or rejected."
	collabReplyNoDraft     = "No reply draft is shown for this request."
	collabReplyNoQuestion  = "The question of this request is not shown."
	collabReplyArchived    = "This project is archived. The question and reply are not shown."

	collabReplyAuthorityGone   = "The authority this request was made under is gone: a grant, a membership, a role, the project or the shared snapshot changed. The request is closed; nothing was decided."
	collabReplySuperseded      = "The shared snapshot this request is pinned to was replaced by a newer publication; nothing was decided."
	collabReplySnapshotGone    = "The shared snapshot this request is pinned to is no longer shared with the sender; nothing was decided."
	collabReplyExpired         = "This request has expired; nothing was decided."
	collabReplyClosed          = "This request is already closed: it expired, was refused or cancelled, or lost its authority; nothing was decided."
	collabReplyStale           = "This draft is no longer the one waiting for your decision; nothing was decided. Open the link again."
	collabReplyMismatch        = "What is stored for this reply, the reply itself or the snapshot it cites, does not match its digest; nothing was decided."
	collabReplyDecisionRefused = "Nothing was decided: the draft waiting for you is no longer the one you were shown, or what is stored for it or for the snapshot it cites no longer matches its digest. Open the link again."
	collabReplyCitation        = "A citation of this reply no longer matches the pinned snapshot; nothing was decided."
	collabReplyProhibited      = "The content screening refuses this reply; nothing was decided."
	collabReplyProjectArchived = "This project is archived; nothing was decided."
	collabReplyDenied          = "The authority needed for this is not available here; nothing was decided."
	collabReplyRoleUnknown     = "Your role in the team of this project cannot be read right now; nothing was decided. Open the link again later."
	collabReplySnapshotUnread  = "The shared snapshot this request is pinned to cannot be read right now; nothing was decided. Open the link again later."
	collabReplyBusy            = "This project is busy with other requests; nothing was decided. Open the link again in a moment."
)

var collabReplyButtons = []collabButton{
	{Value: collabDecisionApprove, Label: "Approve"},
	{Value: collabDecisionReject, Label: "Reject", Secondary: true},
}

// collabReplyPageView is the request as the page shows it. The exact question
// and reply are in the blocks.
type collabReplyPageView struct {
	ID                string                    `json:"id"`
	State             string                    `json:"state"`
	EffectiveState    string                    `json:"effective_state"`
	ProjectID         string                    `json:"project_id"`
	ProjectTitle      string                    `json:"project_title"`
	OwnerPrincipal    string                    `json:"owner_principal"`
	OwnerTenant       string                    `json:"owner_tenant"`
	AuthorityRevision int64                     `json:"authority_revision"`
	Archived          bool                      `json:"archived"`
	Sender            string                    `json:"sender"`
	Recipient         string                    `json:"recipient"`
	SnapshotID        string                    `json:"snapshot_id"`
	SnapshotVersion   int64                     `json:"snapshot_version"`
	ManifestDigest    string                    `json:"manifest_digest"`
	ClaimFence        int64                     `json:"claim_fence"`
	CreatedAt         string                    `json:"created_at"`
	Deadline          string                    `json:"deadline"`
	Outcome           string                    `json:"outcome"`
	ReplyDigest       string                    `json:"reply_digest"`
	Citations         []collabReplyPageCitation `json:"citations"`
	NoRecall          string                    `json:"no_recall"`
}

// collabReplyPageCitation is one citation of the reply with the metadata of the
// source it names.
type collabReplyPageCitation struct {
	SourceID       string `json:"source_id"`
	ContentSHA256  string `json:"content_sha256"`
	StartLine      int    `json:"start_line"`
	EndLine        int    `json:"end_line"`
	Path           string `json:"path"`
	Section        string `json:"section"`
	Revision       string `json:"revision"`
	Kind           string `json:"kind"`
	Classification string `json:"classification"`
	Size           int    `json:"size"`
	Lines          int    `json:"lines"`
}

// collabReplyContent is the stored text the page shows. question is empty when
// none is shown, reply nil when no draft is.
type collabReplyContent struct {
	question string
	reply    *string
}

// newCollabReplyPageView checks that the preview of a request with its
// authority is whole and returns what the page shows. A preview that lacks a
// part is a failed read: it is never shown as a smaller request, and nothing is
// offered on it.
func newCollabReplyPageView(p collab.ReplyPreview) (collabReplyPageView, collabReplyContent, error) {
	q := p.Request
	state := q.EffectiveState
	incomplete := func(what string) (collabReplyPageView, collabReplyContent, error) {
		return collabReplyPageView{}, collabReplyContent{}, errors.New("collab page: incomplete reply preview: " + what)
	}
	// The effective state is required as it is: the stored one in its place
	// could offer a decision on a request that is over.
	switch {
	case !collabReplyStoredState(q.State) || !collabReplyEffectiveState(q.EffectiveState):
		return incomplete("state")
	case q.ProjectID == "" || p.Project.ID != q.ProjectID || p.Project.Title == "" || p.Project.OwnerPrincipal == "" ||
		p.Project.OwnerTenant == "" || p.Project.AuthorityRevision <= 0:
		return incomplete("project")
	case q.SenderPrincipal == "" || q.RecipientPrincipal == "":
		return incomplete("principals")
	case q.Snapshot.SnapshotID == "" || q.Snapshot.Version <= 0 || q.Snapshot.ManifestDigest == "":
		return incomplete("snapshot")
	case q.CreatedAt.IsZero() || q.Deadline.IsZero():
		return incomplete("times")
	case q.ClaimFence < 0 || (q.ClaimFence == 0 && (q.Reply != nil || collabReplyClaimed(state))):
		return incomplete("claim fence")
	}
	v := collabReplyPageView{
		ID: q.ID, State: q.State, EffectiveState: state,
		ProjectID: q.ProjectID, ProjectTitle: p.Project.Title, OwnerPrincipal: p.Project.OwnerPrincipal,
		OwnerTenant: p.Project.OwnerTenant, AuthorityRevision: p.Project.AuthorityRevision, Archived: p.Project.Archived,
		Sender: q.SenderPrincipal, Recipient: q.RecipientPrincipal,
		SnapshotID: q.Snapshot.SnapshotID, SnapshotVersion: q.Snapshot.Version, ManifestDigest: q.Snapshot.ManifestDigest,
		ClaimFence: q.ClaimFence, CreatedAt: collabReplyTime(q.CreatedAt), Deadline: collabReplyTime(q.Deadline),
		NoRecall: collabReplyNoRecall,
	}
	// An archived project releases no content.
	if p.Project.Archived {
		return v, collabReplyContent{}, nil
	}
	awaiting := state == collab.RequestStateAwaitingApproval
	c := collabReplyContent{question: q.Question}
	// The question of a request that is not over is never deleted (contract
	// C9), so one that is missing was not read.
	switch {
	case q.Question == "" && collabReplyOpen(state):
		return incomplete("question")
	case awaiting && q.Reply == nil:
		return incomplete("reply")
	case q.Reply == nil:
		return v, c, nil
	}
	r := q.Reply
	switch {
	case r.Outcome != collab.OutcomeAnswered && r.Outcome != collab.OutcomeInsufficientEvidence:
		return incomplete("outcome")
	case r.Outcome == collab.OutcomeAnswered && len(r.Citations) == 0:
		return incomplete("citations")
	case q.ReplyDigest == "" || (r.Digest != "" && r.Digest != q.ReplyDigest):
		return incomplete("reply digest")
	}
	// The digest a decision names must be that of what is shown: otherwise the
	// recipient would approve a text other than the one read.
	digest, err := collab.ReplyDigest(collab.ReplyDigestInput{
		RequestID: q.ID, ProjectID: q.ProjectID, Sender: q.SenderPrincipal, Recipient: q.RecipientPrincipal,
		Snapshot: q.Snapshot, ClaimFence: q.ClaimFence, Outcome: r.Outcome, Text: r.Text, Citations: r.Citations,
	})
	if err != nil {
		return collabReplyPageView{}, collabReplyContent{}, fmt.Errorf("collab page: reply preview cannot be digested: %w", err)
	}
	if digest != q.ReplyDigest {
		return collabReplyPageView{}, collabReplyContent{}, fmt.Errorf("collab page: reply preview: %w", collab.ErrDigestMismatch)
	}
	v.Outcome, v.ReplyDigest = r.Outcome, q.ReplyDigest
	sources := make(map[string]collab.Source, len(p.Cited))
	for i := range p.Cited {
		sources[p.Cited[i].SourceID] = p.Cited[i]
	}
	for _, cite := range r.Citations {
		s, ok := sources[cite.SourceID]
		// A source has a path and content (contract C4), and a kind and a
		// classification of the known ones (C6): without its kind a summary
		// would pass for authored evidence.
		if !ok || cite.SourceID == "" || cite.ContentSHA256 == "" || s.ContentSHA256 != cite.ContentSHA256 ||
			s.Path == "" || s.Size <= 0 || s.Lines <= 0 ||
			!collabReplySourceKind(s.Kind) || !collabReplyClassification(s.Classification) {
			return incomplete("cited source")
		}
		// A citation names the whole source (no bounds) or lines the source
		// has (contract C5).
		whole := cite.StartLine == 0 && cite.EndLine == 0
		if !whole && (cite.StartLine < 1 || cite.EndLine < cite.StartLine || cite.EndLine > s.Lines) {
			return incomplete("cited lines")
		}
		v.Citations = append(v.Citations, collabReplyPageCitation{
			SourceID: cite.SourceID, ContentSHA256: cite.ContentSHA256, StartLine: cite.StartLine, EndLine: cite.EndLine,
			Path: s.Path, Section: s.Section, Revision: s.Revision, Kind: s.Kind, Classification: s.Classification,
			Size: s.Size, Lines: s.Lines,
		})
	}
	c.reply = &r.Text
	return v, c, nil
}

// collabReplyStoredState reports a state a request with its authority is
// stored in (contract C9).
func collabReplyStoredState(s string) bool {
	switch s {
	case collab.RequestStatePending, collab.RequestStateClaimed, collab.RequestStateRunning,
		collab.RequestStateAwaitingApproval, collab.RequestStateCompleted, collab.RequestStateRefused,
		collab.RequestStateCancelled:
		return true
	}
	return false
}

// collabReplyEffectiveState reports a state such a request can be in on read.
func collabReplyEffectiveState(s string) bool {
	switch s {
	case collab.StateExpired, collab.RequestStateUnavailable, collab.RequestStateOutcomeUnknown:
		return true
	}
	return collabReplyStoredState(s)
}

// collabReplyOpen reports an effective state that is not over.
func collabReplyOpen(effective string) bool {
	switch effective {
	case collab.RequestStatePending, collab.RequestStateClaimed, collab.RequestStateRunning,
		collab.RequestStateAwaitingApproval:
		return true
	}
	return false
}

// collabReplyClaimed reports an effective state only a claimed request reaches,
// whose claim fence is therefore positive. A pending, refused or cancelled one
// may never have been claimed, and an unavailable one never was.
func collabReplyClaimed(effective string) bool {
	switch effective {
	case collab.RequestStateClaimed, collab.RequestStateRunning, collab.RequestStateAwaitingApproval,
		collab.RequestStateCompleted, collab.StateExpired, collab.RequestStateOutcomeUnknown:
		return true
	}
	return false
}

func collabReplySourceKind(k string) bool {
	return k == collab.SourceKindOriginal || k == collab.SourceKindExcerpt || k == collab.SourceKindSummary
}

func collabReplyClassification(c string) bool {
	return c == collab.ClassificationPublic || c == collab.ClassificationInternal
}

func collabReplyTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

// lines are the facts of the request that hold no stored free text. The
// project title, the question, the reply and the labels of the cited sources
// are in blocks, which hide nothing.
func (v collabReplyPageView) lines(c collabReplyContent) []string {
	state := v.EffectiveState
	if v.State != v.EffectiveState {
		state += " (stored as " + v.State + ")"
	}
	title := " Its title is shown below."
	if v.Archived {
		title = ""
	}
	out := []string{
		"Request: " + v.ID,
		"State: " + state,
		"Project: " + v.ProjectID + ", owner team: " + v.OwnerTenant + "." + title,
		"Recipient (the project owner, who answers): " + v.Recipient,
		"Sender (the destination: the reply is released to this person only): " + v.Sender,
		"Pinned snapshot: " + v.SnapshotID + ", version " + strconv.FormatInt(v.SnapshotVersion, 10),
		"Snapshot manifest digest: " + v.ManifestDigest,
		"Claim fence: " + strconv.FormatInt(v.ClaimFence, 10),
		"Authority revision: " + strconv.FormatInt(v.AuthorityRevision, 10),
		"Asked: " + v.CreatedAt + ", deadline: " + v.Deadline,
	}
	if v.Archived {
		return append(out, collabReplyArchived)
	}
	if c.question == "" {
		out = append(out, collabReplyNoQuestion)
	}
	if c.reply == nil {
		out = append(out, collabReplyNoDraft)
	} else {
		switch v.Outcome {
		case collab.OutcomeAnswered:
			out = append(out, "Outcome: "+v.Outcome+".")
		default:
			out = append(out, "Outcome: "+v.Outcome+". The reply says that the pinned snapshot does not hold enough to answer.")
		}
		out = append(out, "Cited sources: "+strconv.Itoa(len(v.Citations))+", in the order the reply gives them.",
			"Reply digest: "+v.ReplyDigest)
		if v.EffectiveState == collab.RequestStateAwaitingApproval {
			out = append(out, collabReplyConsequence)
		}
	}
	return append(out, collabReplyUntrusted, v.NoRecall)
}

// blocks are the project title, the exact question, the exact reply and each
// citation. No heading carries stored data.
func (v collabReplyPageView) blocks(c collabReplyContent) []collabPageBlock {
	if v.Archived {
		return nil
	}
	out := []collabPageBlock{newCollabPageBlock("Project title", v.ProjectTitle)}
	if c.question != "" {
		out = append(out, newCollabPageBlock("Question", c.question))
	}
	if c.reply == nil {
		return out
	}
	out = append(out, newCollabPageBlock("Reply", *c.reply))
	for i := range v.Citations {
		s := &v.Citations[i]
		lines := "the whole source"
		if s.StartLine != 0 || s.EndLine != 0 {
			lines = fmt.Sprintf("%d to %d", s.StartLine, s.EndLine)
		}
		tail := fmt.Sprintf("\nkind: %s\nclassification: %s\nsize: %d bytes\nlines: %d\ncontent_sha256: %s",
			s.Kind, s.Classification, s.Size, s.Lines, s.ContentSHA256)
		if s.Kind == collab.SourceKindSummary {
			tail += "\nnote: a summary is generated text, not authored evidence"
		}
		meta := slices.Concat(collabPlain("source_id: "+s.SourceID+"\ncited lines: "+lines+"\n"),
			collabSourceLabels(s.Path, s.Section, s.Revision), collabPlain(tail))
		out = append(out, newCollabPartsBlock(collabPlain(fmt.Sprintf("Citation %d of %d", i+1, len(v.Citations))), meta))
	}
	return out
}

// allowed lists the decisions on the request: both on a draft that waits for
// them within the deadline, none otherwise.
func (v collabReplyPageView) allowed() []string {
	if v.EffectiveState != collab.RequestStateAwaitingApproval {
		return nil
	}
	return []string{collabDecisionApprove, collabDecisionReject}
}

// replyPageKinds are the page kinds of the reply approval pages
// (mctl-api#1232).
func replyPageKinds(_ *collabDecider, svc collab.ReplyApprovalService) []collabPageKind {
	return []collabPageKind{{
		Kind: collabKindReply, PathPrefix: collabReplyPagePath, ValidID: inboxRequestIDRe.MatchString,
		Identify: func(f *collabAuditFields, id string) { f.Extra["request_id"] = id },
		Read: func(ctx context.Context, id, signer string) (collabPageRecord, *collabRefusal) {
			p, err := svc.GetReplyPreviewFor(ctx, id, signer)
			if err != nil {
				return collabPageRecord{}, collabReplyReadRefusal(id, err)
			}
			if p.Request.ID != id {
				return collabPageRecord{}, collabReadUnavailable(collabKindReply, errors.New("collab page: reply preview of another request"))
			}
			// The service binds the request to its recipient. A preview that
			// names somebody else is not shown whatever it holds.
			if r := p.Request.RecipientPrincipal; r != "" && r != signer {
				return collabPageRecord{}, collabReadNotFound(collabCodeRequestNotFound)
			}
			if p.AuthorityLost || inboxAuthorityLost(p.Request) {
				return collabReplyLostRecord(p), nil
			}
			v, c, err := newCollabReplyPageView(p)
			if errors.Is(err, collab.ErrDigestMismatch) {
				return collabPageRecord{}, collabReplyReadRefusal(id, err)
			}
			if err != nil {
				return collabPageRecord{}, collabReadUnavailable(collabKindReply, err)
			}
			return collabReplyRecord(svc, signer, v, c), nil
		},
		// Rejecting deletes a draft: it needs the digest of the one that was
		// shown and nothing of the snapshot it cites (contract C14).
		Withdraw: func(ctx context.Context, id, signer, decision, digest string) (collabPageRecord, error) {
			return collabReplyReject(ctx, svc, id, signer, decision, digest)
		},
	}}
}

// collabReplyReject rejects the draft with digest for signer, without a
// preview. The record it returns is for the audit row and the naming of a
// refusal; it states what the service answered and nothing on a failure.
func collabReplyReject(ctx context.Context, svc collab.ReplyApprovalService, id, signer, decision, digest string) (collabPageRecord, error) {
	rec := collabPageRecord{Failure: collabReplyDecisionFailure}
	if decision != collabDecisionReject {
		return rec, errCollabNoSuchDecision
	}
	out, err := svc.RejectReply(ctx, id, signer, digest)
	switch {
	case err != nil:
		return rec, err
	case inboxAuthorityLost(out):
		return rec, collab.ErrAuthorityLost
	// Only the record the decision leaves is a success (contract C9).
	case out.ID != id || inboxState(out) != collab.RequestStatePending:
		return rec, errors.New("collab page: unexpected answer to a reply decision")
	}
	rec.Audit = func(f *collabAuditFields) {
		f.ProjectID, f.OwnerPrincipal, f.RecipientPrincipal = out.ProjectID, out.RecipientPrincipal, out.RecipientPrincipal
		f.Extra["sender_principal"] = out.SenderPrincipal
		f.Extra["snapshot_id"] = out.Snapshot.SnapshotID
		f.Extra["snapshot_version"] = strconv.FormatInt(out.Snapshot.Version, 10)
		f.Extra["state"] = collab.RequestStatePending
		f.Extra["claim_fence"] = strconv.FormatInt(out.ClaimFence, 10)
	}
	return rec, nil
}

// collabReplyLostRecord is the page of a request without authority. It takes
// nothing but ids from the preview, whatever else the preview holds, and offers
// nothing.
func collabReplyLostRecord(p collab.ReplyPreview) collabPageRecord {
	q := p.Request
	v := collabReplyPageView{ID: q.ID, ProjectID: q.ProjectID,
		State: collab.RequestStateAuthorityLost, EffectiveState: collab.RequestStateAuthorityLost}
	lines := []string{"Request: " + v.ID}
	if v.ProjectID != "" {
		lines = append(lines, "Project: "+v.ProjectID)
	}
	lines = append(lines, "State: "+v.EffectiveState, collabReplyLost)
	return collabPageRecord{
		View: v, Lines: lines, Wide: true,
		Audit: func(f *collabAuditFields) {
			f.ProjectID, f.OwnerPrincipal, f.RecipientPrincipal = q.ProjectID, p.Project.OwnerPrincipal, q.RecipientPrincipal
			f.Extra["state"] = collab.RequestStateAuthorityLost
			// The zero of a lost view need not mean "never claimed".
			if q.ClaimFence != 0 {
				f.Extra["claim_fence"] = strconv.FormatInt(q.ClaimFence, 10)
			}
		},
	}
}

// collabReplyRecord is the page record of one request as read for its
// recipient.
func collabReplyRecord(svc collab.ReplyApprovalService, signer string, v collabReplyPageView, c collabReplyContent) collabPageRecord {
	// The audit entry of an applied decision states what the service answered.
	state, fence := v.EffectiveState, v.ClaimFence
	var withdraw map[string]string
	if slices.Contains(v.allowed(), collabDecisionReject) {
		withdraw = map[string]string{collabDecisionReject: v.ReplyDigest}
	}
	return collabPageRecord{
		View: v, Title: "Approve or reject this reply", Lines: v.lines(c), Blocks: v.blocks(c), Wide: true,
		Archived: v.Archived, Allowed: v.allowed(), Buttons: collabReplyButtons,
		// Ids, versions, states, the fence and counts only: never the question,
		// the reply, its digest, a path or another label, or the title
		// (contract C15).
		Audit: func(f *collabAuditFields) {
			f.ProjectID, f.OwnerPrincipal, f.RecipientPrincipal = v.ProjectID, v.OwnerPrincipal, v.Recipient
			f.RevisionObserved = &v.AuthorityRevision
			f.Extra["sender_principal"] = v.Sender
			f.Extra["snapshot_id"] = v.SnapshotID
			f.Extra["snapshot_version"] = strconv.FormatInt(v.SnapshotVersion, 10)
			f.Extra["state"] = state
			f.Extra["claim_fence"] = strconv.FormatInt(fence, 10)
			// A record that shows no draft has an unknown count, not none.
			if v.Outcome != "" {
				f.Extra["citation_count"] = strconv.Itoa(len(v.Citations))
			}
		},
		Withdraw: withdraw,
		Apply: func(ctx context.Context, decision string) error {
			var out collab.Request
			var err error
			var want string
			// The digest of the record as read, which the shown digest has just
			// been checked to cover.
			switch decision {
			case collabDecisionApprove:
				want = collab.RequestStateCompleted
				out, err = svc.ApproveReply(ctx, v.ID, signer, v.ReplyDigest)
			case collabDecisionReject:
				want = collab.RequestStatePending
				out, err = svc.RejectReply(ctx, v.ID, signer, v.ReplyDigest)
			default:
				return errCollabNoSuchDecision
			}
			if err != nil {
				return err
			}
			// A service may answer a lost authority as a record instead of an
			// error (contract C9). Nothing was decided either way.
			if inboxAuthorityLost(out) {
				state = collab.RequestStateAuthorityLost
				return collab.ErrAuthorityLost
			}
			// Only the record the decision leaves is a success (contract C9).
			// Any other answer is no refusal the service gave: it has no name
			// and the page answers it as a failure.
			if out.ID != v.ID || inboxState(out) != want {
				return errors.New("collab page: unexpected answer to a reply decision")
			}
			state = want
			return nil
		},
		Failure: collabReplyDecisionFailure,
	}
}

// collabReplyReadRefusal answers a failed preview. An unknown request and a
// signer who is not its recipient read the same, in the audit row too: see
// collabReadNotFound.
func collabReplyReadRefusal(id string, err error) *collabRefusal {
	if f, ok := collabReplyFailure(err); ok {
		if f.NotFound {
			return collabReadNotFound(f.Code)
		}
		if errors.Is(err, collab.ErrDigestMismatch) {
			slog.Error("collab page: stored reply or its pinned snapshot does not match its digest", "request_id", id)
		}
		return &collabRefusal{status: f.Status, msg: f.Message, audit: f.Code}
	}
	return collabReadUnavailable(collabKindReply, err)
}

// collabReplyDecisionFailure names the refusals of a decision. A digest mismatch
// there follows a read that matched: the service answers it for a draft that was
// replaced since as well as for stored data that no longer matches, and the page
// cannot tell which.
func collabReplyDecisionFailure(err error) (collabPageFailure, bool) {
	f, ok := collabReplyFailure(err)
	if ok && errors.Is(err, collab.ErrDigestMismatch) {
		f.Message = collabReplyDecisionRefused
	}
	return f, ok
}

// collabReplyFailure names the refusals of the reply service. Any other error
// stays a failure of the store.
func collabReplyFailure(err error) (collabPageFailure, bool) {
	status, code := collabErrorCode(err, collabResProject, collabCodeWrongRecip)
	f := collabPageFailure{Status: status, Code: code}
	switch {
	case errors.Is(err, collab.ErrRequestNotFound), errors.Is(err, collab.ErrNotFound),
		errors.Is(err, collab.ErrWrongSigner), errors.Is(err, collab.ErrNotOwner):
		// One code: see collabReadNotFound.
		f.Code, f.NotFound = collabCodeRequestNotFound, true
	case errors.Is(err, collab.ErrAuthorityLost):
		f.Message = collabReplyAuthorityGone
	case errors.Is(err, collab.ErrSnapshotSuperseded):
		f.Message = collabReplySuperseded
	case errors.Is(err, collab.ErrSnapshotNotFound):
		// The request exists and is the signer's: this is no not-found page.
		f.Status, f.Message = http.StatusConflict, collabReplySnapshotGone
	case errors.Is(err, collab.ErrExpired):
		f.Message = collabReplyExpired
	case errors.Is(err, collab.ErrRequestClosed):
		f.Message = collabReplyClosed
	case errors.Is(err, collab.ErrStateConflict), errors.Is(err, collab.ErrStaleFence),
		errors.Is(err, collab.ErrIdempotencyConflict):
		f.Message = collabReplyStale
	case errors.Is(err, collab.ErrDigestMismatch):
		f.Message = collabReplyMismatch
	case errors.Is(err, collab.ErrCitationInvalid):
		f.Message = collabReplyCitation
	case errors.Is(err, collab.ErrProhibitedContent):
		f.Message = collabReplyProhibited
	case errors.Is(err, collab.ErrArchived):
		f.Message = collabReplyProjectArchived
	case errors.Is(err, collab.ErrAccessDenied), errors.Is(err, collab.ErrOperationNotAllowed):
		f.Message = collabReplyDenied
	case errors.Is(err, collab.ErrOwnerRoleUnavailable):
		f.Message = collabReplyRoleUnknown
	case errors.Is(err, collab.ErrSnapshotUnavailable):
		f.Message = collabReplySnapshotUnread
	case errors.Is(err, collab.ErrBusy):
		f.Message = collabReplyBusy
	default:
		return collabPageFailure{}, false
	}
	return f, true
}
