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
	"time"
)

// Types, limits, states and service interfaces of the question inbox
// (mctl-api#1232). A Store built WithInbox implements both interfaces.

// Fixed request limits. They are never per-record fields.
const (
	MaxQuestionBytes              = 4096
	MaxReplyBytes                 = 32 << 10
	MaxReplyCitations             = 20
	MaxInboxPage                  = 50
	MinRequestDeadline            = 5 * time.Minute
	MaxRequestDeadline            = 72 * time.Hour
	DefaultRequestDeadline        = 24 * time.Hour
	RequestClaimLease             = 15 * time.Minute
	RequestRunningLease           = 60 * time.Minute
	MaxRequestHop                 = 2
	MaxOpenRequestsPerSender      = 3  // per sender and project
	MaxOpenRequestsPerProject     = 20 // per project
	MaxAsksPerSenderPerDay        = 30 // per sender and project, rolling 24h
	MaxActiveClaimsPerRecipient   = 3  // claimed or running, per recipient and project
	RequestContentRetention       = 30 * 24 * time.Hour
	RequestAttestationOwnerAnswer = "owner_approved_text"
)

// Stored request states.
const (
	RequestStatePending          = "pending"
	RequestStateClaimed          = "claimed"
	RequestStateRunning          = "running"
	RequestStateAwaitingApproval = "awaiting_approval"
	RequestStateCompleted        = "completed"
	RequestStateRefused          = "refused"
	RequestStateCancelled        = "cancelled"
	RequestStateAuthorityLost    = "authority_lost"
)

// Effective states derived on read, never stored; StateExpired is the third.
const (
	RequestStateUnavailable    = "unavailable"
	RequestStateOutcomeUnknown = "outcome_unknown"
)

// Reasons a recipient may refuse with. There is no free text.
const (
	RefusalDeclined    = "declined"
	RefusalOutOfScope  = "out_of_scope"
	RefusalUnavailable = "unavailable"
)

// Reply outcomes.
const (
	OutcomeAnswered             = "answered"
	OutcomeInsufficientEvidence = "insufficient_evidence"
)

// AskInput asks the project owner one question.
type AskInput struct {
	ProjectID      string
	Sender         string
	SnapshotID     string
	Question       string
	Deadline       time.Duration
	IdempotencyKey string
}

// ClaimInput claims a pending request.
type ClaimInput struct {
	RequestID      string
	Recipient      string
	IdempotencyKey string
}

// ReplyInput stages a reply for the recipient's approval.
type ReplyInput struct {
	RequestID  string
	Recipient  string
	ClaimFence int64
	Outcome    string
	Text       string
	Citations  []Citation
}

// Reply is a staged or approved reply.
type Reply struct {
	Outcome    string
	Text       string
	Citations  []Citation
	Digest     string
	ApprovedAt *time.Time
}

// Request is one question and its lifecycle.
type Request struct {
	ID                 string
	ProjectID          string
	SenderPrincipal    string
	RecipientPrincipal string
	State              string
	EffectiveState     string
	Reason             string
	Snapshot           SnapshotRef
	Hop                int
	ClaimFence         int64
	CreatedAt          time.Time
	Deadline           time.Time
	RecipientListedAt  *time.Time
	ClaimedAt          *time.Time
	StartedAt          *time.Time
	LeaseExpiresAt     *time.Time
	EndedAt            *time.Time
	Question           string // sender, or recipient on claim, start and preview
	Reply              *Reply // sender only when completed; recipient in preview
	// ReplyDigest comes with a released reply, and without one in the answers
	// of reply staging and approval.
	ReplyDigest string
	Evidence    AccessEvidence
	Replayed    bool
}

// RequestList is one inbox page.
type RequestList struct {
	Items     []Request
	Truncated bool
}

// ReplyPreview is what the reply decide page shows the recipient.
type ReplyPreview struct {
	Request       Request
	Project       ProjectFacts
	Cited         []Source
	AuthorityLost bool
}

// InboxService is the bearer-token surface of the inbox. It cannot approve a
// reply.
type InboxService interface {
	Ask(ctx context.Context, in AskInput) (Request, error)
	RequestStatus(ctx context.Context, requestID, caller string) (Request, error)
	Inbox(ctx context.Context, recipient string) (RequestList, error) // metadata only
	Claim(ctx context.Context, in ClaimInput) (Request, error)
	StartRequest(ctx context.Context, requestID, recipient string, fence int64) (Request, error)
	StageReply(ctx context.Context, in ReplyInput) (Request, error)
	RefuseRequest(ctx context.Context, requestID, recipient, reason string) (Request, error)
	CancelRequest(ctx context.Context, requestID, sender string) (Request, error)
}

// ReplyApprovalService is the decide-page surface of replies.
type ReplyApprovalService interface {
	GetReplyPreviewFor(ctx context.Context, requestID, signer string) (ReplyPreview, error)
	ApproveReply(ctx context.Context, requestID, signer, expectedReplyDigest string) (Request, error)
	RejectReply(ctx context.Context, requestID, signer, expectedReplyDigest string) (Request, error)
}
