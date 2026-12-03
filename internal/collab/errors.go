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
	"errors"
	"fmt"
)

// Typed refusals. Any other error is a database or environment failure and is
// never one of these.
var (
	ErrInvalid                 = errors.New("collab: invalid argument")
	ErrNotFound                = errors.New("collab: not found")
	ErrNotOwner                = errors.New("collab: not the project owner")
	ErrWrongSigner             = errors.New("collab: wrong signer")
	ErrStateConflict           = errors.New("collab: state conflict")
	ErrExpired                 = errors.New("collab: expired")
	ErrArchived                = errors.New("collab: project archived")
	ErrSelfInvitation          = errors.New("collab: cannot invite yourself")
	ErrSelfGrant               = errors.New("collab: cannot grant the owner")
	ErrAlreadyMember           = errors.New("collab: already an active member")
	ErrNotMember               = errors.New("collab: not an active member")
	ErrOperationNotAllowed     = errors.New("collab: operation not allowed")
	ErrGrantExists             = errors.New("collab: a live grant exists for this tuple")
	ErrIdempotencyConflict     = errors.New("collab: idempotency key reused with different arguments")
	ErrLimitProjects           = errors.New("collab: project limit reached")
	ErrLimitPendingInvitations = errors.New("collab: pending invitation limit reached")
	ErrLimitMembers            = errors.New("collab: member limit reached")
	ErrOwnerRoleUnavailable    = errors.New("collab: owner role unavailable")

	// Fence, snapshot and request refusals (mctl-api#1231, #1232).
	ErrAccessDenied        = errors.New("collab: access denied")
	ErrBusy                = errors.New("collab: busy")
	ErrSnapshotNotFound    = errors.New("collab: snapshot not found")
	ErrSnapshotSuperseded  = errors.New("collab: snapshot superseded")
	ErrSnapshotUnavailable = errors.New("collab: snapshot unavailable")
	ErrDigestMismatch      = errors.New("collab: digest mismatch")
	ErrUnsafePath          = errors.New("collab: unsafe path")
	ErrProhibitedContent   = errors.New("collab: prohibited content")
	ErrContentTooLarge     = errors.New("collab: content too large")
	ErrLimitSnapshots      = errors.New("collab: snapshot limit reached")
	ErrRequestNotFound     = errors.New("collab: request not found")
	ErrRequestClaimed      = errors.New("collab: request claimed")
	ErrStaleFence          = errors.New("collab: stale claim fence")
	ErrRequestClosed       = errors.New("collab: request closed")
	ErrAuthorityLost       = errors.New("collab: authority lost")
	ErrCitationInvalid     = errors.New("collab: citation invalid")
	ErrLimitRequests       = errors.New("collab: request limit reached")
	ErrHopLimit            = errors.New("collab: hop limit reached")
)

// DeniedError is ErrAccessDenied with the reason of the refused decision.
type DeniedError struct{ Reason Reason }

func (e *DeniedError) Error() string { return ErrAccessDenied.Error() + ": " + string(e.Reason) }

// Unwrap makes errors.Is(err, ErrAccessDenied) true.
func (e *DeniedError) Unwrap() error { return ErrAccessDenied }

// ContentError refuses one document of an input. It names the document index
// and the rule, never content or a path.
type ContentError struct {
	Index int
	Rule  string
	// Kind is ErrUnsafePath or ErrProhibitedContent; anything else, including
	// nil, reads as ErrProhibitedContent.
	Kind error
}

func (e *ContentError) Error() string {
	return fmt.Sprintf("%s: document %d, rule %s", e.Unwrap(), e.Index, e.Rule)
}

// Unwrap returns the sentinel of the refusal, and never another error.
func (e *ContentError) Unwrap() error {
	if e.Kind == ErrUnsafePath {
		return ErrUnsafePath
	}
	return ErrProhibitedContent
}
