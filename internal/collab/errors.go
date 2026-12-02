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

import "errors"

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
)
