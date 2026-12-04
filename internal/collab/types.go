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

import "time"

// Fixed, code-constant limits. They are never per-record fields.
const (
	MaxProjectsPerOwner             = 10
	MaxPendingInvitationsPerProject = 20
	MaxActiveMembersPerProject      = 10
	MaxInvitationTTL                = 7 * 24 * time.Hour
	MaxGrantTTL                     = 30 * 24 * time.Hour
	MaxProjectTitleRunes            = 200
	// MaxIdempotencyKeyBytes bounds the idempotency key of every call that
	// takes one.
	MaxIdempotencyKeyBytes = 200
)

// Invitation states. StateExpired is derived on read, never stored.
const (
	StatePendingOwner     = "pending_owner"
	StatePendingRecipient = "pending_recipient"
	StateAccepted         = "accepted"
	StateDeclined         = "declined"
	StateRevoked          = "revoked"
	StateExpired          = "expired"
)

// Grant states (pending_owner, revoked shared with invitations) and members.
const (
	StateActive  = "active"
	StateRemoved = "removed"
)

// Reason is why Access denied. The set is closed.
type Reason string

const (
	ReasonOperationNotAllowed Reason = "operation_not_allowed"
	ReasonProjectNotFound     Reason = "project_not_found"
	ReasonProjectArchived     Reason = "project_archived"
	ReasonNotMember           Reason = "not_member"
	ReasonNoGrant             Reason = "no_grant"
	ReasonGrantExpired        Reason = "grant_expired"
	ReasonOwnerRoleLost       Reason = "owner_role_lost"
)

// Operations a grant may name.
const (
	// OperationQuery reads shared context. Every store allows it.
	OperationQuery = "agent.context.query"
	// OperationAsk asks the project owner a question. A store allows it only
	// after EnableAskOperation; a query grant never implies it.
	OperationAsk = "agent.question.ask"
)

// IsAllowedOperation reports whether every store allows op, whatever features
// it was built with. A Store decides with operationAllowed.
func IsAllowedOperation(op string) bool { return op == OperationQuery }

// EnableAskOperation allows OperationAsk to be requested, confirmed and
// decided on this store. Wiring calls it before serving, and only when the
// inbox is mounted. Revocation never depends on it.
func (s *Store) EnableAskOperation() { s.askEnabled.Store(true) }

// OperationAllowed reports whether this store allows grants for operation. It
// reads nothing: the set is a property of the store, and a grant page uses it
// so as not to offer a confirmation the store would refuse.
func (s *Store) OperationAllowed(operation string) bool { return s.operationAllowed(operation) }

// operationAllowed is the allowed set of this store.
func (s *Store) operationAllowed(op string) bool {
	return IsAllowedOperation(op) || (op == OperationAsk && s.askEnabled.Load())
}

// Project is a collaboration project.
type Project struct {
	ID                string
	OwnerPrincipal    string
	OwnerTenant       string
	Title             string
	AuthorityRevision int64
	CreatedAt         time.Time
	ArchivedAt        *time.Time
}

// Invitation is a project invitation. EffectiveState applies lazy expiry.
type Invitation struct {
	ID                 string
	ProjectID          string
	InviterPrincipal   string
	RecipientPrincipal string
	State              string
	EffectiveState     string
	ExpiresAt          time.Time
	CreatedAt          time.Time
	DecidedAt          *time.Time
	AcceptedAt         *time.Time
	Replayed           bool
}

// Membership is a collaborator's standing in a project.
type Membership struct {
	ProjectID    string
	PrincipalID  string
	State        string
	InvitationID string
	CreatedAt    time.Time
	RemovedAt    *time.Time
}

// Grant lets an active member run one operation until ExpiresAt.
type Grant struct {
	ID                string
	ProjectID         string
	GranteePrincipal  string
	Operation         string
	State             string
	EffectiveState    string
	ExpiresAt         time.Time
	GrantedBy         string
	ActivatedRevision *int64
	CreatedAt         time.Time
	ActivatedAt       *time.Time
	RevokedAt         *time.Time
	Replayed          bool
}

// Event is one append-only collab_events row.
type Event struct {
	ProjectID          string
	Seq                int64
	Kind               string
	ActorPrincipal     string
	OwnerPrincipal     string
	RecipientPrincipal string
	RevisionAfter      int64
	Detail             string
	CreatedAt          time.Time
}

// Decision is the answer of Access.
type Decision struct {
	Allowed           bool
	Reason            Reason // empty when allowed
	AuthorityRevision int64
	GrantID           string
	ExpiresAt         time.Time
}
