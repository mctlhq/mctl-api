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

// Package collab is the persistence and decision core of Agent Connect
// collaboration (mctl-api#1235, slice M1a of mctl-api#1230).
//
// Model: a project is owned by one principal (and that principal's tenant);
// the owner invites recipients (invitation: pending_owner -> pending_recipient
// -> accepted | declined | revoked), accepted recipients become members
// (active | removed, always plain collaborators), and the owner grants an
// active member one allowlisted operation for a bounded time (grant:
// pending_owner -> active -> revoked). `expired` is never stored: reads derive
// it from expires_at (lazy expiry).
//
// Serialization: every mutation of an existing project first takes the
// project row with SELECT ... FOR UPDATE, then changes child rows with one
// compare-and-set UPDATE. Lock order is: the per-owner advisory lock (project
// creation only), or the ask principal advisory locks in sorted order (asks
// only), then one project row, then the ask admission advisory lock (asks
// exclusive, steps on a running request shared), then child rows of that
// project (see fence.go). Nothing takes two project locks.
//
// Revision rule: authority_revision starts at 1 and is incremented by exactly
// one, in the same transaction, by a grant revoke, a member removal or leave,
// an invitation revoke and a project archive. Every state change appends one
// collab_events row carrying revision_after.
//
// Fence: Access is a point-in-time decision that takes no lock. Every
// operation that releases protected content or changes snapshot or request
// state runs inside withFence (fence.go) and decides again under the project
// row lock.
//
// Slice boundary: this package has no HTTP, OAuth, MCP or cmd/api wiring. The
// store trusts the already-verified principal and tenant arguments it is
// given.
package collab
