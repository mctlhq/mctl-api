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
	"slices"
	"time"
)

// The state machine of a request (contract C9). Everything here is a pure
// function of its arguments.

// openRequestStates are the stored states that are not over. Their effective
// state may be.
var openRequestStates = []string{
	RequestStatePending, RequestStateClaimed, RequestStateRunning, RequestStateAwaitingApproval,
}

// voidableRequestStates are the stored states a loss of authority ends: the
// open ones and completed, whose reply is still released.
var voidableRequestStates = append(slices.Clone(openRequestStates), RequestStateCompleted)

// effectiveState is the state a request is in at now. Every transition decides
// on it, after the project lock, and never on the stored state alone.
//
// A deadline or lease that is not after now has passed; a missing lease has
// passed too.
func effectiveState(state string, claimFence int64, leaseExpiresAt *time.Time, deadline, now time.Time) string {
	expired := !deadline.After(now)
	lapsed := leaseExpiresAt == nil || !leaseExpiresAt.After(now)
	switch state {
	case RequestStatePending:
		switch {
		case !expired:
			return RequestStatePending
		case claimFence == 0:
			return RequestStateUnavailable
		default:
			return StateExpired
		}
	case RequestStateClaimed:
		switch {
		case expired:
			return StateExpired
		case lapsed:
			return RequestStatePending
		}
	case RequestStateRunning:
		// The work may have been done: it is not retried by itself.
		if expired || lapsed {
			return RequestStateOutcomeUnknown
		}
	case RequestStateAwaitingApproval:
		if expired {
			return StateExpired
		}
	}
	return state
}

// isOpenState reports an effective state that is not terminal.
func isOpenState(effective string) bool { return slices.Contains(openRequestStates, effective) }

// claimRefusal is the precondition of a step the holder of a claim takes
// (start, reply staging) on a request in the effective state, holding
// claimFence, for a caller that presents fence. accepted are the effective
// states the step runs in. It returns nil, ErrRequestClosed for a request that
// is over, ErrStaleFence when the caller holds no live claim and
// ErrStateConflict for another open state.
func claimRefusal(effective string, claimFence, fence int64, accepted ...string) error {
	switch {
	case !isOpenState(effective):
		return ErrRequestClosed
	case effective == RequestStatePending:
		// Never claimed, a lapsed claim lease or a rejected reply: no fence
		// is live.
		return ErrStaleFence
	case !slices.Contains(accepted, effective):
		return ErrStateConflict
	case fence != claimFence:
		return ErrStaleFence
	}
	return nil
}

// leaseUntil is the end of a lease of length d taken at now: never past the
// deadline.
func leaseUntil(now time.Time, d time.Duration, deadline time.Time) time.Time {
	if end := now.Add(d); end.Before(deadline) {
		return end
	}
	return deadline
}
