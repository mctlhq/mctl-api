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
	"slices"
	"strings"
	"testing"
	"time"
)

func TestEffectiveState(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	past, future := now.Add(-time.Microsecond), now.Add(time.Microsecond)
	for _, c := range []struct {
		state    string
		fence    int64
		lease    *time.Time
		deadline time.Time
		want     string
	}{
		{RequestStatePending, 0, nil, future, RequestStatePending},
		{RequestStatePending, 0, nil, now, RequestStateUnavailable},
		{RequestStatePending, 0, nil, past, RequestStateUnavailable},
		{RequestStatePending, 1, nil, future, RequestStatePending},
		{RequestStatePending, 1, nil, now, StateExpired},
		{RequestStateClaimed, 1, &future, future, RequestStateClaimed},
		{RequestStateClaimed, 1, &now, future, RequestStatePending},
		{RequestStateClaimed, 1, &past, future, RequestStatePending},
		{RequestStateClaimed, 1, nil, future, RequestStatePending},
		{RequestStateClaimed, 1, &future, now, StateExpired},
		{RequestStateClaimed, 1, &past, past, StateExpired},
		{RequestStateRunning, 1, &future, future, RequestStateRunning},
		{RequestStateRunning, 1, &now, future, RequestStateOutcomeUnknown},
		{RequestStateRunning, 1, nil, future, RequestStateOutcomeUnknown},
		{RequestStateRunning, 1, &future, now, RequestStateOutcomeUnknown},
		{RequestStateAwaitingApproval, 1, nil, future, RequestStateAwaitingApproval},
		{RequestStateAwaitingApproval, 1, &past, future, RequestStateAwaitingApproval},
		{RequestStateAwaitingApproval, 1, &future, now, StateExpired},
		{RequestStateCompleted, 1, nil, past, RequestStateCompleted},
		{RequestStateRefused, 0, nil, past, RequestStateRefused},
		{RequestStateCancelled, 0, nil, past, RequestStateCancelled},
		{RequestStateAuthorityLost, 0, nil, future, RequestStateAuthorityLost},
	} {
		if got := effectiveState(c.state, c.fence, c.lease, c.deadline, now); got != c.want {
			t.Errorf("%s fence %d lease %v deadline %v: %s, want %s", c.state, c.fence, c.lease, c.deadline.Sub(now), got, c.want)
		}
	}
	for _, s := range []string{RequestStatePending, RequestStateClaimed, RequestStateRunning, RequestStateAwaitingApproval} {
		if !isOpenState(s) {
			t.Errorf("%s is not open", s)
		}
	}
	for _, s := range []string{RequestStateCompleted, RequestStateRefused, RequestStateCancelled, RequestStateAuthorityLost,
		StateExpired, RequestStateUnavailable, RequestStateOutcomeUnknown} {
		if isOpenState(s) {
			t.Errorf("%s is open", s)
		}
	}
	if !slices.Equal(voidableRequestStates, append(slices.Clone(openRequestStates), RequestStateCompleted)) || len(openRequestStates) != 4 {
		t.Errorf("state sets: %v %v", openRequestStates, voidableRequestStates)
	}
}

// The precondition shared by the steps of a claim holder: start runs on a
// claimed or running request, reply staging on a running one.
func TestClaimRefusal(t *testing.T) {
	start := []string{RequestStateClaimed, RequestStateRunning}
	reply := []string{RequestStateRunning}
	for _, c := range []struct {
		effective string
		fence     int64
		accepted  []string
		want      error
	}{
		{RequestStateClaimed, 2, start, nil},
		{RequestStateRunning, 2, start, nil},
		{RequestStateRunning, 2, reply, nil},
		{RequestStateClaimed, 2, reply, ErrStateConflict},
		{RequestStateAwaitingApproval, 2, start, ErrStateConflict},
		{RequestStateAwaitingApproval, 1, start, ErrStateConflict},
		{RequestStateClaimed, 1, start, ErrStaleFence},
		{RequestStateRunning, 3, reply, ErrStaleFence},
		{RequestStatePending, 2, start, ErrStaleFence}, // a lapsed claim lease
		{RequestStatePending, 2, reply, ErrStaleFence},
		{RequestStateOutcomeUnknown, 2, start, ErrRequestClosed}, // a lapsed running lease
		{RequestStateOutcomeUnknown, 2, reply, ErrRequestClosed},
		{StateExpired, 2, start, ErrRequestClosed},
		{StateExpired, 1, reply, ErrRequestClosed},
		{RequestStateUnavailable, 2, start, ErrRequestClosed},
		{RequestStateCompleted, 2, reply, ErrRequestClosed},
		{RequestStateRefused, 2, start, ErrRequestClosed},
		{RequestStateCancelled, 2, start, ErrRequestClosed},
		{RequestStateAuthorityLost, 2, start, ErrRequestClosed},
	} {
		if got := claimRefusal(c.effective, 2, c.fence, c.accepted...); !errors.Is(got, c.want) || (c.want == nil) != (got == nil) {
			t.Errorf("%s fence %d accepting %v: %v, want %v", c.effective, c.fence, c.accepted, got, c.want)
		}
	}
}

func TestAskShape(t *testing.T) {
	const prn, project, snapshot = "prn_01ARZ3NDEKTSV4RRFFQ69G5FAV", "cprj_01ARZ3NDEKTSV4RRFFQ69G5FAV", "csn_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	valid := AskInput{ProjectID: project, Sender: prn, Question: "why?", IdempotencyKey: "k"}
	got, err := askShape(valid)
	if err != nil || got.Deadline != DefaultRequestDeadline {
		t.Fatalf("default deadline: %v %v", got.Deadline, err)
	}
	for name, c := range map[string]struct {
		change func(*AskInput)
		want   error
	}{
		"shortest deadline": {func(in *AskInput) { in.Deadline = MinRequestDeadline }, nil},
		"longest deadline":  {func(in *AskInput) { in.Deadline = MaxRequestDeadline }, nil},
		"too short":         {func(in *AskInput) { in.Deadline = MinRequestDeadline - 1 }, ErrInvalid},
		"too long":          {func(in *AskInput) { in.Deadline = MaxRequestDeadline + 1 }, ErrInvalid},
		"negative":          {func(in *AskInput) { in.Deadline = -time.Hour }, ErrInvalid},
		"project":           {func(in *AskInput) { in.ProjectID = "p" }, ErrInvalid},
		"sender":            {func(in *AskInput) { in.Sender = "p" }, ErrInvalid},
		"no key":            {func(in *AskInput) { in.IdempotencyKey = "" }, ErrInvalid},
		"long key":          {func(in *AskInput) { in.IdempotencyKey = strings.Repeat("k", 201) }, ErrInvalid},
		"key not utf8":      {func(in *AskInput) { in.IdempotencyKey = "\xff" }, ErrInvalid},
		"named snapshot":    {func(in *AskInput) { in.SnapshotID = snapshot }, nil},
		"snapshot shape":    {func(in *AskInput) { in.SnapshotID = "latest" }, ErrInvalid},
		"empty question":    {func(in *AskInput) { in.Question = "" }, ErrInvalid},
		"question not utf8": {func(in *AskInput) { in.Question = "a\xff" }, ErrInvalid},
		"largest question":  {func(in *AskInput) { in.Question = strings.Repeat("q", MaxQuestionBytes) }, nil},
		"oversize question": {func(in *AskInput) { in.Question = strings.Repeat("q", MaxQuestionBytes+1) }, ErrContentTooLarge},
	} {
		in := valid
		c.change(&in)
		if _, err := askShape(in); !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}
