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

package orchstatus

import "time"

// TaskStatusAnswer is the decision for get_task_status. State fields are
// set only for outcome ok.
type TaskStatusAnswer struct {
	Outcome        string
	HasObservation bool
	ObservedAt     time.Time
	AgeS           int64
	ReadAt         time.Time
	Stale          bool
	State          string
	ReasonCode     string
	Terminal       bool
	NeedsOperator  bool
}

// TaskResultAnswer is the decision for get_task_result. Text, digest and
// the untrusted marker are set only for outcome ok.
type TaskResultAnswer struct {
	Outcome        string
	HasObservation bool
	ObservedAt     time.Time
	AgeS           int64
	ReadAt         time.Time
	Text           string
	Digest         string
	ReleasedAt     time.Time
	Truncated      bool
	Advisory       bool
	UntrustedData  string
}

// OrchStatusAnswer is the decision for get_orchestrator_status.
// A stale or unproven header is never reported as healthy.
type OrchStatusAnswer struct {
	Outcome        string
	HasObservation bool
	ObservedAt     time.Time
	AgeS           int64
	Stale          bool
	Health         string
	ThreadState    string
}

// ClampFreshness applies the proposal's clamp. A non-positive duration is
// the unset default, 90s. Values outside 30s..10min are pulled in.
func ClampFreshness(d time.Duration) time.Duration {
	if d <= 0 {
		return DefaultFreshness
	}
	if d < MinFreshness {
		return MinFreshness
	}
	if d > MaxFreshness {
		return MaxFreshness
	}
	return d
}

type view struct {
	has      bool
	observed time.Time
	age      time.Duration
	ageS     int64
	fresh    bool
}

// inspect fails closed. A store error, an unexpected shape, a missing
// header, a non-positive freshness or a clock that is behind observed_at
// is unavailable. Header rows are not consulted in those cases.
func inspect(s Snapshot, now time.Time, freshness time.Duration) (view, bool) {
	if s.Err != nil || s.Unexpected || s.Header == nil || freshness <= 0 {
		return view{}, false
	}
	age, ok := ageOf(s.Header.ObservedAt, now)
	if !ok {
		return view{has: true, observed: s.Header.ObservedAt}, false
	}
	return view{
		has:      true,
		observed: s.Header.ObservedAt,
		age:      age,
		ageS:     int64(age / time.Second),
		fresh:    age <= freshness,
	}, true
}

func ageOf(observed, now time.Time) (time.Duration, bool) {
	if observed.IsZero() || now.Before(observed) {
		return 0, false
	}
	return now.Sub(observed), true
}

func (v view) statusBase() TaskStatusAnswer {
	return TaskStatusAnswer{
		HasObservation: v.has,
		ObservedAt:     v.observed,
		AgeS:           v.ageS,
	}
}

func (v view) resultBase() TaskResultAnswer {
	return TaskResultAnswer{
		HasObservation: v.has,
		ObservedAt:     v.observed,
		AgeS:           v.ageS,
	}
}

// DecideTaskStatus applies the #1337 decision table.
// An owned row is ok, with Stale set when the header is older than freshness.
// An id with no owned row is not_found only from a fresh, complete,
// non-invalidated header. Foreign, unknown and malformed ids share that path:
// the lookup is owner_principal plus task_id, so a foreign row is simply absent.
func DecideTaskStatus(s Snapshot, principal, taskID string, now time.Time, freshness time.Duration) TaskStatusAnswer {
	v, ok := inspect(s, now, freshness)
	if !ok {
		a := v.statusBase()
		a.Outcome = OutcomeUnavailable
		return a
	}
	if task, found := ownedTask(s.Header.Tasks, principal, taskID); found {
		a := v.statusBase()
		a.Outcome = OutcomeOK
		a.Stale = !v.fresh
		a.State = task.State
		a.ReasonCode = task.ReasonCode
		a.Terminal = task.Terminal
		a.NeedsOperator = task.NeedsOperator
		return a
	}
	return missingStatus(v, s.Header)
}

func missingStatus(v view, h *Header) TaskStatusAnswer {
	a := v.statusBase()
	switch {
	case h == nil || !h.Complete || h.Invalidated:
		a.Outcome = OutcomeUnavailable
	case !v.fresh:
		a.Outcome = OutcomeStale
	default:
		a.Outcome = OutcomeNotFound
		a.ReadAt = v.observed
	}
	return a
}

// DecideTaskResult applies the release rule. not_released is returned only
// from a fresh, complete, non-invalidated header whose marker was read and
// says released=false, and only with an empty text. A stale header is stale.
// A partial or invalidated header, or a marker that was not read, is
// unavailable. Either way the result bytes stay in the snapshot.
func DecideTaskResult(s Snapshot, principal, taskID string, now time.Time, freshness time.Duration) TaskResultAnswer {
	v, ok := inspect(s, now, freshness)
	if !ok {
		a := v.resultBase()
		a.Outcome = OutcomeUnavailable
		return a
	}
	h := s.Header
	if !h.Complete || h.Invalidated {
		a := v.resultBase()
		a.Outcome = OutcomeUnavailable
		return a
	}
	if !v.fresh {
		a := v.resultBase()
		a.Outcome = OutcomeStale
		return a
	}
	res, found := ownedResult(h.Results, principal, taskID)
	if !found {
		if _, taskFound := ownedTask(h.Tasks, principal, taskID); taskFound {
			a := v.resultBase()
			a.Outcome = OutcomeUnavailable
			return a
		}
		a := v.resultBase()
		a.Outcome = OutcomeNotFound
		a.ReadAt = v.observed
		return a
	}
	if !res.ReleaseMarkerRead || (res.Text != "" && !res.Released) {
		a := v.resultBase()
		a.Outcome = OutcomeUnavailable
		return a
	}
	if !res.Released {
		a := v.resultBase()
		a.Outcome = OutcomeNotReleased
		return a
	}
	if len(res.Text) > MaxResultBytes || !DigestMatches(res.Text, res.Digest) {
		a := v.resultBase()
		a.Outcome = OutcomeUnavailable
		return a
	}
	a := v.resultBase()
	a.Outcome = OutcomeOK
	a.Text = res.Text
	a.Digest = res.Digest
	a.ReleasedAt = res.ReleasedAt
	a.Truncated = res.Truncated
	a.Advisory = true
	a.UntrustedData = UntrustedDataMarker
	return a
}

// DecideOrchestratorStatus reports stored health only from a fresh, complete,
// non-invalidated header. A header that is only past the freshness limit is
// ok with health unknown. A partial, invalidated or failed read is
// unavailable and is not reported as healthy.
func DecideOrchestratorStatus(s Snapshot, now time.Time, freshness time.Duration) OrchStatusAnswer {
	v, ok := inspect(s, now, freshness)
	if !ok {
		a := OrchStatusAnswer{HasObservation: v.has, ObservedAt: v.observed, AgeS: v.ageS}
		a.Outcome = OutcomeUnavailable
		if v.has {
			a.Health = HealthUnknown
		}
		return a
	}
	h := s.Header
	if !h.Complete || h.Invalidated {
		return OrchStatusAnswer{
			Outcome:        OutcomeUnavailable,
			HasObservation: true,
			ObservedAt:     v.observed,
			AgeS:           v.ageS,
			Health:         HealthUnknown,
		}
	}
	if !v.fresh {
		return OrchStatusAnswer{
			Outcome:        OutcomeOK,
			HasObservation: true,
			ObservedAt:     v.observed,
			AgeS:           v.ageS,
			Stale:          true,
			Health:         HealthUnknown,
		}
	}
	switch h.HealthState {
	case HealthHealthy, HealthUnavailable, HealthUnknown:
	default:
		return OrchStatusAnswer{
			Outcome:        OutcomeUnavailable,
			HasObservation: true,
			ObservedAt:     v.observed,
			AgeS:           v.ageS,
			Health:         HealthUnknown,
		}
	}
	return OrchStatusAnswer{
		Outcome:        OutcomeOK,
		HasObservation: true,
		ObservedAt:     v.observed,
		AgeS:           v.ageS,
		Health:         h.HealthState,
		ThreadState:    h.ThreadState,
	}
}

func ownedTask(tasks []Task, principal, id string) (Task, bool) {
	var found Task
	ok := false
	for _, task := range tasks {
		if task.TaskID == id && task.OwnerPrincipal == principal {
			found = task
			ok = true
		}
	}
	return found, ok
}

func ownedResult(results []Result, principal, id string) (Result, bool) {
	var found Result
	ok := false
	for _, result := range results {
		if result.TaskID == id && result.OwnerPrincipal == principal {
			found = result
			ok = true
		}
	}
	return found, ok
}
