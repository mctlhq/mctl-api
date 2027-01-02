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

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	ownerPrincipal  = "prn_0123456789ABCDEFGHJKMNPQRS"
	otherPrincipal  = "prn_0123456789ABCDEFGHJKMNPQRT"
	canary          = "CANARY-SECRET-PATH"
	ownedTaskID     = "t-owned"
	foreignTaskID   = "t-foreign"
	unknownTaskID   = "t-unknown"
	malformedTaskID = "../not a task"
)

func TestTaskStatusAbsenceIsUniform(t *testing.T) {
	observed := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	freshNow := observed.Add(30 * time.Second)
	ids := []string{foreignTaskID, unknownTaskID, malformedTaskID}

	fresh := snap(observed, true, false, HealthHealthy)
	for _, id := range ids {
		got := DecideTaskStatus(fresh, ownerPrincipal, id, freshNow, DefaultFreshness)
		if got.Outcome != OutcomeNotFound || !got.ReadAt.Equal(observed) || got.State != "" {
			t.Errorf("fresh %q: %+v", id, got)
		}
		assertNoCanary(t, got)
	}

	staleNow := observed.Add(DefaultFreshness + time.Second)
	for _, id := range ids {
		got := DecideTaskStatus(fresh, ownerPrincipal, id, staleNow, DefaultFreshness)
		if got.Outcome != OutcomeStale || got.State != "" {
			t.Errorf("stale %q: %+v", id, got)
		}
		assertNoCanary(t, got)
	}

	// Age equal to the limit is still inside it. One nanosecond over is not,
	// even though age_s floors to the same second.
	atLimit := DecideTaskStatus(fresh, ownerPrincipal, unknownTaskID, observed.Add(DefaultFreshness), DefaultFreshness)
	if atLimit.Outcome != OutcomeNotFound || atLimit.AgeS != 90 {
		t.Fatalf("at limit: %+v", atLimit)
	}
	over := DecideTaskStatus(fresh, ownerPrincipal, unknownTaskID, observed.Add(DefaultFreshness+time.Nanosecond), DefaultFreshness)
	if over.Outcome != OutcomeStale || over.AgeS != 90 {
		t.Fatalf("just over: %+v", over)
	}

	partial := snap(observed, false, false, HealthHealthy)
	invalidated := snap(observed, true, true, HealthHealthy)
	for _, s := range []Snapshot{partial, invalidated} {
		for _, id := range ids {
			got := DecideTaskStatus(s, ownerPrincipal, id, freshNow, DefaultFreshness)
			if got.Outcome != OutcomeUnavailable {
				t.Errorf("unproven %q: %+v", id, got)
			}
			assertNoCanary(t, got)
		}
	}
}

func TestOwnedTaskStatus(t *testing.T) {
	observed := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	s := snap(observed, true, false, HealthHealthy)
	got := DecideTaskStatus(s, ownerPrincipal, ownedTaskID, observed.Add(30*time.Second), DefaultFreshness)
	if got.Outcome != OutcomeOK || got.Stale || got.State != "running" || got.AgeS != 30 {
		t.Fatalf("fresh owned: %+v", got)
	}
	stale := DecideTaskStatus(s, ownerPrincipal, ownedTaskID, observed.Add(2*time.Minute), DefaultFreshness)
	if stale.Outcome != OutcomeOK || !stale.Stale || stale.State != "running" {
		t.Fatalf("stale owned: %+v", stale)
	}
	// Section 4 of the proposal: an owned row is still ok when the header
	// is partial. Absence answers are the ones that become unavailable.
	partial := snap(observed, false, false, HealthHealthy)
	ownedPartial := DecideTaskStatus(partial, ownerPrincipal, ownedTaskID, observed.Add(30*time.Second), DefaultFreshness)
	if ownedPartial.Outcome != OutcomeOK || ownedPartial.State != "running" {
		t.Fatalf("partial owned: %+v", ownedPartial)
	}
	other := DecideTaskStatus(s, otherPrincipal, ownedTaskID, observed.Add(30*time.Second), DefaultFreshness)
	if other.Outcome != OutcomeNotFound || other.State != "" {
		t.Fatalf("other principal saw the row: %+v", other)
	}
}

func TestTaskResultReleaseRule(t *testing.T) {
	observed := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	now := observed.Add(10 * time.Second)
	s := snap(observed, true, false, HealthHealthy)

	unread := s
	unread.Header.Results[0].ReleaseMarkerRead = false
	unread.Header.Results[0].Text = canary
	got := DecideTaskResult(unread, ownerPrincipal, ownedTaskID, now, DefaultFreshness)
	if got.Outcome != OutcomeUnavailable || got.Text != "" {
		t.Fatalf("unread marker: %+v", got)
	}
	assertNoCanary(t, got)

	stale := DecideTaskResult(s, ownerPrincipal, ownedTaskID, observed.Add(2*time.Minute), DefaultFreshness)
	if stale.Outcome != OutcomeStale || stale.Text != "" || stale.Outcome == OutcomeNotReleased {
		t.Fatalf("stale result: %+v", stale)
	}
	assertNoCanary(t, stale)

	partial := snap(observed, false, false, HealthHealthy)
	if got := DecideTaskResult(partial, ownerPrincipal, ownedTaskID, now, DefaultFreshness); got.Outcome != OutcomeUnavailable || got.Text != "" {
		t.Fatalf("partial result: %+v", got)
	}
	invalidated := snap(observed, true, true, HealthHealthy)
	invalidated.Header.Results[0].Released = false
	invalidated.Header.Results[0].Text = ""
	invalidated.Header.Results[0].Digest = ""
	if got := DecideTaskResult(invalidated, ownerPrincipal, ownedTaskID, now, DefaultFreshness); got.Outcome != OutcomeUnavailable {
		t.Fatalf("invalidated not_released leak: %+v", got)
	}

	held := snap(observed, true, false, HealthHealthy)
	held.Header.Results[0].Released = false
	held.Header.Results[0].Text = ""
	held.Header.Results[0].Digest = ""
	heldAnswer := DecideTaskResult(held, ownerPrincipal, ownedTaskID, now, DefaultFreshness)
	if heldAnswer.Outcome != OutcomeNotReleased || heldAnswer.Text != "" || heldAnswer.Advisory || heldAnswer.UntrustedData != "" {
		t.Fatalf("not released: %+v", heldAnswer)
	}

	sneaky := held
	sneaky.Header.Results[0].Text = canary
	if got := DecideTaskResult(sneaky, ownerPrincipal, ownedTaskID, now, DefaultFreshness); got.Outcome != OutcomeUnavailable || got.Text != "" {
		t.Fatalf("unreleased text returned: %+v", got)
	}

	if got := DecideTaskResult(s, ownerPrincipal, unknownTaskID, now, DefaultFreshness); got.Outcome != OutcomeNotFound || got.Text != "" {
		t.Fatalf("unknown result: %+v", got)
	}
	if got := DecideTaskResult(s, ownerPrincipal, foreignTaskID, now, DefaultFreshness); got.Outcome != OutcomeNotFound || got.Text != "" {
		t.Fatalf("foreign result: %+v", got)
	}
	assertNoCanary(t, DecideTaskResult(s, ownerPrincipal, foreignTaskID, now, DefaultFreshness))

	noResult := s
	noResult.Header.Results = nil
	if got := DecideTaskResult(noResult, ownerPrincipal, ownedTaskID, now, DefaultFreshness); got.Outcome != OutcomeUnavailable {
		t.Fatalf("task without a result row: %+v", got)
	}
}

func TestReleasedResultBytes(t *testing.T) {
	observed := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	s := snap(observed, true, false, HealthHealthy)
	got := DecideTaskResult(s, ownerPrincipal, ownedTaskID, observed.Add(time.Second), DefaultFreshness)
	if got.Outcome != OutcomeOK || got.Text != "hello" || !DigestMatches(got.Text, got.Digest) || !got.Advisory || got.UntrustedData != UntrustedDataMarker {
		t.Fatalf("released: %+v", got)
	}
	if got.Truncated {
		t.Fatal("short result marked truncated")
	}
	s.Header.Results[0].Truncated = true
	if got := DecideTaskResult(s, ownerPrincipal, ownedTaskID, observed.Add(time.Second), DefaultFreshness); !got.Truncated || got.Text != "hello" {
		t.Fatalf("truncated flag: %+v", got)
	}
	s.Header.Results[0].Digest = strings.Repeat("ab", 32)
	bad := DecideTaskResult(s, ownerPrincipal, ownedTaskID, observed.Add(time.Second), DefaultFreshness)
	if bad.Outcome != OutcomeUnavailable || bad.Text != "" {
		t.Fatalf("bad digest returned text: %+v", bad)
	}
}

func TestStoreErrorsAreUnavailable(t *testing.T) {
	observed := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	now := observed.Add(time.Second)
	withRows := snap(observed, true, false, HealthHealthy)
	withRows.Err = errors.New("db down")
	got := DecideTaskStatus(withRows, ownerPrincipal, ownedTaskID, now, DefaultFreshness)
	if got.Outcome != OutcomeUnavailable || got.State != "" || got.HasObservation {
		t.Fatalf("read error used the rows: %+v", got)
	}
	if res := DecideTaskResult(withRows, ownerPrincipal, ownedTaskID, now, DefaultFreshness); res.Outcome != OutcomeUnavailable || res.Text != "" {
		t.Fatalf("read error returned a result: %+v", res)
	}
	unexpected := snap(observed, true, false, HealthHealthy)
	unexpected.Unexpected = true
	if got := DecideTaskStatus(unexpected, ownerPrincipal, unknownTaskID, now, DefaultFreshness); got.Outcome != OutcomeNotFound {
		if got.Outcome != OutcomeUnavailable {
			t.Fatalf("unexpected shape: %+v", got)
		}
	} else {
		t.Fatal("unexpected shape was reported as not_found")
	}
	if got := DecideTaskStatus(Snapshot{}, ownerPrincipal, unknownTaskID, now, DefaultFreshness); got.Outcome != OutcomeUnavailable || got.HasObservation {
		t.Fatalf("no header: %+v", got)
	}
	future := snap(observed, true, false, HealthHealthy)
	if got := DecideTaskStatus(future, ownerPrincipal, unknownTaskID, observed.Add(-time.Second), DefaultFreshness); got.Outcome != OutcomeUnavailable {
		t.Fatalf("clock behind observation: %+v", got)
	}
}

func TestOrchestratorHealthDoesNotStayFresh(t *testing.T) {
	observed := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	s := snap(observed, true, false, HealthHealthy)
	got := DecideOrchestratorStatus(s, observed.Add(5*time.Second), DefaultFreshness)
	if got.Outcome != OutcomeOK || got.Health != HealthHealthy || got.ThreadState != "idle" || got.Stale {
		t.Fatalf("fresh health: %+v", got)
	}
	stale := DecideOrchestratorStatus(s, observed.Add(2*time.Minute), DefaultFreshness)
	if stale.Outcome != OutcomeOK || stale.Health != HealthUnknown || stale.ThreadState != "" || !stale.Stale {
		t.Fatalf("stale health: %+v", stale)
	}
	partial := snap(observed, false, false, HealthHealthy)
	if got := DecideOrchestratorStatus(partial, observed.Add(5*time.Second), DefaultFreshness); got.Outcome != OutcomeUnavailable || got.Health != HealthUnknown || got.ThreadState != "" {
		t.Fatalf("partial health: %+v", got)
	}
	bad := snap(observed, true, false, "up")
	if got := DecideOrchestratorStatus(bad, observed.Add(5*time.Second), DefaultFreshness); got.Outcome != OutcomeUnavailable || got.Health == "up" {
		t.Fatalf("bad health value: %+v", got)
	}
	failed := s
	failed.Err = errors.New("timeout")
	if got := DecideOrchestratorStatus(failed, observed.Add(5*time.Second), DefaultFreshness); got.Outcome != OutcomeUnavailable || got.Health != "" || got.HasObservation {
		t.Fatalf("failed health read: %+v", got)
	}
}

func TestClampFreshness(t *testing.T) {
	if ClampFreshness(0) != DefaultFreshness || ClampFreshness(-time.Second) != DefaultFreshness {
		t.Fatal("unset freshness did not become 90s")
	}
	if ClampFreshness(time.Second) != MinFreshness {
		t.Fatal("short freshness was not clamped to 30s")
	}
	if ClampFreshness(DefaultFreshness) != DefaultFreshness {
		t.Fatal("90s changed")
	}
	if ClampFreshness(time.Hour) != MaxFreshness {
		t.Fatal("long freshness was not clamped to 10min")
	}
}

func TestDecodedFixtureDecides(t *testing.T) {
	raw, err := os.ReadFile("testdata/valid.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	h := HeaderFromProjection(p)
	s := Snapshot{Header: &h}
	now := p.ObservedAt.Add(20 * time.Second)
	got := DecideTaskResult(s, ownerPrincipal, "t-1001", now, DefaultFreshness)
	if got.Outcome != OutcomeOK || got.Text != "hello" || !got.Advisory {
		t.Fatalf("fixture result: %+v", got)
	}
	other := DecideTaskStatus(s, otherPrincipal, "t-1001", now, DefaultFreshness)
	if other.Outcome != OutcomeNotFound {
		t.Fatalf("other principal: %+v", other)
	}
	incRaw, err := os.ReadFile("testdata/valid-incomplete.json")
	if err != nil {
		t.Fatal(err)
	}
	inc, err := Decode(incRaw)
	if err != nil {
		t.Fatal(err)
	}
	ih := HeaderFromProjection(inc)
	missing := DecideTaskStatus(Snapshot{Header: &ih}, ownerPrincipal, "t-1001", inc.ObservedAt.Add(time.Second), DefaultFreshness)
	if missing.Outcome != OutcomeUnavailable {
		t.Fatalf("incomplete read reported absence: %+v", missing)
	}
}

func snap(observed time.Time, complete, invalidated bool, health string) Snapshot {
	h := &Header{
		ObservedAt:  observed,
		Complete:    complete,
		Invalidated: invalidated,
		HealthState: health,
		ThreadState: "idle",
		Tasks: []Task{
			{TaskID: ownedTaskID, OwnerPrincipal: ownerPrincipal, State: "running", ReasonCode: "queued", Terminal: false, NeedsOperator: false},
			{TaskID: foreignTaskID, OwnerPrincipal: otherPrincipal, State: "foreign-only", ReasonCode: "hidden", Terminal: true, NeedsOperator: true},
		},
		Results: []Result{
			{TaskID: ownedTaskID, OwnerPrincipal: ownerPrincipal, ReleaseMarkerRead: true, Released: true, ReleasedAt: observed, Text: "hello", Digest: DigestText("hello")},
			{TaskID: foreignTaskID, OwnerPrincipal: otherPrincipal, ReleaseMarkerRead: true, Released: true, ReleasedAt: observed, Text: canary, Digest: DigestText(canary)},
		},
	}
	return Snapshot{Header: h}
}

func assertNoCanary(t *testing.T, v any) {
	t.Helper()
	s := fmt.Sprintf("%#v", v)
	if strings.Contains(s, canary) || strings.Contains(s, "foreign-only") {
		t.Fatalf("answer contains another principal's data: %s", s)
	}
}
