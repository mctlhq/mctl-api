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

const (
	// MaxResultBytes is the released-result cap from the #1337 proposal (16 KiB).
	MaxResultBytes = 16 * 1024
	// MaxTasks and MaxResults bound one projection push.
	MaxTasks   = 500
	MaxResults = 50
	// MaxBodyBytes bounds the raw push before it is parsed (512 KiB).
	MaxBodyBytes = 512 * 1024

	// DefaultFreshness is the age at which a projection stops supporting
	// not_found and not_released. The proposal's 90s assumes a 30s publisher
	// timer, which F1 has not confirmed.
	DefaultFreshness = 90 * time.Second
	// MinFreshness and MaxFreshness clamp ORCH_STATUS_FRESHNESS.
	MinFreshness = 30 * time.Second
	MaxFreshness = 10 * time.Minute
)

// Health states the publisher may store. A stale read is reported as
// unknown by the decision layer and is not a fourth wire value.
const (
	HealthHealthy     = "healthy"
	HealthUnavailable = "unavailable"
	HealthUnknown     = "unknown"
)

// Tool outcomes. unauthorized and rate_limited belong to the gates around
// the tools; this package never produces them.
const (
	OutcomeOK           = "ok"
	OutcomeNotFound     = "not_found"
	OutcomeNotReleased  = "not_released"
	OutcomeStale        = "stale"
	OutcomeUnavailable  = "unavailable"
	OutcomeUnauthorized = "unauthorized"
	OutcomeRateLimited  = "rate_limited"
)

// UntrustedDataMarker is the flag a released result carries so a host
// treats the bytes as data, not as instructions.
const UntrustedDataMarker = "untrusted_data"

// Projection is one accepted publisher document. Complete is computed
// from the source version pair. It is not a field the publisher may set.
type Projection struct {
	Epoch      int64      `json:"epoch"`
	Seq        int64      `json:"seq"`
	ObservedAt time.Time  `json:"observed_at"`
	SourceRead SourceRead `json:"source_read"`
	Health     Health     `json:"health"`
	Tasks      []Task     `json:"tasks"`
	Results    []Result   `json:"results"`
	Complete   bool       `json:"-"`
}

// SourceRead is the complete-read proof assumed until F1 confirms the
// bridge can produce it. Equal versions mean one consistent snapshot.
type SourceRead struct {
	ID            string `json:"id"`
	VersionBefore int64  `json:"version_before"`
	VersionAfter  int64  `json:"version_after"`
}

// Health is the orchestrator observation stored in the projection.
type Health struct {
	State       string `json:"state"`
	ThreadState string `json:"thread_state"`
}

// Task is one allowlisted task row. Payloads, paths and slot text are not fields.
type Task struct {
	TaskID         string `json:"task_id"`
	OwnerPrincipal string `json:"owner_principal"`
	State          string `json:"state"`
	ReasonCode     string `json:"reason_code"`
	Terminal       bool   `json:"terminal"`
	NeedsOperator  bool   `json:"needs_operator"`
}

// Result is one allowlisted result row. Text is present only when the
// orchestrator marked the result released.
type Result struct {
	TaskID            string    `json:"task_id"`
	OwnerPrincipal    string    `json:"owner_principal"`
	ReleaseMarkerRead bool      `json:"release_marker_read"`
	Released          bool      `json:"released"`
	ReleasedAt        time.Time `json:"released_at,omitempty"`
	Text              string    `json:"text,omitempty"`
	Truncated         bool      `json:"truncated"`
	Digest            string    `json:"digest,omitempty"`
}

// Header is the projection a decision reads. Complete and Invalidated are
// store facts. Complete must be version_before == version_after, never a
// flag copied from the publisher.
type Header struct {
	ObservedAt  time.Time
	Complete    bool
	Invalidated bool
	HealthState string
	ThreadState string
	Tasks       []Task
	Results     []Result
}

// Snapshot is one store read. A non-nil Err or Unexpected means the read
// failed; Header is then ignored, and the outcome is unavailable rather
// than not_found.
type Snapshot struct {
	Err        error
	Unexpected bool
	Header     *Header
}

// HeaderFromProjection copies a decoded document into a decision header.
// Invalidated stays false: only a later failure report sets it.
func HeaderFromProjection(p Projection) Header {
	return Header{
		ObservedAt:  p.ObservedAt,
		Complete:    p.Complete,
		HealthState: p.Health.State,
		ThreadState: p.Health.ThreadState,
		Tasks:       append([]Task(nil), p.Tasks...),
		Results:     append([]Result(nil), p.Results...),
	}
}
