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

// Types, limits, states and service interfaces of published snapshots
// (mctl-api#1231).

// Fixed snapshot limits. They are never per-record fields.
const (
	MaxDocumentsPerSnapshot  = 20
	MaxDocumentBytes         = 64 << 10
	MaxSnapshotBytes         = 256 << 10
	MinSnapshotAudience      = 1
	MaxSnapshotAudience      = 10
	MaxLiveStagesPerProject  = 3
	MaxStagesPerDay          = 20
	SnapshotStageTTL         = 24 * time.Hour
	MinSnapshotRetainDays    = 1
	MaxSnapshotRetainDays    = 30
	MinSearchQueryBytes      = 3
	MaxSearchQueryBytes      = 200
	MaxSearchMatches         = 20
	MaxSearchSnippetBytes    = 500
	MaxSharedSnapshotsListed = 50
)

// Stored snapshot states. StateExpired is derived on read, never stored: a
// stage past its stage expiry, a publication past its retention.
const (
	SnapshotStateStaged     = "staged"
	SnapshotStatePublished  = "published"
	SnapshotStateSuperseded = "superseded"
	SnapshotStateUnshared   = "unshared"
	SnapshotStateDiscarded  = "discarded"
)

// Document kinds. A summary is generated text, not authored evidence.
const (
	SourceKindOriginal = "original"
	SourceKindExcerpt  = "excerpt"
	SourceKindSummary  = "summary"
)

// Document classifications.
const (
	ClassificationPublic   = "public"
	ClassificationInternal = "internal"
)

// SnapshotRef pins one published snapshot.
type SnapshotRef struct {
	SnapshotID     string
	Version        int64
	ManifestDigest string
}

// Citation points at lines of one source of a snapshot; 0,0 is the whole
// source.
type Citation struct {
	SourceID      string
	ContentSHA256 string
	StartLine     int
	EndLine       int
}

// AccessEvidence is what allowed a release. GrantID is empty on the owner path.
type AccessEvidence struct {
	GrantID           string
	AuthorityRevision int64
	ExpiresAt         time.Time
}

// SourceInput is one document of a stage.
type SourceInput struct {
	Path           string
	Section        string
	Revision       string
	Kind           string
	Classification string
	Content        string
}

// StageInput creates a staged snapshot.
type StageInput struct {
	ProjectID      string
	Actor          string
	Audience       []string
	Documents      []SourceInput
	RetainDays     int
	IdempotencyKey string
}

// Source is the metadata of one stored document.
type Source struct {
	SourceID       string
	Path           string
	Section        string
	Revision       string
	Kind           string
	Classification string
	Size           int
	Lines          int
	ContentSHA256  string
}

// SnapshotOwnerFacts are shown to the project owner only.
type SnapshotOwnerFacts struct {
	Audience       []string
	BaseVersion    int64
	Salt           string
	StageExpiresAt time.Time
}

// Snapshot is one staged or published snapshot.
type Snapshot struct {
	ID             string
	ProjectID      string
	ProjectTitle   string
	OwnerPrincipal string
	State          string
	EffectiveState string
	Version        int64
	ManifestDigest string
	Sources        []Source
	AudienceCount  int
	RetainDays     int
	CreatedAt      time.Time
	PublishedAt    *time.Time
	RetainUntil    *time.Time
	EndedAt        *time.Time
	Owner          *SnapshotOwnerFacts // nil for every non-owner, set by the store
	Replayed       bool
}

// Ref returns the pin of the snapshot.
func (s Snapshot) Ref() SnapshotRef {
	return SnapshotRef{SnapshotID: s.ID, Version: s.Version, ManifestDigest: s.ManifestDigest}
}

// SnapshotRead is a snapshot as released to one caller.
type SnapshotRead struct {
	Snapshot Snapshot
	Stages   []Snapshot // owner only
	Evidence AccessEvidence
}

// SnapshotList is the list of snapshots a caller can read.
type SnapshotList struct {
	Items     []SnapshotRead
	Truncated bool
}

// SearchInput searches one snapshot; an empty SnapshotID means the current one.
type SearchInput struct {
	ProjectID  string
	Caller     string
	SnapshotID string
	Query      string
}

// SearchMatch is one hit.
type SearchMatch struct {
	Source    Source
	StartLine int
	EndLine   int
	Snippet   string
}

// SearchResult is the answer of a search.
type SearchResult struct {
	Ref      SnapshotRef
	Evidence AccessEvidence
	// OwnerPrincipal is the project's owner. It names the owner in the audit
	// record of the release (contract C15).
	OwnerPrincipal       string
	Matches              []SearchMatch
	Truncated            bool
	InsufficientEvidence bool
}

// ReadInput reads one source of a pinned snapshot.
type ReadInput struct {
	ProjectID  string
	Caller     string
	SnapshotID string
	SourceID   string
	StartLine  int
	EndLine    int
}

// SourceRead is released document content.
type SourceRead struct {
	Ref      SnapshotRef
	Evidence AccessEvidence
	// OwnerPrincipal is the project's owner, as in SearchResult.
	OwnerPrincipal string
	Source         Source
	PublishedAt    time.Time
	RetainUntil    time.Time
	StartLine      int
	EndLine        int
	Complete       bool
	Content        string
}

// SnapshotPreview is what the publication decide page shows the owner.
type SnapshotPreview struct {
	Snapshot        Snapshot
	Project         ProjectFacts
	Contents        map[string]string
	AudienceGrant   map[string]string
	ReplacesVersion int64
}

// UnshareResult names what an unshare ended.
type UnshareResult struct {
	ProjectID string
	Unshared  []string
	Discarded []string
}

// SnapshotService is the bearer-token surface of snapshots. It cannot publish.
type SnapshotService interface {
	StageSnapshot(ctx context.Context, in StageInput) (Snapshot, error)
	ListSnapshots(ctx context.Context, caller string) (SnapshotList, error)
	GetSnapshot(ctx context.Context, projectID, caller string) (SnapshotRead, error)
	SearchSnapshot(ctx context.Context, in SearchInput) (SearchResult, error)
	ReadSource(ctx context.Context, in ReadInput) (SourceRead, error)
	UnshareProject(ctx context.Context, projectID, actor string) (UnshareResult, error)
}

// PublicationService is the decide-page surface of snapshots.
type PublicationService interface {
	GetSnapshotPreviewFor(ctx context.Context, snapshotID, signer string) (SnapshotPreview, error)
	PublishSnapshot(ctx context.Context, snapshotID, signer, expectedManifestDigest string) (Snapshot, error)
	DiscardSnapshot(ctx context.Context, snapshotID, signer string) (Snapshot, error)
}
