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

package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/mctlhq/mctl-api/internal/collab"
)

// The snapshot publication page (mctl-api#1231, contract C7): the only surface
// that publishes a staged snapshot. The project owner sees every field of the
// manifest and the exact content of every document, and publishes or discards
// what was shown. The sign-in, the shown digest and the one-time decision are
// those of collab_decide_page.go.

const (
	collabKindPublication       = "publication"
	collabPublicationPagePrefix = "/collab/publications/"

	collabDecisionPublish = "publish"
	collabDecisionDiscard = "discard"

	// collabSnapshotSchema is the schema field of the snapshot manifest, the
	// one manifest field a stored record does not carry (contract C4).
	collabSnapshotSchema = "mctl.collab.snapshot.v1"

	collabNoRecall = "Content that has been delivered cannot be recalled: unsharing, a new version or the end of retention stops further reads only, and removes nothing a member or their client already received."

	collabCodeSnapshotNotFound = "collab_snapshot_not_found"
	collabCodeDigestMismatch   = "collab_digest_mismatch"

	collabPublicationConflict    = "This snapshot was already decided, or another version was published after it was staged; nothing was decided."
	collabPublicationExpired     = "This stage has expired and can no longer be published; nothing was decided."
	collabPublicationMismatch    = "The stored snapshot no longer matches its digest; nothing was decided."
	collabPublicationNotMember   = "A person in the audience is no longer the member this snapshot was staged for; nothing was decided. A new stage is needed."
	collabPublicationArchived    = "This project is archived; nothing was decided."
	collabPublicationRoleLost    = "You do not hold the owner role in the team of this project now; nothing was decided."
	collabPublicationRoleUnknown = "Your role in the team of this project cannot be read right now; nothing was decided. Open the link again later."
	collabPublicationBusy        = "This project is busy with other requests; nothing was decided. Open the link again in a moment."
)

var collabSnapshotIDRe = regexp.MustCompile(`^csn_[0-9A-HJKMNP-TV-Z]{26}$`)

var collabPublicationButtons = []collabButton{
	{Value: collabDecisionPublish, Label: "Publish"},
	{Value: collabDecisionDiscard, Label: "Discard", Secondary: true},
}

// collabPublicationView is the staged or published snapshot as the page shows
// it. The content of the documents is in the blocks, named here by its digest.
type collabPublicationView struct {
	ID                string                      `json:"id"`
	State             string                      `json:"state"`
	EffectiveState    string                      `json:"effective_state"`
	ProjectID         string                      `json:"project_id"`
	ProjectTitle      string                      `json:"project_title"`
	OwnerPrincipal    string                      `json:"owner_principal"`
	OwnerTenant       string                      `json:"owner_tenant"`
	AuthorityRevision int64                       `json:"authority_revision"`
	Archived          bool                        `json:"archived"`
	Schema            string                      `json:"schema"`
	ManifestDigest    string                      `json:"manifest_digest"`
	Salt              string                      `json:"salt"`
	BaseVersion       int64                       `json:"base_version"`
	Version           int64                       `json:"version"`
	ReplacesVersion   int64                       `json:"replaces_version"`
	RetainDays        int                         `json:"retain_days"`
	CreatedAt         string                      `json:"created_at"`
	StageExpiresAt    string                      `json:"stage_expires_at"`
	PublishedAt       string                      `json:"published_at"`
	RetainUntil       string                      `json:"retain_until"`
	EndedAt           string                      `json:"ended_at"`
	Audience          []collabPublicationAudience `json:"audience"`
	// Documents is empty when the snapshot releases none.
	Documents []collabPublicationDocument `json:"documents"`
	NoRecall  string                      `json:"no_recall"`
}

type collabPublicationAudience struct {
	PrincipalID string `json:"principal_id"`
	QueryGrant  string `json:"query_grant"`
}

type collabPublicationDocument struct {
	SourceID       string `json:"source_id"`
	Path           string `json:"path"`
	Section        string `json:"section"`
	Revision       string `json:"revision"`
	Kind           string `json:"kind"`
	Classification string `json:"classification"`
	Size           int    `json:"size"`
	Lines          int    `json:"lines"`
	ContentSHA256  string `json:"content_sha256"`
}

// newCollabPublicationView checks that the preview is whole and returns what
// the page shows, with the content of each document in the order of the view.
// A preview that lacks a part is a failed read: it is never shown as a smaller
// snapshot, and nothing is offered on it.
func newCollabPublicationView(id string, p collab.SnapshotPreview) (collabPublicationView, []string, error) {
	s := p.Snapshot
	if s.ID != id || s.Owner == nil || s.ManifestDigest == "" || len(s.Owner.Audience) == 0 {
		return collabPublicationView{}, nil, errors.New("collab page: incomplete snapshot preview")
	}
	v := collabPublicationView{
		ID: s.ID, State: s.State, EffectiveState: s.EffectiveState,
		ProjectID: p.Project.ID, ProjectTitle: p.Project.Title, OwnerPrincipal: p.Project.OwnerPrincipal,
		OwnerTenant: p.Project.OwnerTenant, AuthorityRevision: p.Project.AuthorityRevision, Archived: p.Project.Archived,
		Schema: collabSnapshotSchema, ManifestDigest: s.ManifestDigest, Salt: s.Owner.Salt,
		BaseVersion: s.Owner.BaseVersion, Version: s.Version, ReplacesVersion: p.ReplacesVersion, RetainDays: s.RetainDays,
		CreatedAt: collabPageTime(&s.CreatedAt), StageExpiresAt: collabPageTime(&s.Owner.StageExpiresAt),
		PublishedAt: collabPageTime(s.PublishedAt), RetainUntil: collabPageTime(s.RetainUntil), EndedAt: collabPageTime(s.EndedAt),
		NoRecall: collabNoRecall,
	}
	for _, prn := range s.Owner.Audience {
		grant := p.AudienceGrant[prn]
		if grant == "" {
			return collabPublicationView{}, nil, errors.New("collab page: audience member without a grant state")
		}
		v.Audience = append(v.Audience, collabPublicationAudience{PrincipalID: prn, QueryGrant: grant})
	}
	// Only a live stage or publication of a live project releases documents.
	if p.Project.Archived || (s.EffectiveState != collab.SnapshotStateStaged && s.EffectiveState != collab.SnapshotStatePublished) {
		return v, nil, nil
	}
	if len(s.Sources) == 0 || len(p.Contents) != len(s.Sources) {
		return collabPublicationView{}, nil, errors.New("collab page: snapshot preview without all its documents")
	}
	contents := make([]string, 0, len(s.Sources))
	for i := range s.Sources {
		src := s.Sources[i]
		content, ok := p.Contents[src.SourceID]
		if !ok {
			return collabPublicationView{}, nil, errors.New("collab page: document without content")
		}
		contents = append(contents, content)
		v.Documents = append(v.Documents, collabPublicationDocument(src))
	}
	return v, contents, nil
}

func collabPageTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// lines are the facts of the snapshot that hold no stored free text. The
// project title and the labels of the documents are in blocks, which hide
// nothing.
func (v collabPublicationView) lines() []string {
	state := v.EffectiveState
	if v.State != v.EffectiveState {
		state += " (stored as " + v.State + ")"
	}
	out := []string{
		"Snapshot: " + v.ID,
		"State: " + state,
		"Project: " + v.ProjectID + ", owner team: " + v.OwnerTenant + ". Its title is shown below.",
		"Owner: " + v.OwnerPrincipal,
		"Authority revision: " + strconv.FormatInt(v.AuthorityRevision, 10),
		"Manifest schema: " + v.Schema,
		"Manifest digest: " + v.ManifestDigest,
		"Salt (shown to you only): " + v.Salt,
		"Base version: " + strconv.FormatInt(v.BaseVersion, 10),
	}
	if v.Version != 0 {
		out = append(out, "Version: "+strconv.FormatInt(v.Version, 10))
	}
	if v.State == collab.SnapshotStateStaged && v.Archived {
		out = append(out, "This stage belongs to an archived project: it can no longer be published, only discarded.")
	} else if v.State == collab.SnapshotStateStaged {
		if v.ReplacesVersion != 0 {
			out = append(out, "Replaces: published version "+strconv.FormatInt(v.ReplacesVersion, 10)+". Publishing deletes its documents.")
		} else {
			out = append(out, "Replaces: nothing; no version of this project is published now.")
		}
	}
	days := strconv.Itoa(v.RetainDays)
	out = append(out, "Retention: "+days+" days. A publication is kept for "+days+" times 24 hours from the moment it is published, then its documents are deleted.",
		"Staged: "+v.CreatedAt+", stage expires: "+v.StageExpiresAt)
	if v.State == collab.SnapshotStateStaged && v.EffectiveState == collab.StateExpired {
		out = append(out, "This stage has expired: it can no longer be published, only discarded.")
	}
	if v.PublishedAt != "" {
		out = append(out, "Published: "+v.PublishedAt+", retained until: "+v.RetainUntil)
	}
	if v.EndedAt != "" {
		out = append(out, "Ended: "+v.EndedAt)
	}
	out = append(out, fmt.Sprintf("Audience: %d. A member named here can read the publication only while holding a live %s grant.", len(v.Audience), collab.OperationQuery))
	for _, a := range v.Audience {
		out = append(out, "Audience member: "+a.PrincipalID+", "+collab.OperationQuery+" grant: "+a.QueryGrant)
	}
	if len(v.Documents) == 0 {
		out = append(out, "The documents of this snapshot are not shown.")
	} else {
		total := 0
		for i := range v.Documents {
			total += v.Documents[i].Size
		}
		out = append(out, fmt.Sprintf("Documents: %d, %d bytes in total. The labels, digest and exact content of each are shown below; a character the page would hide or alter is shown as a marker.", len(v.Documents), total))
	}
	if v.Archived {
		out = append(out, "This project is archived.")
	}
	return append(out, v.NoRecall)
}

// blocks are the project title and, for each document, its metadata and its
// exact content.
func (v collabPublicationView) blocks(contents []string) []collabPageBlock {
	out := []collabPageBlock{newCollabPageBlock("Project title", v.ProjectTitle)}
	for i := range v.Documents {
		d := &v.Documents[i]
		name := fmt.Sprintf("Document %d of %d", i+1, len(v.Documents))
		tail := fmt.Sprintf("\nkind: %s\nclassification: %s\nsize: %d bytes\nlines: %d\ncontent_sha256: %s",
			d.Kind, d.Classification, d.Size, d.Lines, d.ContentSHA256)
		if d.Kind == collab.SourceKindSummary {
			tail += "\nnote: a summary is generated text, not authored evidence"
		}
		meta := slices.Concat(collabPlain("source_id: "+d.SourceID+"\npath: "), collabPath(d.Path),
			collabPlain("\nsection: "), collabLabel(d.Section), collabPlain("\nrevision: "), collabLabel(d.Revision), collabPlain(tail))
		out = append(out, newCollabPartsBlock(collabPlain(name+": metadata"), meta),
			newCollabHeadedBlock(slices.Concat(collabPlain(name+": content of "), collabPath(d.Path)), contents[i]))
	}
	return out
}

// allowed lists the decisions on the snapshot. An expired stage, and the stage
// of an archived project, can no longer be published, but can still be
// discarded: discarding only takes content away (contract C14).
func (v collabPublicationView) allowed() []string {
	switch {
	case v.State != collab.SnapshotStateStaged:
		return nil
	case !v.Archived && v.EffectiveState == collab.SnapshotStateStaged:
		return []string{collabDecisionPublish, collabDecisionDiscard}
	}
	return []string{collabDecisionDiscard}
}

// publicationPageKinds are the page kinds of the snapshot publication pages
// (mctl-api#1231).
func publicationPageKinds(_ *collabDecider, svc collab.PublicationService) []collabPageKind {
	return []collabPageKind{{
		Kind: collabKindPublication, PathPrefix: collabPublicationPagePrefix, ValidID: collabSnapshotIDRe.MatchString,
		Large:    true,
		Identify: func(f *collabAuditFields, id string) { f.Extra["snapshot_id"] = id },
		Read: func(ctx context.Context, id, signer string) (collabPageRecord, *collabRefusal) {
			preview, err := svc.GetSnapshotPreviewFor(ctx, id, signer)
			if err != nil {
				return collabPageRecord{}, collabPublicationReadRefusal(id, err)
			}
			v, contents, err := newCollabPublicationView(id, preview)
			if err != nil {
				return collabPageRecord{}, collabReadUnavailable(collabKindPublication, err)
			}
			return collabPublicationRecord(svc, signer, v, contents), nil
		},
	}}
}

// collabPublicationRecord is the page record of one snapshot as read for its
// owner.
func collabPublicationRecord(svc collab.PublicationService, signer string, v collabPublicationView, contents []string) collabPageRecord {
	// The audit entry of an applied decision states what the store answered.
	state, version := v.EffectiveState, v.Version
	allowed, title := v.allowed(), "Publish or discard this snapshot"
	if v.Archived {
		title = "Discard this snapshot"
	}
	return collabPageRecord{
		View: v, Title: title, Lines: v.lines(), Blocks: v.blocks(contents), Wide: true,
		// The framework refuses the page of an archived project, which would
		// also withhold the one decision such a page still has.
		Archived: v.Archived && len(allowed) == 0, Allowed: allowed, Buttons: collabPublicationButtons,
		// Ids, versions, states and counts only: never content, a path or
		// another label, the title or the salt (contract C15).
		Audit: func(f *collabAuditFields) {
			f.ProjectID, f.OwnerPrincipal = v.ProjectID, v.OwnerPrincipal
			f.RevisionObserved = &v.AuthorityRevision
			f.Extra["snapshot_state"] = state
			if version != 0 {
				f.Extra["snapshot_version"] = strconv.FormatInt(version, 10)
			}
			f.Extra["audience_count"] = strconv.Itoa(len(v.Audience))
			// A snapshot that releases no documents has an unknown count
			// here, not none.
			if len(v.Documents) != 0 {
				f.Extra["document_count"] = strconv.Itoa(len(v.Documents))
			}
		},
		Apply: func(ctx context.Context, decision string) error {
			var out collab.Snapshot
			var err error
			switch decision {
			case collabDecisionPublish:
				// The digest of the record as read, which the shown digest
				// has just been checked to cover.
				out, err = svc.PublishSnapshot(ctx, v.ID, signer, v.ManifestDigest)
			case collabDecisionDiscard:
				out, err = svc.DiscardSnapshot(ctx, v.ID, signer)
			default:
				return errCollabNoSuchDecision
			}
			if err != nil {
				return err
			}
			state, version = out.EffectiveState, out.Version
			return nil
		},
		Failure: collabPublicationFailure,
	}
}

// collabPublicationReadRefusal answers a failed preview. An unknown snapshot
// and a signer who does not own it read the same.
func collabPublicationReadRefusal(id string, err error) *collabRefusal {
	switch {
	case errors.Is(err, collab.ErrNotFound), errors.Is(err, collab.ErrWrongSigner), errors.Is(err, collab.ErrNotOwner):
		return collabReadNotFound(collabCodeSnapshotNotFound)
	case errors.Is(err, collab.ErrBusy):
		return &collabRefusal{status: http.StatusServiceUnavailable, msg: collabPublicationBusy, audit: collabCodeBusy}
	case errors.Is(err, collab.ErrDigestMismatch):
		slog.Error("collab page: stored snapshot does not match its digest", "snapshot_id", id)
		return &collabRefusal{status: http.StatusConflict, msg: collabPublicationMismatch, audit: collabCodeDigestMismatch}
	}
	return collabReadUnavailable(collabKindPublication, err)
}

// collabPublicationFailure names the refusals of a publication decision. Any
// other error stays a failure of the store.
func collabPublicationFailure(err error) (collabPageFailure, bool) {
	status, code := collabErrorCode(err, collabResProject, collabCodeNotOwner)
	f := collabPageFailure{Status: status, Code: code}
	switch {
	case errors.Is(err, collab.ErrNotFound), errors.Is(err, collab.ErrWrongSigner), errors.Is(err, collab.ErrNotOwner):
		f.Code, f.NotFound = collabCodeSnapshotNotFound, true
	case errors.Is(err, collab.ErrStateConflict):
		f.Message = collabPublicationConflict
	case errors.Is(err, collab.ErrExpired):
		f.Message = collabPublicationExpired
	case errors.Is(err, collab.ErrDigestMismatch):
		f.Message = collabPublicationMismatch
	case errors.Is(err, collab.ErrNotMember):
		f.Message = collabPublicationNotMember
	case errors.Is(err, collab.ErrArchived):
		f.Message = collabPublicationArchived
	case errors.Is(err, collab.ErrAccessDenied):
		f.Message = collabPublicationRoleLost
	case errors.Is(err, collab.ErrOwnerRoleUnavailable):
		f.Message = collabPublicationRoleUnknown
	case errors.Is(err, collab.ErrBusy):
		f.Message = collabPublicationBusy
	default:
		return collabPageFailure{}, false
	}
	return f, true
}
