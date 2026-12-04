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
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Staging, preview, publication and withdrawal of snapshots (mctl-api#1231,
// contract C3, C7, C13). Nothing a stage holds is readable by anyone but the
// project owner until PublishSnapshot, which only the trusted decide page
// calls.

var _ PublicationService = (*Store)(nil)

// AudienceGrantNone is the grant state SnapshotPreview.AudienceGrant reports
// for an audience principal without a live query grant. With one it reports the
// grant's effective state.
const AudienceGrantNone = "none"

// Event kinds of snapshot state changes. Their detail holds ids, versions and
// counts only.
const (
	eventSnapshotStaged     = "snapshot_staged"
	eventSnapshotPublished  = "snapshot_published"
	eventSnapshotSuperseded = "snapshot_superseded"
	eventSnapshotDiscarded  = "snapshot_discarded"
	eventSnapshotUnshared   = "snapshot_unshared"
	eventSnapshotPurged     = "snapshot_purged"
)

const stageRequestSchema = "mctl.collab.stage.v1"

type stageRequestDocument struct {
	Path           string `json:"path"`
	Section        string `json:"section"`
	Revision       string `json:"revision"`
	Kind           string `json:"kind"`
	Classification string `json:"classification"`
	ContentSHA256  string `json:"content_sha256"`
}

// stageRequestDigest identifies the arguments of a stage for its idempotency
// key: project, audience as a set, retention and the documents in order. The
// strings must already be known to be UTF-8.
func stageRequestDigest(in StageInput) (string, error) {
	audience := slices.Sorted(slices.Values(in.Audience))
	docs := make([]stageRequestDocument, len(in.Documents))
	for i, d := range in.Documents {
		docs[i] = stageRequestDocument{Path: d.Path, Section: d.Section, Revision: d.Revision,
			Kind: d.Kind, Classification: d.Classification, ContentSHA256: ContentSHA256([]byte(d.Content))}
	}
	canon, err := canonicalJSON(struct {
		Schema     string                 `json:"schema"`
		ProjectID  string                 `json:"project_id"`
		Audience   []string               `json:"audience"`
		RetainDays int                    `json:"retain_days"`
		Documents  []stageRequestDocument `json:"documents"`
	}{stageRequestSchema, in.ProjectID, audience, in.RetainDays, docs})
	if err != nil {
		return "", err
	}
	return ContentSHA256(canon), nil
}

// documentsOf derives the stored form of the documents of a stage.
func documentsOf(in StageInput) []storedDocument {
	out := make([]storedDocument, len(in.Documents))
	for i, d := range in.Documents {
		content := []byte(d.Content)
		out[i] = storedDocument{Content: content, Source: Source{
			SourceID: SourceID(in.ProjectID, d.Path, d.Section), Path: d.Path, Section: d.Section,
			Revision: d.Revision, Kind: d.Kind, Classification: d.Classification,
			Size: len(content), Lines: LineCount(content), ContentSHA256: ContentSHA256(content),
		}}
	}
	return out
}

// StageSnapshot stores a snapshot for the owner to look at and publish. It
// releases nothing to anyone else. RetainDays zero means the maximum, 30.
//
// A replay of (actor, key) with the same arguments returns the stored record in
// its current state; with other arguments it is ErrIdempotencyConflict. Like
// the preview, a replay releases Sources only of a stage or publication that is
// still live once its fence has committed, and only if every stored byte still
// matches the digests. A non-owner is
// ErrNotOwner if an active member and ErrNotFound otherwise.
func (s *Store) StageSnapshot(ctx context.Context, in StageInput) (Snapshot, error) {
	if in.RetainDays == 0 {
		in.RetainDays = MaxSnapshotRetainDays
	}
	if err := validateStageShape(in); err != nil {
		return Snapshot{}, err
	}
	// Screening is work that needs no lock, but its refusal ranks after those
	// of authority and limits, so it is reported from inside the fence.
	contentErr := validateStageContent(in.Documents)
	request, err := stageRequestDigest(in)
	if err != nil {
		return Snapshot{}, err
	}
	docs := documentsOf(in)
	slices.SortFunc(docs, func(a, b storedDocument) int { return compareSources(a.Source, b.Source) })

	// Only the owner stages, and the owner never changes: anyone else is
	// answered before the call waits for the project. The lookup and the fence
	// share the budget of the call.
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	wait := fenceSlotWait
	if err := s.boundedLookup(ctx, &wait, func(ctx context.Context) error {
		return projectRelation(ctx, s.pool, in.ProjectID, in.Actor)
	}); err != nil {
		return Snapshot{}, err
	}

	var (
		out      Snapshot
		project  Project
		replayed snapshotRow
		stored   []storedDocument
		release  bool // the stored sources of a replay
	)
	err = s.fenced(ctx, in.ProjectID, fenceBounded, wait, nil, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
		out, project, replayed, stored, release = Snapshot{}, *p, snapshotRow{}, nil, false
		if err := s.requireOwnerInTx(p, in.Actor, true); err != nil {
			return err
		}
		prev, err := scanSnapshot(tx.QueryRow(ctx, `SELECT `+snapshotCols+` FROM collab_snapshots
			WHERE created_by = $1 AND idempotency_key = $2`, in.Actor, in.IdempotencyKey))
		switch {
		case err == nil:
			if prev.RequestDigest != request {
				return ErrIdempotencyConflict
			}
			if err := prev.checkRecord(); err != nil {
				return err
			}
			out = prev.ownerSnapshot(p, nil, now)
			out.Replayed = true
			if !releasable(out.EffectiveState) {
				return nil
			}
			replayed, release = prev, true
			stored, err = readDocuments(ctx, tx, prev.ID)
			return err
		case !errors.Is(err, pgx.ErrNoRows):
			return fmt.Errorf("collab: idempotency lookup: %w", err)
		}
		row, err := s.newStage(ctx, tx, p, in, request, docs, contentErr, now)
		if err != nil {
			return err
		}
		out = row.ownerSnapshot(p, sourcesOf(docs), now)
		return nil
	})
	if err != nil {
		return Snapshot{}, err
	}
	if release {
		// As releaseMetadata: an end that passed before the commit returned
		// releases nothing, and the record is answered as it now is.
		committed := s.now()
		if !releasable(replayed.effectiveState(committed)) {
			out = replayed.ownerSnapshot(&project, nil, committed)
			out.Replayed = true
			return out, nil
		}
		if err := replayed.verify(stored); err != nil {
			return Snapshot{}, err
		}
		out.Sources = sourcesOf(stored)
	}
	return out, nil
}

// newStage checks audience, limits and content, in that order, and inserts the
// stage.
func (s *Store) newStage(ctx context.Context, tx pgx.Tx, p *Project, in StageInput, request string, docs []storedDocument, contentErr error, now time.Time) (snapshotRow, error) {
	principals := slices.Sorted(slices.Values(in.Audience))
	invitations, err := activeInvitations(ctx, tx, p.ID, principals)
	if err != nil {
		return snapshotRow{}, err
	}
	audience := make([]snapshotMember, len(principals))
	for i, prn := range principals {
		invitation, ok := invitations[prn]
		if !ok {
			return snapshotRow{}, ErrNotMember
		}
		audience[i] = snapshotMember{PrincipalID: prn, InvitationID: invitation}
	}
	var live, recent int
	if err := tx.QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE state = 'staged' AND ended_at IS NULL AND stage_expires_at > $2),
		count(*) FILTER (WHERE created_at > $3)
		FROM collab_snapshots WHERE project_id = $1`, p.ID, now, now.Add(-24*time.Hour)).Scan(&live, &recent); err != nil {
		return snapshotRow{}, fmt.Errorf("collab: count stages: %w", err)
	}
	if live >= MaxLiveStagesPerProject || recent >= MaxStagesPerDay {
		return snapshotRow{}, ErrLimitSnapshots
	}
	if contentErr != nil {
		return snapshotRow{}, contentErr
	}
	base, err := maxVersion(ctx, tx, p.ID)
	if err != nil {
		return snapshotRow{}, err
	}
	id, err := newID(snapshotPrefix, now)
	if err != nil {
		return snapshotRow{}, err
	}
	salt, err := NewSalt()
	if err != nil {
		return snapshotRow{}, err
	}
	row := snapshotRow{ID: id, ProjectID: p.ID, CreatedBy: in.Actor, State: SnapshotStateStaged,
		BaseVersion: base, Salt: salt, RequestDigest: request, Audience: audience, RetainDays: in.RetainDays,
		CreatedAt: now, StageExpiresAt: now.Add(SnapshotStageTTL)}
	row.ManifestDigest, err = ManifestDigest(ManifestInput{ProjectID: p.ID, Salt: salt, BaseVersion: base,
		RetainDays: in.RetainDays, Audience: principals, Documents: sourcesOf(docs)})
	if err != nil {
		return snapshotRow{}, err
	}
	members, err := json.Marshal(audience)
	if err != nil {
		return snapshotRow{}, fmt.Errorf("collab: audience: %w", err)
	}
	total := 0
	for i := range docs {
		total += docs[i].Size
	}
	if _, err := tx.Exec(ctx, `INSERT INTO collab_snapshots
		(id, project_id, created_by, state, base_version, salt, manifest_digest, request_digest, idempotency_key,
		 audience, retain_days, document_count, total_bytes, created_at, stage_expires_at)
		VALUES ($1, $2, $3, 'staged', $4, $5, $6, $7, $8, $9::jsonb, $10, $11, $12, $13, $14)`,
		id, p.ID, in.Actor, base, salt, row.ManifestDigest, request, in.IdempotencyKey,
		string(members), in.RetainDays, len(docs), total, now, row.StageExpiresAt); err != nil {
		// The key is unique per actor while the lock is per project, so two
		// projects of one owner can race to it.
		if uniqueViolationOn(err, "idempotency_key") {
			return snapshotRow{}, ErrIdempotencyConflict
		}
		return snapshotRow{}, fmt.Errorf("collab: insert snapshot: %w", err)
	}
	for i := range docs {
		d := &docs[i]
		if _, err := tx.Exec(ctx, `INSERT INTO collab_snapshot_documents (snapshot_id, `+sourceCols+`, content)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			id, d.SourceID, d.Path, d.Section, d.Revision, d.Kind, d.Classification, d.Size, d.Lines, d.ContentSHA256, d.Content); err != nil {
			return snapshotRow{}, fmt.Errorf("collab: insert document: %w", err)
		}
	}
	return row, s.appendEvent(ctx, tx, p, eventSnapshotStaged, in.Actor, "", map[string]any{
		"snapshot_id": id, "base_version": base, "document_count": len(docs), "total_bytes": total,
		"audience_count": len(audience), "retain_days": in.RetainDays})
}

// compareSources is sourceOrder in Go: path, then section, by bytes.
func compareSources(a, b Source) int {
	return cmp.Or(strings.Compare(a.Path, b.Path), strings.Compare(a.Section, b.Section))
}

// projectOfSnapshot binds a record-addressed call of the owner without taking
// a lock: a project's owner and a snapshot's project never change. A malformed
// or unknown id is ErrNotFound and any other signer ErrWrongSigner; the pages
// answer both with the one not-found page. ctx carries the budget of the whole
// call, which the fence that follows shares.
//
// A bounded call passes what is left of its slot wait and looks the snapshot up
// under a slot; a de-escalation passes nil and takes none, here as in its
// fence.
func (s *Store) projectOfSnapshot(ctx context.Context, id, signer string, wait *time.Duration) (string, error) {
	if !csnRe.MatchString(id) || !validPrincipal(signer) {
		return "", ErrNotFound
	}
	var projectID, owner string
	find := func(ctx context.Context) error {
		err := s.pool.QueryRow(ctx, `SELECT p.id, p.owner_principal FROM collab_snapshots s
			JOIN collab_projects p ON p.id = s.project_id WHERE s.id = $1`, id).Scan(&projectID, &owner)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("collab: find snapshot: %w", err)
		}
		return nil
	}
	var err error
	if wait == nil {
		err = find(ctx)
	} else {
		err = s.boundedLookup(ctx, wait, find)
	}
	if err != nil {
		return "", err
	}
	if signer != owner {
		return "", ErrWrongSigner
	}
	return projectID, nil
}

// GetSnapshotPreviewFor is what the publication page shows the project owner,
// who needs no tenant role to look. Archived is reported as data. Sources and
// Contents are released only for a stage or publication of a live project that
// is still live once the fence has committed (contract C8), and only if every
// stored byte still matches the digests. One that ended meanwhile is answered as
// the expired record, without them.
func (s *Store) GetSnapshotPreviewFor(ctx context.Context, snapshotID, signer string) (SnapshotPreview, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	wait := fenceSlotWait
	projectID, err := s.projectOfSnapshot(ctx, snapshotID, signer, &wait)
	if err != nil {
		return SnapshotPreview{}, err
	}
	var (
		row      snapshotRow
		docs     []storedDocument
		out      SnapshotPreview
		project  Project
		live     bool
		replaced *metadataRecord // the publication a stage would replace
	)
	err = s.fenced(ctx, projectID, fenceBounded, wait, nil, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
		docs, out, project, live, replaced = nil, SnapshotPreview{}, *p, false, nil
		var err error
		if row, err = getSnapshot(ctx, tx, p.ID, snapshotID); err != nil {
			return err
		}
		if err := row.checkRecord(); err != nil {
			return err
		}
		live = p.ArchivedAt == nil && releasable(row.effectiveState(now))
		if live {
			if docs, err = readDocuments(ctx, tx, row.ID); err != nil {
				return err
			}
		}
		out.Project = ProjectFacts{ID: p.ID, Title: p.Title, OwnerPrincipal: p.OwnerPrincipal, OwnerTenant: p.OwnerTenant,
			AuthorityRevision: p.AuthorityRevision, Archived: p.ArchivedAt != nil}
		out.Snapshot = row.ownerSnapshot(p, nil, now)
		if out.AudienceGrant, err = s.audienceGrants(ctx, tx, p.ID, row.principals(), now); err != nil {
			return err
		}
		if row.State != SnapshotStateStaged {
			return nil
		}
		replaced, err = replacedPublication(ctx, tx, p.ID)
		return err
	})
	if err != nil {
		return SnapshotPreview{}, err
	}
	if replaced != nil {
		if out.ReplacesVersion, err = replaced.replacedVersion(); err != nil {
			return SnapshotPreview{}, err
		}
	}
	if !live {
		return out, nil
	}
	// As releaseMetadata.
	if committed := s.now(); !releasable(row.effectiveState(committed)) {
		out.Snapshot = row.ownerSnapshot(&project, nil, committed)
		return out, nil
	}
	if err := row.verify(docs); err != nil {
		return SnapshotPreview{}, err
	}
	out.Snapshot.Sources = sourcesOf(docs)
	out.Contents = make(map[string]string, len(docs))
	for i := range docs {
		out.Contents[docs[i].SourceID] = string(docs[i].Content)
	}
	return out, nil
}

// replacedPublication reads the project's published row with the metadata of
// its documents, nil without one.
func replacedPublication(ctx context.Context, tx pgx.Tx, projectID string) (*metadataRecord, error) {
	row, err := scanSnapshot(tx.QueryRow(ctx, `SELECT `+snapshotCols+` FROM collab_snapshots
		WHERE project_id = $1 AND state = 'published'`, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("collab: replaced publication: %w", err)
	}
	sources, err := readSources(ctx, tx, row.ID)
	if err != nil {
		return nil, err
	}
	return &metadataRecord{row: row, sources: sources}, nil
}

// replacedVersion is the version of a replaced publication, released only if it
// still matches the manifest. The purge may have emptied the row, which leaves
// only the version to check against it.
func (m *metadataRecord) replacedVersion() (int64, error) {
	verify := func() error { return m.row.verifySources(m.sources) }
	if m.row.EndedAt != nil {
		verify = m.row.verifyVersion
	}
	if err := verify(); err != nil {
		return 0, err
	}
	// A published row always has a version; the table requires it.
	return *m.row.Version, nil
}

// audienceGrants reports the query grant of each audience principal.
func (s *Store) audienceGrants(ctx context.Context, tx pgx.Tx, projectID string, principals []string, now time.Time) (map[string]string, error) {
	out := make(map[string]string, len(principals))
	for _, prn := range principals {
		out[prn] = AudienceGrantNone
	}
	rows, err := tx.Query(ctx, `SELECT `+grantCols+` FROM collab_grants
		WHERE project_id = $1 AND grantee_principal = ANY($2) AND operation = $3 AND state IN ('pending_owner','active')`,
		projectID, principals, OperationQuery)
	if err != nil {
		return nil, fmt.Errorf("collab: audience grants: %w", err)
	}
	grants, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Grant, error) { return s.scanGrant(row, now) })
	if err != nil {
		return nil, fmt.Errorf("collab: audience grants: %w", err)
	}
	for i := range grants {
		out[grants[i].GranteePrincipal] = grants[i].EffectiveState
	}
	return out, nil
}

// PublishSnapshot makes the stage the project's one published snapshot, if
// under the project lock all of this holds: signer is the owner and holds the
// owner role now; the project is not archived; the snapshot is staged and
// unexpired; the stored digest, the one recomputed from the stored rows and
// expectedManifestDigest are equal; nothing was published since the stage; and
// every audience principal is still the member it was staged for. The previous
// publication is superseded and its documents deleted in the same transaction.
//
// A stage past its expiry is ErrExpired, another state or a newer publication
// ErrStateConflict, a changed audience member ErrNotMember. A replay succeeds
// only while the snapshot is still effectively published with that digest, also
// once its fence has committed.
func (s *Store) PublishSnapshot(ctx context.Context, snapshotID, signer, expectedManifestDigest string) (Snapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	wait := fenceSlotWait
	projectID, err := s.projectOfSnapshot(ctx, snapshotID, signer, &wait)
	if err != nil {
		return Snapshot{}, err
	}
	var out Snapshot
	err = s.fenced(ctx, projectID, fenceBounded, wait, nil, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
		out = Snapshot{}
		if err := s.requireOwnerInTx(p, signer, true); err != nil {
			return err
		}
		row, err := getSnapshot(ctx, tx, p.ID, snapshotID)
		if err != nil {
			return err
		}
		if err := row.checkRecord(); err != nil {
			return err
		}
		state := row.effectiveState(now)
		switch {
		case state == SnapshotStateStaged, state == SnapshotStatePublished:
		case row.State == SnapshotStateStaged:
			return ErrExpired
		default:
			return ErrStateConflict
		}
		docs, err := readDocuments(ctx, tx, row.ID)
		if err != nil {
			return err
		}
		if err := row.verify(docs); err != nil {
			return err
		}
		if row.ManifestDigest != expectedManifestDigest {
			return ErrDigestMismatch
		}
		if state == SnapshotStatePublished {
			out = row.ownerSnapshot(p, sourcesOf(docs), now)
			out.Replayed = true
			return nil
		}
		if err := s.publishStage(ctx, tx, p, &row, signer, now); err != nil {
			return err
		}
		out = row.ownerSnapshot(p, sourcesOf(docs), now)
		return nil
	})
	if err != nil {
		return Snapshot{}, err
	}
	// A replay only releases, so a retention that passed before the commit
	// returned is refused as one that had passed before the call. A publication
	// made by this call is a change that has been applied, and is answered.
	if out.Replayed && !out.RetainUntil.After(s.now()) {
		return Snapshot{}, ErrStateConflict
	}
	return out, nil
}

// publishStage checks version and audience, supersedes the current publication
// and publishes row, whose digests the caller has verified.
func (s *Store) publishStage(ctx context.Context, tx pgx.Tx, p *Project, row *snapshotRow, signer string, now time.Time) error {
	latest, err := maxVersion(ctx, tx, p.ID)
	if err != nil {
		return err
	}
	if latest != row.BaseVersion {
		return ErrStateConflict
	}
	invitations, err := activeInvitations(ctx, tx, p.ID, row.principals())
	if err != nil {
		return err
	}
	for _, m := range row.Audience {
		member, err := audienceMember(ctx, tx, p.ID, row.ID, m, invitations[m.PrincipalID])
		if err != nil {
			return err
		}
		if !member {
			return ErrNotMember
		}
	}
	current, err := collectStateRefs(tx.Query(ctx, `SELECT id, state FROM collab_snapshots
		WHERE project_id = $1 AND state = 'published'`, p.ID))
	if err != nil {
		return err
	}
	for _, ref := range current {
		if err := s.endSnapshots(ctx, tx, p, []snapshotEnd{{ref.ID, ref.State, SnapshotStateSuperseded}}, now); err != nil {
			return err
		}
		if err := s.appendEvent(ctx, tx, p, eventSnapshotSuperseded, signer, "",
			map[string]any{"snapshot_id": ref.ID, "superseded_by": row.ID}); err != nil {
			return err
		}
	}
	version := latest + 1
	until := now.Add(time.Duration(row.RetainDays) * 24 * time.Hour)
	tag, err := tx.Exec(ctx, `UPDATE collab_snapshots SET state = 'published', version = $3, published_at = $4, retain_until = $5
		WHERE id = $1 AND project_id = $2 AND state = 'staged'`, row.ID, p.ID, version, now, until)
	if err != nil {
		return fmt.Errorf("collab: publish snapshot: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrStateConflict
	}
	row.State, row.Version, row.PublishedAt, row.RetainUntil = SnapshotStatePublished, &version, &now, &until
	return s.appendEvent(ctx, tx, p, eventSnapshotPublished, signer, "",
		map[string]any{"snapshot_id": row.ID, "version": version, "audience_count": len(row.Audience)})
}

// DiscardSnapshot drops one stage and its documents. It only takes content
// away, so it needs neither the owner role nor a live project, and an expired
// stage can be discarded too. A repeat returns the record as replayed; any
// other state is ErrStateConflict.
func (s *Store) DiscardSnapshot(ctx context.Context, snapshotID, signer string) (Snapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	projectID, err := s.projectOfSnapshot(ctx, snapshotID, signer, nil)
	if err != nil {
		return Snapshot{}, err
	}
	var out Snapshot
	err = s.withFence(ctx, projectID, fenceDeescalate, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
		out = Snapshot{}
		row, err := getSnapshot(ctx, tx, p.ID, snapshotID)
		if err != nil {
			return err
		}
		switch row.State {
		case SnapshotStateDiscarded:
			out = row.ownerSnapshot(p, nil, now)
			out.Replayed = true
			return nil
		case SnapshotStateStaged:
		default:
			return ErrStateConflict
		}
		if err := s.endSnapshots(ctx, tx, p, []snapshotEnd{{row.ID, row.State, SnapshotStateDiscarded}}, now); err != nil {
			return err
		}
		if row, err = getSnapshot(ctx, tx, p.ID, snapshotID); err != nil {
			return err
		}
		out = row.ownerSnapshot(p, nil, now)
		return s.appendEvent(ctx, tx, p, eventSnapshotDiscarded, signer, "", map[string]any{"snapshot_id": row.ID})
	})
	if err != nil {
		return Snapshot{}, err
	}
	return out, nil
}

// UnshareProject withdraws the published snapshot and discards every stage of
// the project, those the purge has already emptied included, in one
// transaction. When it returns, nothing in the project is published or
// publishable as of that commit. Only the owner may call it; it needs neither
// the owner role nor a live project. A repeat returns an empty result. Content
// already delivered cannot be recalled.
//
// Emptied stages accumulate until an unshare discards them, so the number of
// statements must not grow with the number of rows: otherwise the history would
// in time push the call past its budget and leave the publication in place.
func (s *Store) UnshareProject(ctx context.Context, projectID, actor string) (UnshareResult, error) {
	if !projectRe.MatchString(projectID) || !validPrincipal(actor) {
		return UnshareResult{}, ErrInvalid
	}
	// The fence of a de-escalation waits for the row as long as the call lasts,
	// so only the owner, who never changes, gets that far. The lookup takes no
	// slot either: releases cannot keep an unshare out. It and the fence share
	// the budget of the call.
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	if err := projectRelation(ctx, s.pool, projectID, actor); err != nil {
		return UnshareResult{}, err
	}
	var out UnshareResult
	err := s.withFence(ctx, projectID, fenceDeescalate, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
		out = UnshareResult{ProjectID: p.ID}
		if err := s.requireOwnerInTx(p, actor, false); err != nil {
			return err
		}
		refs, err := collectStateRefs(tx.Query(ctx, `SELECT id, state FROM collab_snapshots
			WHERE project_id = $1 AND state IN ('staged','published') ORDER BY id`, p.ID))
		if err != nil {
			return err
		}
		ends := make([]snapshotEnd, len(refs))
		events := make([]snapshotEvent, len(refs))
		for i, ref := range refs {
			state, kind := SnapshotStateDiscarded, eventSnapshotDiscarded
			if ref.State == SnapshotStatePublished {
				state, kind = SnapshotStateUnshared, eventSnapshotUnshared
				out.Unshared = append(out.Unshared, ref.ID)
			} else {
				out.Discarded = append(out.Discarded, ref.ID)
			}
			ends[i] = snapshotEnd{ref.ID, ref.State, state}
			events[i] = snapshotEvent{kind, map[string]any{"snapshot_id": ref.ID}}
		}
		if err := s.endSnapshots(ctx, tx, p, ends, now); err != nil {
			return err
		}
		return s.appendSnapshotEvents(ctx, tx, p, actor, events)
	})
	if err != nil {
		return UnshareResult{}, err
	}
	return out, nil
}
