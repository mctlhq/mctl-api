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
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Rows of the snapshot tables and the one transition that ends a snapshot.
// Every function that takes a pgx.Tx runs under the project row lock.

const snapshotCols = `id, project_id, created_by, state, version, base_version, salt, manifest_digest, request_digest,
  audience, retain_days, created_at, stage_expires_at, published_at, retain_until, ended_at`

// snapshotMember is one audience principal with the membership it was named
// under. A rejoin rewrites the membership's invitation, so it no longer
// matches.
type snapshotMember struct {
	PrincipalID  string `json:"principal_id"`
	InvitationID string `json:"invitation_id"`
}

type snapshotRow struct {
	ID, ProjectID, CreatedBy, State     string
	Version                             *int64
	BaseVersion                         int64
	Salt, ManifestDigest, RequestDigest string
	Audience                            []snapshotMember
	RetainDays                          int
	CreatedAt, StageExpiresAt           time.Time
	PublishedAt, RetainUntil, EndedAt   *time.Time
}

func scanSnapshot(row pgx.Row) (snapshotRow, error) {
	var r snapshotRow
	var audience []byte
	if err := row.Scan(&r.ID, &r.ProjectID, &r.CreatedBy, &r.State, &r.Version, &r.BaseVersion, &r.Salt,
		&r.ManifestDigest, &r.RequestDigest, &audience, &r.RetainDays, &r.CreatedAt, &r.StageExpiresAt,
		&r.PublishedAt, &r.RetainUntil, &r.EndedAt); err != nil {
		return snapshotRow{}, err
	}
	if err := json.Unmarshal(audience, &r.Audience); err != nil {
		return snapshotRow{}, fmt.Errorf("collab: snapshot audience: %w", err)
	}
	r.CreatedAt, r.StageExpiresAt = r.CreatedAt.UTC(), r.StageExpiresAt.UTC()
	r.PublishedAt, r.RetainUntil, r.EndedAt = utcTime(r.PublishedAt), utcTime(r.RetainUntil), utcTime(r.EndedAt)
	return r, nil
}

func utcTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

// getSnapshot reads one snapshot of the locked project. No row is ErrNotFound.
func getSnapshot(ctx context.Context, tx pgx.Tx, projectID, id string) (snapshotRow, error) {
	r, err := scanSnapshot(tx.QueryRow(ctx, `SELECT `+snapshotCols+` FROM collab_snapshots
		WHERE id = $1 AND project_id = $2`, id, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return snapshotRow{}, ErrNotFound
	}
	if err != nil {
		return snapshotRow{}, fmt.Errorf("collab: read snapshot: %w", err)
	}
	return r, nil
}

// effectiveState derives expiry. A row whose content the purge has removed is
// expired too, so that a replica with a slower clock never takes it for live.
func (r snapshotRow) effectiveState(now time.Time) string {
	switch r.State {
	case SnapshotStateStaged:
		if r.EndedAt != nil || !r.StageExpiresAt.After(now) {
			return StateExpired
		}
	case SnapshotStatePublished:
		if r.EndedAt != nil || r.RetainUntil == nil || !r.RetainUntil.After(now) {
			return StateExpired
		}
	}
	return r.State
}

func (r snapshotRow) principals() []string {
	out := make([]string, len(r.Audience))
	for i, m := range r.Audience {
		out[i] = m.PrincipalID
	}
	return out
}

// snapshot is the view of the row without the owner facts: what any reader of
// it may see.
func (r snapshotRow) snapshot(p *Project, sources []Source, now time.Time) Snapshot {
	out := Snapshot{
		ID: r.ID, ProjectID: r.ProjectID, ProjectTitle: p.Title, OwnerPrincipal: p.OwnerPrincipal,
		State: r.State, EffectiveState: r.effectiveState(now), ManifestDigest: r.ManifestDigest,
		Sources: sources, AudienceCount: len(r.Audience), RetainDays: r.RetainDays,
		CreatedAt: r.CreatedAt, PublishedAt: r.PublishedAt, RetainUntil: r.RetainUntil, EndedAt: r.EndedAt,
	}
	if r.Version != nil {
		out.Version = *r.Version
	}
	return out
}

// ownerSnapshot is the view of the project owner.
func (r snapshotRow) ownerSnapshot(p *Project, sources []Source, now time.Time) Snapshot {
	out := r.snapshot(p, sources, now)
	out.Owner = &SnapshotOwnerFacts{Audience: r.principals(), BaseVersion: r.BaseVersion, Salt: r.Salt, StageExpiresAt: r.StageExpiresAt}
	return out
}

// storedDocument is one document row with its bytes.
type storedDocument struct {
	Source
	Content []byte
}

const sourceCols = `source_id, path, section, revision, kind, classification, size, lines, content_sha256`

// sourceOrder lists documents the way a person reads them.
const sourceOrder = ` ORDER BY path COLLATE "C", section COLLATE "C"`

// listSources reads the metadata of a snapshot's documents.
func listSources(ctx context.Context, tx pgx.Tx, snapshotID string) ([]Source, error) {
	rows, err := tx.Query(ctx, `SELECT `+sourceCols+` FROM collab_snapshot_documents WHERE snapshot_id = $1`+sourceOrder, snapshotID)
	if err != nil {
		return nil, fmt.Errorf("collab: list sources: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Source, error) {
		var d Source
		err := row.Scan(&d.SourceID, &d.Path, &d.Section, &d.Revision, &d.Kind, &d.Classification, &d.Size, &d.Lines, &d.ContentSHA256)
		return d, err
	})
	if err != nil {
		return nil, fmt.Errorf("collab: list sources: %w", err)
	}
	return out, nil
}

// readDocuments reads a snapshot's documents with their content.
func readDocuments(ctx context.Context, tx pgx.Tx, snapshotID string) ([]storedDocument, error) {
	rows, err := tx.Query(ctx, `SELECT `+sourceCols+`, content FROM collab_snapshot_documents WHERE snapshot_id = $1`+sourceOrder, snapshotID)
	if err != nil {
		return nil, fmt.Errorf("collab: read documents: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (storedDocument, error) {
		var d storedDocument
		err := row.Scan(&d.SourceID, &d.Path, &d.Section, &d.Revision, &d.Kind, &d.Classification, &d.Size, &d.Lines, &d.ContentSHA256, &d.Content)
		return d, err
	})
	if err != nil {
		return nil, fmt.Errorf("collab: read documents: %w", err)
	}
	return out, nil
}

func sourcesOf(docs []storedDocument) []Source {
	out := make([]Source, len(docs))
	for i := range docs {
		out[i] = docs[i].Source
	}
	return out
}

// verify recomputes every digest from the stored rows: each content digest from
// its bytes, then the manifest digest from the metadata, which covers sizes and
// line counts. Anything that no longer matches, a missing document included, is
// ErrDigestMismatch.
func (r snapshotRow) verify(docs []storedDocument) error {
	for i := range docs {
		if ContentSHA256(docs[i].Content) != docs[i].ContentSHA256 {
			return ErrDigestMismatch
		}
	}
	digest, err := ManifestDigest(ManifestInput{
		ProjectID: r.ProjectID, Salt: r.Salt, BaseVersion: r.BaseVersion, RetainDays: r.RetainDays,
		Audience: r.principals(), Documents: sourcesOf(docs),
	})
	// Stored rows that have no faithful manifest do not match the stored one.
	if err != nil || digest != r.ManifestDigest {
		return ErrDigestMismatch
	}
	return nil
}

// maxVersion is the highest version the project ever published; tombstones
// keep it from going down.
func maxVersion(ctx context.Context, tx pgx.Tx, projectID string) (int64, error) {
	var v int64
	if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(version), 0) FROM collab_snapshots WHERE project_id = $1`, projectID).Scan(&v); err != nil {
		return 0, fmt.Errorf("collab: snapshot version: %w", err)
	}
	return v, nil
}

// snapshotStateRef is a snapshot id with its stored state.
type snapshotStateRef struct{ ID, State string }

func collectStateRefs(rows pgx.Rows, err error) ([]snapshotStateRef, error) {
	if err != nil {
		return nil, fmt.Errorf("collab: list snapshots: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[snapshotStateRef])
	if err != nil {
		return nil, fmt.Errorf("collab: list snapshots: %w", err)
	}
	return out, nil
}

// onSnapshotEnded is Store.snapshotEnded. Tests replace it to observe the
// calls, which until the inbox exists have no effect of their own.
var onSnapshotEnded = (*Store).snapshotEnded

// endSnapshot ends the snapshot ref: it moves the row to state, stamps it,
// deletes its documents and, for a published row, ends whatever is pinned to
// it. state equals ref.State when only the content goes (an expired row).
// Every end of a row goes through here.
func (s *Store) endSnapshot(ctx context.Context, tx pgx.Tx, p *Project, ref snapshotStateRef, state string, now time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE collab_snapshots SET state = $4, ended_at = COALESCE(ended_at, $5)
		WHERE id = $1 AND project_id = $2 AND state = $3`, ref.ID, p.ID, ref.State, state, now)
	if err != nil {
		return fmt.Errorf("collab: end snapshot: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrStateConflict
	}
	if _, err := tx.Exec(ctx, `DELETE FROM collab_snapshot_documents WHERE snapshot_id = $1`, ref.ID); err != nil {
		return fmt.Errorf("collab: delete documents: %w", err)
	}
	if ref.State != SnapshotStatePublished {
		return nil
	}
	return onSnapshotEnded(s, ctx, tx, p, ref.ID, now)
}

// projectRelation answers a caller of a project-addressed owner operation who
// is not the owner: ErrNotOwner for an active member, ErrNotFound, as for an
// unknown id, for anyone else.
func projectRelation(ctx context.Context, tx pgx.Tx, p *Project, actor string) error {
	if actor == p.OwnerPrincipal {
		return nil
	}
	var member bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM collab_memberships
		WHERE project_id = $1 AND principal_id = $2 AND state = 'active')`, p.ID, actor).Scan(&member); err != nil {
		return fmt.Errorf("collab: member lookup: %w", err)
	}
	if member {
		return ErrNotOwner
	}
	return ErrNotFound
}

// activeInvitations maps each of principals that is an active member of the
// project to the invitation of that membership.
func activeInvitations(ctx context.Context, tx pgx.Tx, projectID string, principals []string) (map[string]string, error) {
	rows, err := tx.Query(ctx, `SELECT principal_id, invitation_id FROM collab_memberships
		WHERE project_id = $1 AND principal_id = ANY($2) AND state = 'active'`, projectID, principals)
	if err != nil {
		return nil, fmt.Errorf("collab: audience: %w", err)
	}
	members, err := pgx.CollectRows(rows, pgx.RowToStructByPos[snapshotMember])
	if err != nil {
		return nil, fmt.Errorf("collab: audience: %w", err)
	}
	out := make(map[string]string, len(members))
	for _, m := range members {
		out[m.PrincipalID] = m.InvitationID
	}
	return out, nil
}
