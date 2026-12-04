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
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// Rows of the snapshot tables and the one transition that ends snapshots.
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
	// nonFinite says that a stored time is infinite and was left unset; only
	// the reads of the purge produce such a row, see setPurgeTimes.
	nonFinite bool
}

// errStoredAudience says that the stored audience of a snapshot is no audience.
// It carries nothing of it: callers log it.
var errStoredAudience = errors.New("collab: stored audience is malformed")

func scanSnapshot(row pgx.Row) (snapshotRow, error) {
	var r snapshotRow
	var audience []byte
	if err := row.Scan(&r.ID, &r.ProjectID, &r.CreatedBy, &r.State, &r.Version, &r.BaseVersion, &r.Salt,
		&r.ManifestDigest, &r.RequestDigest, &audience, &r.RetainDays, &r.CreatedAt, &r.StageExpiresAt,
		&r.PublishedAt, &r.RetainUntil, &r.EndedAt); err != nil {
		return snapshotRow{}, err
	}
	// An audience nobody could be found in is a row that cannot be read, not
	// one that names nobody: a snapshot is stored with at least one member.
	// What a decoder says may repeat stored values, so it is not passed on.
	if json.Unmarshal(audience, &r.Audience) != nil || len(r.Audience) == 0 || slices.ContainsFunc(r.Audience, func(m snapshotMember) bool {
		return m.PrincipalID == "" || m.InvitationID == ""
	}) {
		return snapshotRow{}, errStoredAudience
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

// checkRecord holds a row to what the statements that write it make true of
// each other. The manifest covers none of the times, and deciding on a time or a
// state the row cannot have would delete or release on damage, so a row that
// contradicts itself is a failed read, ErrDigestMismatch:
//
//   - a stage expires SnapshotStageTTL after it was created;
//   - a publication happened before its stage expired and is retained for
//     retain_days from then;
//   - a live row the purge emptied was ended no earlier than its expiry;
//   - a row in a terminal state was ended.
//
// Both ends of each comparison were written from one clock reading, or are
// compared as the writer compared them, so the clocks of replicas do not enter.
// retain_days is in the manifest; a deletion by retention verifies that too.
func (r snapshotRow) checkRecord() error {
	if r.nonFinite || !r.StageExpiresAt.Equal(r.CreatedAt.Add(SnapshotStageTTL)) {
		return ErrDigestMismatch
	}
	if r.PublishedAt != nil && (r.RetainUntil == nil || !r.PublishedAt.Before(r.StageExpiresAt) ||
		!r.RetainUntil.Equal(r.PublishedAt.Add(time.Duration(r.RetainDays)*24*time.Hour))) {
		return ErrDigestMismatch
	}
	switch r.State {
	case SnapshotStateStaged:
		if r.EndedAt != nil && r.EndedAt.Before(r.StageExpiresAt) {
			return ErrDigestMismatch
		}
	case SnapshotStatePublished:
		if r.RetainUntil == nil || (r.EndedAt != nil && r.EndedAt.Before(*r.RetainUntil)) {
			return ErrDigestMismatch
		}
	default:
		if r.EndedAt == nil {
			return ErrDigestMismatch
		}
	}
	return nil
}

// recordContradictsSQL holds for a live row of collab_snapshots s whose times
// checkRecord refuses and that a filter on those times could leave out. The list
// of shared snapshots, which selects by time, takes such rows along, so that they
// are refused rather than missing from an answer (see also liveStagesSQL). The
// intervals are in hours, which no time zone stretches.
const recordContradictsSQL = `(s.stage_expires_at <> s.created_at + interval '24 hours'
	OR s.retain_until <> s.published_at + make_interval(hours => s.retain_days * 24)
	OR s.ended_at < COALESCE(s.retain_until, s.stage_expires_at))`

// releasable reports whether a snapshot in the effective state may show its
// sources. An ended or expired one is shown as metadata only, whether or not
// its documents are already deleted.
func releasable(effectiveState string) bool {
	return effectiveState == SnapshotStateStaged || effectiveState == SnapshotStatePublished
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

// readSources reads the metadata of a snapshot's documents, without content.
func readSources(ctx context.Context, tx pgx.Tx, snapshotID string) ([]Source, error) {
	rows, err := tx.Query(ctx, `SELECT `+sourceCols+` FROM collab_snapshot_documents WHERE snapshot_id = $1`+sourceOrder, snapshotID)
	if err != nil {
		return nil, fmt.Errorf("collab: read sources: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Source])
	if err != nil {
		return nil, fmt.Errorf("collab: read sources: %w", err)
	}
	return out, nil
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
	return r.verifySources(sourcesOf(docs))
}

// verifyVersion checks the version of a row that has one. The manifest binds it
// through base_version only: publishing numbers a snapshot base_version + 1
// (contract C4). Any other number is ErrDigestMismatch.
func (r snapshotRow) verifyVersion() error {
	if r.Version != nil && *r.Version != r.BaseVersion+1 {
		return ErrDigestMismatch
	}
	return nil
}

// verifySources is the part of verify that needs no content: the version, and
// the manifest digest recomputed from the document metadata. A release of
// metadata alone needs no more.
func (r snapshotRow) verifySources(sources []Source) error {
	if err := r.checkRecord(); err != nil {
		return err
	}
	if err := r.verifyVersion(); err != nil {
		return err
	}
	digest, err := ManifestDigest(ManifestInput{
		ProjectID: r.ProjectID, Salt: r.Salt, BaseVersion: r.BaseVersion, RetainDays: r.RetainDays,
		Audience: r.principals(), Documents: sources,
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

// snapshotEnd is one transition of endSnapshots: the snapshot, the state it has
// and the one it gets. The two are equal when only the content goes (an expired
// row).
type snapshotEnd struct{ ID, From, To string }

// endSnapshots ends snapshots of the project: it moves each row to its new
// state, stamps it, deletes its documents and, for a published row, ends
// whatever is pinned to it. Every end of a row goes through here.
//
// The rows are written set based: the caller has the budget of one call, which
// a round trip per row would exhaust. There is at most one published row among
// them.
func (s *Store) endSnapshots(ctx context.Context, tx pgx.Tx, p *Project, ends []snapshotEnd, now time.Time) error {
	if len(ends) == 0 {
		return nil
	}
	ids, from, to := make([]string, len(ends)), make([]string, len(ends)), make([]string, len(ends))
	for i, e := range ends {
		ids[i], from[i], to[i] = e.ID, e.From, e.To
	}
	tag, err := tx.Exec(ctx, `UPDATE collab_snapshots s SET state = e.to_state, ended_at = COALESCE(s.ended_at, $5)
		FROM unnest($2::text[], $3::text[], $4::text[]) AS e(id, from_state, to_state)
		WHERE s.id = e.id AND s.project_id = $1 AND s.state = e.from_state`, p.ID, ids, from, to, now)
	if err != nil {
		return fmt.Errorf("collab: end snapshots: %w", err)
	}
	if tag.RowsAffected() != int64(len(ends)) {
		return ErrStateConflict
	}
	if _, err := tx.Exec(ctx, `DELETE FROM collab_snapshot_documents WHERE snapshot_id = ANY($1)`, ids); err != nil {
		return fmt.Errorf("collab: delete documents: %w", err)
	}
	for _, e := range ends {
		if e.From != SnapshotStatePublished {
			continue
		}
		if err := onSnapshotEnded(s, ctx, tx, p, e.ID, now); err != nil {
			return err
		}
	}
	return nil
}

// snapshotEvent is one event of appendSnapshotEvents.
type snapshotEvent struct {
	Kind   string
	Detail map[string]any
}

// appendSnapshotEvents is appendEvent for several events of one actor, without
// a recipient, in one statement. They are numbered in the order given.
func (s *Store) appendSnapshotEvents(ctx context.Context, tx pgx.Tx, p *Project, actor string, events []snapshotEvent) error {
	if len(events) == 0 {
		return nil
	}
	kinds, details := make([]string, len(events)), make([]string, len(events))
	for i, e := range events {
		b, err := json.Marshal(e.Detail)
		if err != nil {
			return fmt.Errorf("collab: event detail: %w", err)
		}
		kinds[i], details[i] = e.Kind, string(b)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO collab_events
		(project_id, seq, kind, actor_principal, owner_principal, recipient_principal, revision_after, detail, created_at)
		SELECT $1, (SELECT COALESCE(MAX(seq), 0) FROM collab_events WHERE project_id = $1) + e.n,
			e.kind, $2, $3, NULL, $4, e.detail::jsonb, $5
		FROM unnest($6::text[], $7::text[]) WITH ORDINALITY AS e(kind, detail, n)`,
		p.ID, actor, p.OwnerPrincipal, p.AuthorityRevision, s.now(), kinds, details); err != nil {
		return fmt.Errorf("collab: append events: %w", err)
	}
	return nil
}

// projectRelation answers what caller is to a project: nil for the owner,
// ErrNotOwner for an active member and ErrNotFound, as for an unknown id, for
// anyone else.
//
// It reads without a lock, so that a call can answer someone with no relation to
// the project before it waits for anything of it: neither a taken slot nor a
// held row then tells them that it exists. The owner of a project never
// changes; whatever else a membership allows is decided again under the lock.
func projectRelation(ctx context.Context, q requestQuerier, projectID, caller string) error {
	var owner, member bool
	err := q.QueryRow(ctx, `SELECT p.owner_principal = $2, EXISTS (SELECT 1 FROM collab_memberships m
		WHERE m.project_id = p.id AND m.principal_id = $2 AND m.state = 'active')
		FROM collab_projects p WHERE p.id = $1`, projectID, caller).Scan(&owner, &member)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return ErrNotFound
	case err != nil:
		return fmt.Errorf("collab: project relation: %w", err)
	case owner:
		return nil
	case member:
		return ErrNotOwner
	}
	return ErrNotFound
}

// requireRelation is projectRelation for a bounded call that any member may
// make: the owner and the members go on to their fence.
func (s *Store) requireRelation(ctx context.Context, wait *time.Duration, projectID, caller string) error {
	return s.boundedLookup(ctx, wait, func(ctx context.Context) error {
		if err := projectRelation(ctx, s.pool, projectID, caller); !errors.Is(err, ErrNotOwner) {
			return err
		}
		return nil
	})
}

// invitationHistory is what the events of a project say of the membership of
// principal: the invitation it was held under when the snapshot was staged, and
// the one accepted last. The events are written under the project lock in the
// transaction of the change they record, and numbered in that order, so no
// clock enters. A snapshot or a membership they do not account for is
// ErrDigestMismatch.
func invitationHistory(ctx context.Context, tx pgx.Tx, projectID, snapshotID, principal string) (atStage, latest string, err error) {
	var before, last *string
	const accepted = `SELECT a.detail->>'invitation_id' FROM collab_events a
		WHERE a.project_id = st.project_id AND a.kind = 'invitation_accepted' AND a.recipient_principal = $3`
	err = tx.QueryRow(ctx, `SELECT (`+accepted+` AND a.seq < st.seq ORDER BY a.seq DESC LIMIT 1),
			(`+accepted+` ORDER BY a.seq DESC LIMIT 1)
		FROM collab_events st WHERE st.project_id = $1 AND st.kind = 'snapshot_staged' AND st.detail->>'snapshot_id' = $2
		ORDER BY st.seq LIMIT 1`, projectID, snapshotID, principal).Scan(&before, &last)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return "", "", ErrDigestMismatch
	case err != nil:
		return "", "", fmt.Errorf("collab: membership history: %w", err)
	case before == nil || last == nil:
		return "", "", ErrDigestMismatch
	}
	return *before, *last, nil
}

// audienceMember judges the audience entry m of a snapshot against the
// membership of its principal: current is the invitation of the active
// membership, "" without one. The manifest does not cover the invitation an
// entry names, so it is held to the history of the project: it must be the one
// in force when the snapshot was staged, and an active membership the one
// accepted last. member says that the principal is still the member the entry
// names; false with a nil error is an observed departure or rejoin, anything
// the history does not bear out is ErrDigestMismatch.
func audienceMember(ctx context.Context, tx pgx.Tx, projectID, snapshotID string, m snapshotMember, current string) (member bool, err error) {
	atStage, latest, err := invitationHistory(ctx, tx, projectID, snapshotID, m.PrincipalID)
	switch {
	case err != nil:
		return false, err
	case m.InvitationID != atStage, current != "" && current != latest:
		return false, ErrDigestMismatch
	}
	return current == m.InvitationID, nil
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
