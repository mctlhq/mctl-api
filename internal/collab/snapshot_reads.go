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
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// Reads of published snapshots (mctl-api#1231, contract C5, C7, C8). Every
// release is decided under the project row lock, in one bounded fence per
// project; nothing is held across calls. What is read there is verified against
// the digests after the commit, and released only if both succeed. Reads write
// nothing.
//
// There are two ways to read. The stored owner reads their own project without
// a grant and without the tenant role, as long as it is not archived. Anyone
// else needs a live query grant and has to be in the audience of the current
// publication under the same membership they were named in, and never receives
// audience principals, salt, base version or stages.

var _ SnapshotService = (*Store)(nil)

var sourceRe = regexp.MustCompile(`^` + sourceIDPrefix + `[0-9a-f]{32}$`)

// currentSnapshot is the project's published snapshot, if it is still
// effectively published at now. None is ErrSnapshotNotFound.
func currentSnapshot(ctx context.Context, tx pgx.Tx, projectID string, now time.Time) (snapshotRow, error) {
	r, err := scanSnapshot(tx.QueryRow(ctx, `SELECT `+snapshotCols+` FROM collab_snapshots
		WHERE project_id = $1 AND state = 'published'`, projectID))
	if errors.Is(err, pgx.ErrNoRows) {
		return snapshotRow{}, ErrSnapshotNotFound
	}
	if err != nil {
		return snapshotRow{}, fmt.Errorf("collab: current snapshot: %w", err)
	}
	if err := r.checkRecord(); err != nil {
		return snapshotRow{}, err
	}
	if r.effectiveState(now) != SnapshotStatePublished {
		return snapshotRow{}, ErrSnapshotNotFound
	}
	return r, nil
}

// currentForReader is the current publication of the locked project as far as
// reader may read it: published, within its retention, with reader in its
// audience and still the member it was published for. A rejoined member reads
// nothing until a new publication names them. Anything else is
// ErrSnapshotNotFound; every other error is a failed read.
//
// It checks no grant, archive or owner role: the caller decides those in the
// same fence. The owner is never in an audience. A reader is turned away only
// by an audience that matches the manifest, which is recomputed for that answer
// (notForReader). For a reader it lets through it checks only the version,
// since a SnapshotRef built from the row carries it; the manifest is then the
// caller's to verify. A version or manifest that does not match is
// ErrDigestMismatch.
func currentForReader(ctx context.Context, tx pgx.Tx, p *Project, reader string, now time.Time) (snapshotRow, error) {
	r, err := currentSnapshot(ctx, tx, p.ID, now)
	if err != nil {
		return snapshotRow{}, err
	}
	i := slices.IndexFunc(r.Audience, func(m snapshotMember) bool { return m.PrincipalID == reader })
	if i < 0 {
		return snapshotRow{}, notForReader(ctx, tx, &r)
	}
	invitations, err := activeInvitations(ctx, tx, p.ID, []string{reader})
	if err != nil {
		return snapshotRow{}, err
	}
	member, err := audienceMember(ctx, tx, p.ID, r.ID, r.Audience[i], invitations[reader])
	if err != nil {
		return snapshotRow{}, err
	}
	if !member {
		return snapshotRow{}, notForReader(ctx, tx, &r)
	}
	if err := r.verifyVersion(); err != nil {
		return snapshotRow{}, err
	}
	return r, nil
}

// notForReader is the answer to a reader the stored audience leaves out. That
// answer is an observation only if the audience is the published one, so the
// manifest, which covers its principals, is recomputed first: rows that do not
// match it are a failed read, never an absence a caller may act on. The
// membership an entry names is not in the manifest: audienceMember holds it to
// the history of the project.
func notForReader(ctx context.Context, tx pgx.Tx, r *snapshotRow) error {
	sources, err := readSources(ctx, tx, r.ID)
	if err != nil {
		return err
	}
	if err := r.verifySources(sources); err != nil {
		return err
	}
	return ErrSnapshotNotFound
}

// authorizeRead decides whether caller may read in the locked project at all:
// the owner path, or a live query grant.
func (s *Store) authorizeRead(ctx context.Context, tx pgx.Tx, p *Project, caller string, now time.Time) (AccessEvidence, error) {
	if caller != p.OwnerPrincipal {
		return s.requireGrantInTx(ctx, tx, p, caller, OperationQuery, now)
	}
	if p.ArchivedAt != nil {
		return AccessEvidence{}, ErrArchived
	}
	return AccessEvidence{AuthorityRevision: p.AuthorityRevision}, nil
}

// currentFor is the current publication as an authorized caller may read it.
func currentFor(ctx context.Context, tx pgx.Tx, p *Project, caller string, now time.Time) (snapshotRow, error) {
	if caller == p.OwnerPrincipal {
		return currentSnapshot(ctx, tx, p.ID, now)
	}
	return currentForReader(ctx, tx, p, caller, now)
}

// metadataRecord is a snapshot read without content, awaiting verification.
type metadataRecord struct {
	row     snapshotRow
	view    Snapshot
	sources []Source
}

func readMetadata(ctx context.Context, tx pgx.Tx, p *Project, row *snapshotRow, caller string, now time.Time) (metadataRecord, error) {
	sources, err := readSources(ctx, tx, row.ID)
	if err != nil {
		return metadataRecord{}, err
	}
	view := row.snapshot(p, nil, now)
	if caller == p.OwnerPrincipal {
		view = row.ownerSnapshot(p, nil, now)
	}
	return metadataRecord{row: *row, view: view, sources: sources}, nil
}

// verified is the view with its sources, if they still match the manifest.
func (m *metadataRecord) verified() (Snapshot, error) {
	if err := m.row.verifySources(m.sources); err != nil {
		return Snapshot{}, err
	}
	out := m.view
	out.Sources = m.sources
	return out, nil
}

// grantHeld refuses a release whose grant is over at now. The owner path has no
// grant.
func grantHeld(ev AccessEvidence, now time.Time) error {
	if ev.GrantID != "" && !ev.ExpiresAt.After(now) {
		return &DeniedError{Reason: ReasonGrantExpired}
	}
	return nil
}

// releaseMetadata reads the current snapshot of one project for caller. With
// stages, the owner also gets the live stages, and an owner with nothing
// published is answered with a zero Snapshot rather than ErrSnapshotNotFound.
// wait is what is left of the slot wait of the call.
//
// A release linearizes at the commit of its fence, and the deadlines it was
// decided under, the end of the grant, of the retention and of each stage, are
// compared again with the clock once that has returned. What the project lock
// protects cannot have changed meanwhile; the owner role is outside the
// database and stands as decided (contract C8).
func (s *Store) releaseMetadata(ctx context.Context, projectID, caller string, wait time.Duration, stages bool) (SnapshotRead, error) {
	var (
		evidence    AccessEvidence
		current     *metadataRecord
		staged      []metadataRecord
		ownerStages bool
	)
	err := s.fenced(ctx, projectID, fenceBounded, wait, nil, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
		evidence, current, staged, ownerStages = AccessEvidence{}, nil, nil, false
		var err error
		if evidence, err = s.authorizeRead(ctx, tx, p, caller, now); err != nil {
			return err
		}
		ownerStages = stages && caller == p.OwnerPrincipal
		row, err := currentFor(ctx, tx, p, caller, now)
		switch {
		case err == nil:
			record, err := readMetadata(ctx, tx, p, &row, caller, now)
			if err != nil {
				return err
			}
			current = &record
		case !ownerStages || !errors.Is(err, ErrSnapshotNotFound):
			return err
		}
		if !ownerStages {
			return nil
		}
		rows, err := liveStages(ctx, tx, p.ID, now)
		if err != nil {
			return err
		}
		for i := range rows {
			if err := rows[i].checkRecord(); err != nil {
				return err
			}
			record, err := readMetadata(ctx, tx, p, &rows[i], caller, now)
			if err != nil {
				return err
			}
			staged = append(staged, record)
		}
		return nil
	})
	if err != nil {
		return SnapshotRead{}, err
	}
	committed := s.now()
	if err := grantHeld(evidence, committed); err != nil {
		return SnapshotRead{}, err
	}
	if current != nil && current.row.effectiveState(committed) != SnapshotStatePublished {
		if !ownerStages {
			return SnapshotRead{}, ErrSnapshotNotFound
		}
		current = nil
	}
	out := SnapshotRead{Evidence: evidence}
	if current != nil {
		if out.Snapshot, err = current.verified(); err != nil {
			return SnapshotRead{}, err
		}
	}
	for i := range staged {
		if staged[i].row.effectiveState(committed) != SnapshotStateStaged {
			continue
		}
		stage, err := staged[i].verified()
		if err != nil {
			return SnapshotRead{}, err
		}
		out.Stages = append(out.Stages, stage)
	}
	return out, nil
}

// liveStagesSQL reads the stages that can still be published, and those not yet
// emptied whose expiry contradicts their creation, so that they are refused
// rather than missing. It stays within the stages not yet ended, which
// collab_snapshots_live_stages indexes.
const liveStagesSQL = `SELECT ` + snapshotCols + ` FROM collab_snapshots s
	WHERE project_id = $1 AND state = 'staged' AND ended_at IS NULL
		AND (stage_expires_at > $2 OR stage_expires_at <> created_at + interval '24 hours')
	ORDER BY created_at, id`

// liveStages reads the stages of a project that can still be published, oldest
// first. Expired rows the purge has not reached are left in the database, and so
// are the emptied ones, which stay "staged" until an unshare: their number has no
// bound and the project lock is held.
func liveStages(ctx context.Context, tx pgx.Tx, projectID string, now time.Time) ([]snapshotRow, error) {
	rows, err := tx.Query(ctx, liveStagesSQL, projectID, now)
	if err != nil {
		return nil, fmt.Errorf("collab: live stages: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (snapshotRow, error) { return scanSnapshot(row) })
	if err != nil {
		return nil, fmt.Errorf("collab: live stages: %w", err)
	}
	return out, nil
}

// GetSnapshot returns the current published snapshot of a project, without
// content. The owner also gets the owner facts and the live stages; with
// nothing published the owner's Snapshot is zero.
//
// A caller who is neither owner nor member is ErrNotFound, as for an unknown
// id, without waiting for anything of the project. A member needs a live query
// grant (DeniedError) and has to be in the audience (ErrSnapshotNotFound). An
// archived project is ErrArchived.
func (s *Store) GetSnapshot(ctx context.Context, projectID, caller string) (SnapshotRead, error) {
	if !projectRe.MatchString(projectID) || !validPrincipal(caller) {
		return SnapshotRead{}, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	wait := fenceSlotWait
	if err := s.requireRelation(ctx, &wait, projectID, caller); err != nil {
		return SnapshotRead{}, err
	}
	return s.releaseMetadata(ctx, projectID, caller, wait, true)
}

// ListSnapshots returns the current snapshots the caller can read, newest
// publication first, at most MaxSharedSnapshotsListed; Truncated says there is
// at least one more. Stages are not listed.
//
// Each candidate project is decided in a fence of its own and left out only if
// that fence established that the caller cannot read it. A failed read, an
// unreadable owner role, a busy project or a digest mismatch fails the whole
// call: a shorter list would claim an absence nobody observed.
//
// A list collects over many fences, so the time bounds of what it holds, the end
// of each grant and retention, are compared with the clock once more before it
// is returned. An item past either is left out: that absence is established.
//
// The whole list, discovery and every fence, has the budget of one call, and
// decides at most maxListCandidates projects. When either runs out before the
// answer is known, the call fails; for the candidates that is
// ErrSnapshotUnavailable.
func (s *Store) ListSnapshots(ctx context.Context, caller string) (SnapshotList, error) {
	if !validPrincipal(caller) {
		return SnapshotList{}, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	candidates, err := s.snapshotCandidates(ctx, caller)
	if err != nil {
		return SnapshotList{}, err
	}
	bound := s.listBound()
	undecided := len(candidates) > bound
	if undecided {
		candidates = candidates[:bound]
	}
	var items []SnapshotRead
	for _, projectID := range candidates {
		read, err := s.releaseMetadata(ctx, projectID, caller, fenceSlotWait, false)
		switch {
		case unreadable(err):
			continue
		case err != nil:
			return SnapshotList{}, err
		}
		items = append(items, read)
		if len(items) <= MaxSharedSnapshotsListed {
			continue
		}
		// One more than a list holds shows that it is truncated, if all of them
		// still stand.
		if items = s.stillReleasable(items); len(items) > MaxSharedSnapshotsListed {
			return SnapshotList{Items: items[:MaxSharedSnapshotsListed], Truncated: true}, nil
		}
	}
	if undecided {
		return SnapshotList{}, fmt.Errorf("%w: list not decided within %d projects", ErrSnapshotUnavailable, bound)
	}
	return SnapshotList{Items: s.stillReleasable(items)}, nil
}

// stillReleasable drops the reads whose grant or retention has ended by now. It
// returns nil if none is left.
func (s *Store) stillReleasable(items []SnapshotRead) []SnapshotRead {
	now := s.now()
	items = slices.DeleteFunc(items, func(r SnapshotRead) bool {
		return grantHeld(r.Evidence, now) != nil || !r.Snapshot.RetainUntil.After(now)
	})
	if len(items) == 0 {
		return nil
	}
	return items
}

// maxListCandidates is the most projects one list of shared snapshots decides.
const maxListCandidates = 500

func (s *Store) listBound() int {
	if s.listCandidates > 0 {
		return s.listCandidates
	}
	return maxListCandidates
}

// unreadable reports a refusal a read fence reached from what it did read: the
// caller cannot read this project's snapshot. Every failure to read or decide
// is something else.
func unreadable(err error) bool {
	return errors.Is(err, ErrNotFound) || errors.Is(err, ErrArchived) ||
		errors.Is(err, ErrAccessDenied) || errors.Is(err, ErrSnapshotNotFound)
}

// audienceUnreadableSQL holds for a stored audience that scanSnapshot refuses to
// read, so that no containment test can quietly find nobody in it.
const audienceUnreadableSQL = `CASE WHEN jsonb_typeof(s.audience) <> 'array' THEN true
	ELSE jsonb_array_length(s.audience) = 0 OR EXISTS (SELECT 1 FROM jsonb_array_elements(s.audience) a
		WHERE jsonb_typeof(a->'principal_id') IS DISTINCT FROM 'string' OR a->>'principal_id' = ''
		OR jsonb_typeof(a->'invitation_id') IS DISTINCT FROM 'string' OR a->>'invitation_id' = '') END`

// snapshotCandidates names the projects whose publication might be readable by
// caller, newest publication first, at most one more than a list decides. It
// takes no lock and decides nothing; a fence does. It starts from the projects
// the caller owns or is a member of, and leaves out what its one read shows to
// be unreadable: an ended or expired publication, an archived project and, for
// anyone but the owner, a project without their live query grant or an audience
// entry whose membership is gone. A membership without an invitation, an
// audience that cannot be read and a row whose times contradict each other
// cannot be judged here, so their fence gets them. An entry whose stored
// membership was altered is left out here; the list releases nothing by that.
//
// It is one statement, so that a publication replaced while a list runs cannot
// fall between two pages of it. It holds a global slot only for its own
// duration.
func (s *Store) snapshotCandidates(ctx context.Context, caller string) ([]string, error) {
	var out []string
	wait := fenceSlotWait
	err := s.boundedLookup(ctx, &wait, func(ctx context.Context) error {
		rows, err := s.pool.Query(ctx, `SELECT s.project_id FROM collab_snapshots s
			JOIN collab_projects p ON p.id = s.project_id
			WHERE s.state = 'published' AND ((s.ended_at IS NULL AND s.retain_until > $2) OR `+recordContradictsSQL+`)
			AND p.archived_at IS NULL
			AND s.project_id IN (SELECT id FROM collab_projects WHERE owner_principal = $1 AND archived_at IS NULL
				UNION ALL SELECT project_id FROM collab_memberships WHERE principal_id = $1 AND state = 'active')
			AND (p.owner_principal = $1 OR (
				EXISTS (SELECT 1 FROM collab_grants g WHERE g.project_id = s.project_id AND g.grantee_principal = $1
					AND g.operation = $3 AND g.state = 'active' AND g.expires_at > $2)
				AND EXISTS (SELECT 1 FROM collab_memberships m
					WHERE m.project_id = s.project_id AND m.principal_id = $1 AND m.state = 'active'
					AND (m.invitation_id IS NULL OR `+audienceUnreadableSQL+` OR s.audience @> jsonb_build_array(
						jsonb_build_object('principal_id', m.principal_id, 'invitation_id', m.invitation_id))))))
			ORDER BY s.published_at DESC, s.id DESC LIMIT $4`, caller, s.now(), OperationQuery, s.listBound()+1)
		if err != nil {
			return fmt.Errorf("collab: snapshot candidates: %w", err)
		}
		if out, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return fmt.Errorf("collab: snapshot candidates: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// contentRead is the current snapshot with its verified content.
type contentRead struct {
	row      snapshotRow
	docs     []storedDocument
	evidence AccessEvidence
	// owner is the project's stored owner, as the fence read it.
	owner string
}

func (c contentRead) ref() SnapshotRef {
	// A published row always has a version; the table requires it.
	return SnapshotRef{SnapshotID: c.row.ID, Version: *c.row.Version, ManifestDigest: c.row.ManifestDigest}
}

// releaseContent reads the current snapshot of a project with its documents.
// pin, if not empty, must name it: any other id is ErrSnapshotSuperseded, but
// only for a caller who may read the current one, and only once that one has
// been verified. The digests are recomputed
// after the commit, and nothing is returned unless both succeed.
func (s *Store) releaseContent(ctx context.Context, projectID, caller, pin string) (contentRead, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	wait := fenceSlotWait
	if err := s.requireRelation(ctx, &wait, projectID, caller); err != nil {
		return contentRead{}, err
	}
	var out contentRead
	err := s.fenced(ctx, projectID, fenceBounded, wait, nil, func(ctx context.Context, tx pgx.Tx, p *Project, now time.Time) error {
		out = contentRead{owner: p.OwnerPrincipal}
		var err error
		if out.evidence, err = s.authorizeRead(ctx, tx, p, caller, now); err != nil {
			return err
		}
		if out.row, err = currentFor(ctx, tx, p, caller, now); err != nil {
			return err
		}
		out.docs, err = readDocuments(ctx, tx, out.row.ID)
		return err
	})
	if err != nil {
		return contentRead{}, err
	}
	// As releaseMetadata.
	committed := s.now()
	if err := grantHeld(out.evidence, committed); err != nil {
		return contentRead{}, err
	}
	if out.row.effectiveState(committed) != SnapshotStatePublished {
		return contentRead{}, ErrSnapshotNotFound
	}
	if err := out.row.verify(out.docs); err != nil {
		return contentRead{}, err
	}
	// Only a publication that was read and verified supersedes another.
	if pin != "" && pin != out.row.ID {
		return contentRead{}, ErrSnapshotSuperseded
	}
	return out, nil
}

// validLineRange is the shape of a read range: 0,0 or 1 <= start <= end.
func validLineRange(start, end int) bool {
	return (start == 0 && end == 0) || (start >= 1 && start <= end)
}

func readRefusal(rule string) error { return fmt.Errorf("%w: read, rule %s", ErrInvalid, rule) }

// ReadSource returns lines of one source of the current snapshot, which
// in.SnapshotID must name. StartLine and EndLine are 0,0 for the whole source
// or an inclusive range within it; the answer names the lines it holds, with
// their line breaks, byte for byte, and Complete says they are all of them.
//
// The content is data supplied by someone else; the server neither reads
// meaning into it nor changes it.
//
// Refusals are those of GetSnapshot, then ErrSnapshotSuperseded for another
// snapshot id, ErrSnapshotNotFound for a source the snapshot does not hold and
// ErrInvalid for a range beyond the source.
func (s *Store) ReadSource(ctx context.Context, in ReadInput) (SourceRead, error) {
	switch {
	case !projectRe.MatchString(in.ProjectID):
		return SourceRead{}, readRefusal("project_id")
	case !validPrincipal(in.Caller):
		return SourceRead{}, readRefusal("caller")
	case !csnRe.MatchString(in.SnapshotID):
		return SourceRead{}, readRefusal("snapshot_id")
	case !sourceRe.MatchString(in.SourceID):
		return SourceRead{}, readRefusal("source_id")
	case !validLineRange(in.StartLine, in.EndLine):
		return SourceRead{}, readRefusal("line_range")
	}
	read, err := s.releaseContent(ctx, in.ProjectID, in.Caller, in.SnapshotID)
	if err != nil {
		return SourceRead{}, err
	}
	i := slices.IndexFunc(read.docs, func(d storedDocument) bool { return d.SourceID == in.SourceID })
	if i < 0 {
		return SourceRead{}, ErrSnapshotNotFound
	}
	d := read.docs[i]
	start, end := in.StartLine, in.EndLine
	if start == 0 {
		start, end = 1, d.Lines
	}
	if end > d.Lines {
		return SourceRead{}, readRefusal("line_range")
	}
	return SourceRead{
		Ref: read.ref(), Evidence: read.evidence, OwnerPrincipal: read.owner, Source: d.Source,
		PublishedAt: *read.row.PublishedAt, RetainUntil: *read.row.RetainUntil,
		StartLine: start, EndLine: end, Complete: start == 1 && end == d.Lines,
		Content: string(linesOf(d.Content, start, end)),
	}, nil
}
