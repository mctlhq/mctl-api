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
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// publishedGate is the SnapshotGate on the published snapshot tables
// (mctl-api#1232, contract C5 and C16).
//
// It reads through the transaction it is given and takes no lock of its own, so
// it never waits for the ask admission lock. Time is judged against the now of
// the call alone: the retention by effectiveState, and nothing else it reads
// depends on time. What it reads otherwise, the snapshot rows, their documents
// and the memberships, changes only under the project row lock, as the
// SnapshotGate rule requires.
//
// Nothing is answered from the version alone: the manifest digest is recomputed
// from the stored documents on every call. Stored rows that no longer match it
// are ErrDigestMismatch, a failed read: neither a snapshot that is gone nor an
// invalid citation.
type publishedGate struct{}

// PublishedSnapshotGate is the gate wiring sets on a store built WithSnapshots.
// On a store without the snapshot tables every call is a failed read.
func PublishedSnapshotGate() SnapshotGate { return publishedGate{} }

// publishedRef is the reference of a published row.
func publishedRef(r *snapshotRow) (SnapshotRef, error) {
	if r.Version == nil {
		return SnapshotRef{}, errors.New("collab: published snapshot has no version")
	}
	return SnapshotRef{SnapshotID: r.ID, Version: *r.Version, ManifestDigest: r.ManifestDigest}, nil
}

// confirmEnd holds a definitive answer about ref to the pinned row itself,
// because that answer deletes the content of requests. The row is a tombstone
// that is never removed, so it must exist in the project, be consistent
// (checkRecord) and carry the pinned version and digest. A publication that is
// still stored as one with its documents must also match the manifest, which
// covers its retention; an ended one must hold no document. Anything else is
// ErrDigestMismatch, or the failure of the read. A nil error leaves the answer
// as it was.
func confirmEnd(ctx context.Context, tx pgx.Tx, projectID string, ref SnapshotRef, answer error) error {
	if !errors.Is(answer, ErrSnapshotNotFound) && !errors.Is(answer, ErrSnapshotSuperseded) {
		return answer
	}
	r, err := getSnapshot(ctx, tx, projectID, ref.SnapshotID)
	if errors.Is(err, ErrNotFound) {
		return ErrDigestMismatch
	}
	if err != nil {
		return err
	}
	if err := r.checkRecord(); err != nil {
		return err
	}
	if r.Version == nil || *r.Version != ref.Version || r.ManifestDigest != ref.ManifestDigest {
		return ErrDigestMismatch
	}
	sources, err := readSources(ctx, tx, r.ID)
	if err != nil {
		return err
	}
	if r.EndedAt != nil {
		if len(sources) != 0 {
			return ErrDigestMismatch
		}
	} else if err := r.verifySources(sources); err != nil {
		return err
	}
	return answer
}

// pinned refuses a current publication that is not the one ref pins. Another id
// is a newer publication and definitive. The pinned id with another version or
// manifest digest is a row that does not match what was pinned, which is a
// failed read: a published row never changes.
func pinned(r *snapshotRow, ref SnapshotRef) error {
	if r.ID != ref.SnapshotID {
		return ErrSnapshotSuperseded
	}
	current, err := publishedRef(r)
	if err != nil {
		return err
	}
	if current != ref {
		return ErrDigestMismatch
	}
	return nil
}

// currentVerified is the current publication as reader may read it, with its
// manifest recomputed from the stored documents' records.
func currentVerified(ctx context.Context, tx pgx.Tx, p *Project, reader string, now time.Time) (snapshotRow, error) {
	r, err := currentForReader(ctx, tx, p, reader, now)
	if err != nil {
		return snapshotRow{}, err
	}
	sources, err := readSources(ctx, tx, r.ID)
	if err != nil {
		return snapshotRow{}, err
	}
	if err := r.verifySources(sources); err != nil {
		return snapshotRow{}, err
	}
	return r, nil
}

// ResolveForReader is the publication an ask pins. A snapshot id that is not the
// current one is ErrSnapshotSuperseded, told only to a reader of the current
// publication.
func (publishedGate) ResolveForReader(ctx context.Context, tx pgx.Tx, p Project, reader, snapshotID string, now time.Time) (SnapshotRef, error) {
	r, err := currentVerified(ctx, tx, &p, reader, now)
	if err != nil {
		return SnapshotRef{}, err
	}
	if snapshotID != "" && snapshotID != r.ID {
		return SnapshotRef{}, ErrSnapshotSuperseded
	}
	return publishedRef(&r)
}

// CheckForReader holds ref to the current publication of reader at now.
func (publishedGate) CheckForReader(ctx context.Context, tx pgx.Tx, p Project, reader string, ref SnapshotRef, now time.Time) error {
	r, err := currentVerified(ctx, tx, &p, reader, now)
	if err == nil {
		err = pinned(&r, ref)
	}
	return confirmEnd(ctx, tx, p.ID, ref, err)
}

// VerifyCitations holds every citation to a stored document of the pinned
// publication, current at now: the source is one of its documents, under the
// content digest the citation names, and the lines are lines of it, (0,0) for
// the whole source. Every content digest and the manifest are recomputed from
// the stored bytes first. The answer is the record of the source of each
// citation, with its path, in the order cited.
//
// It does not check the audience: the caller decides that with CheckForReader
// in the same fence.
func (publishedGate) VerifyCitations(ctx context.Context, tx pgx.Tx, p Project, ref SnapshotRef, cites []Citation, now time.Time) ([]Source, error) {
	r, err := currentSnapshot(ctx, tx, p.ID, now)
	if err != nil {
		return nil, confirmEnd(ctx, tx, p.ID, ref, err)
	}
	// The current publication is read and verified before it is taken to
	// supersede the pinned one.
	docs, err := readDocuments(ctx, tx, r.ID)
	if err != nil {
		return nil, err
	}
	if err := r.verify(docs); err != nil {
		return nil, err
	}
	if err := pinned(&r, ref); err != nil {
		return nil, confirmEnd(ctx, tx, p.ID, ref, err)
	}
	out := make([]Source, 0, len(cites))
	for _, c := range cites {
		i := slices.IndexFunc(docs, func(d storedDocument) bool { return d.SourceID == c.SourceID })
		if i < 0 || docs[i].ContentSHA256 != c.ContentSHA256 || !citesLines(c, docs[i].Lines) {
			return nil, ErrCitationInvalid
		}
		out = append(out, docs[i].Source)
	}
	return out, nil
}

// citesLines reports that c names lines of a source of that many lines: (0,0)
// is the whole source, anything else a range inside it.
func citesLines(c Citation, lines int) bool {
	if c.StartLine == 0 && c.EndLine == 0 {
		return true
	}
	return c.StartLine >= 1 && c.EndLine >= c.StartLine && c.EndLine <= lines
}
