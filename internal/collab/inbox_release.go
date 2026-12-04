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
	"time"

	"github.com/jackc/pgx/v5"
)

// The release of the content of a request (contract C8): its question, its
// reply, the citations and the cited sources. What a request has to hold, and
// the time bounds a release is held to once its fence has committed.

// contentRetained reports that the retention of the content of r has not ended
// at now, so that PurgeRequestContent may not have deleted it by time.
func (r *requestRow) contentRetained(now time.Time) bool {
	end := r.deadline
	if r.endedAt != nil {
		end = *r.endedAt
	}
	return end.Add(RequestContentRetention).After(now)
}

// storedQuestion is the question of a request that is open or completed by its
// stored state. Only time deletes it there, so none within the retention, like
// an empty one, was not read and is an error. After it, "" says it is gone.
func (r *requestRow) storedQuestion(now time.Time) (string, error) {
	if r.question == nil && !r.contentRetained(now) {
		return "", nil
	}
	if deref(r.question) == "" {
		return "", errors.New("collab: stored question is missing")
	}
	return *r.question, nil
}

// snapshotAhead asks the gate whether ref is still current for reader a window
// ahead of the clock, and returns that time: ref is then current at every time
// up to it (see SnapshotGate). The caller has just found it current now, so a
// snapshot that is not current then is about to end, which decides nothing yet
// and is ErrBusy.
func (s *Store) snapshotAhead(ctx context.Context, tx pgx.Tx, p *Project, reader string, ref SnapshotRef) (time.Time, error) {
	until := s.now().Add(admissionWindow)
	err := s.gate().CheckForReader(ctx, tx, *p, reader, ref, until)
	if errors.Is(err, ErrSnapshotNotFound) || errors.Is(err, ErrSnapshotSuperseded) {
		return time.Time{}, fmt.Errorf("%w: the snapshot is about to end", ErrBusy)
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("collab: snapshot ahead of the clock: %w", err)
	}
	return until, nil
}

// releaseStands compares the time bounds of a release with the clock once its
// fence has committed (contract C8): the grants it rests on, whose earlier end
// is that of ev, and the retention of the pinned snapshot, which the fence
// established up to until (snapshotAhead). Nothing is released if a grant has
// ended, or if the commit came after until, when the snapshot may have ended.
// What the call stored stays: a repeat decides again.
func (s *Store) releaseStands(ev AccessEvidence, until time.Time) error {
	now := s.now()
	if err := grantHeld(ev, now); err != nil {
		return err
	}
	if now.After(until) {
		return fmt.Errorf("%w: the release was committed too late", ErrBusy)
	}
	return nil
}
