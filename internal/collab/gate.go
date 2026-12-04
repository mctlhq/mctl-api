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

	"github.com/jackc/pgx/v5"
)

// SnapshotGate is the only thing the inbox core knows about snapshots. It runs
// inside the caller's fence transaction and does not check grants. Definitive
// refusals are ErrSnapshotNotFound, ErrSnapshotSuperseded and (citations)
// ErrCitationInvalid; every other error is a failed read.
//
// A gate judges everything that depends on time against the now it is given,
// never against a clock of its own, the database's included. Everything else its
// answer rests on (stored state, audience, membership) changes only under the
// project row lock, so while a caller holds that lock a snapshot can only stop
// being current as now advances: current at one time, it was current at every
// time between the lock and that one. The inbox relies on this: ahead of a lock
// that it must not hold a gate read under, it asks about a time ahead of the
// clock.
type SnapshotGate interface {
	ResolveForReader(ctx context.Context, tx pgx.Tx, p Project, reader, snapshotID string, now time.Time) (SnapshotRef, error)
	CheckForReader(ctx context.Context, tx pgx.Tx, p Project, reader string, ref SnapshotRef, now time.Time) error
	VerifyCitations(ctx context.Context, tx pgx.Tx, p Project, ref SnapshotRef, cites []Citation, now time.Time) ([]Source, error)
}

// WithSnapshotGate sets the gate.
func WithSnapshotGate(g SnapshotGate) Option { return func(s *Store) { s.SetSnapshotGate(g) } }

// SetSnapshotGate sets the gate. Wiring calls it before serving. Nil restores
// the closed default.
func (s *Store) SetSnapshotGate(g SnapshotGate) { s.snapshotGate = g }

// gate returns the configured gate, or one that fails every call.
func (s *Store) gate() SnapshotGate {
	if s.snapshotGate == nil {
		return closedSnapshotGate{}
	}
	return s.snapshotGate
}

// closedSnapshotGate is the default: snapshots cannot be observed, which is a
// failed read and never "not found".
type closedSnapshotGate struct{}

func (closedSnapshotGate) ResolveForReader(context.Context, pgx.Tx, Project, string, string, time.Time) (SnapshotRef, error) {
	return SnapshotRef{}, ErrSnapshotUnavailable
}

func (closedSnapshotGate) CheckForReader(context.Context, pgx.Tx, Project, string, SnapshotRef, time.Time) error {
	return ErrSnapshotUnavailable
}

func (closedSnapshotGate) VerifyCitations(context.Context, pgx.Tx, Project, SnapshotRef, []Citation, time.Time) ([]Source, error) {
	return nil, ErrSnapshotUnavailable
}
