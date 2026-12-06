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
	"sync"
	"testing"
	"time"
)

// The releases to the owner are bound by the same rule as those to a reader:
// a stage expiry or a retention that passes while the fence is still reading
// releases no document (contract C8).

// expiringPeer is a store whose first fence moves the clock by d between its
// reads and its commit. The clock is restored when the test ends.
func (e *snapEnv) expiringPeer(d time.Duration) *Store {
	e.t.Helper()
	start := e.now.Load()
	e.t.Cleanup(func() { e.now.Store(start) })
	s := e.peer()
	var once sync.Once
	s.fenceHook = func(point string) {
		if point == fencePointBeforeCommit {
			once.Do(func() { e.advance(d) })
		}
	}
	return s
}

func TestPGSnapshotPreviewDeadlinePassedBeforeCommit(t *testing.T) {
	for name, c := range map[string]struct {
		publish bool
		after   time.Duration
	}{
		// Exactly at its end a stage, like a retention, is over.
		"stage":       {false, SnapshotStageTTL},
		"publication": {true, 7 * 24 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			e := newSnapEnv(t)
			p, m := e.setup()
			snap := e.stage(p, m)
			if c.publish {
				snap = e.publish(snap)
			}
			got, err := e.expiringPeer(c.after).GetSnapshotPreviewFor(context.Background(), snap.ID, e.owner)
			if err != nil {
				t.Fatal(err)
			}
			if got.Snapshot.ID != snap.ID || got.Snapshot.EffectiveState != StateExpired || got.Snapshot.Owner == nil {
				t.Fatalf("view = %+v, want the owner view of an expired record", got.Snapshot)
			}
			if len(got.Snapshot.Sources) != 0 || len(got.Contents) != 0 {
				t.Fatalf("released after its end: %d sources, %d contents", len(got.Snapshot.Sources), len(got.Contents))
			}
		})
	}
}

func TestPGSnapshotStageReplayDeadlinePassedBeforeCommit(t *testing.T) {
	for name, c := range map[string]struct {
		publish bool
		after   time.Duration
	}{
		"stage":       {false, SnapshotStageTTL},
		"publication": {true, 7 * 24 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			e := newSnapEnv(t)
			p, m := e.setup()
			in := stageInput(p, m)
			snap, err := e.s.StageSnapshot(context.Background(), in)
			if err != nil {
				t.Fatal(err)
			}
			if c.publish {
				e.publish(snap)
			}
			got, err := e.expiringPeer(c.after).StageSnapshot(context.Background(), in)
			if err != nil {
				t.Fatal(err)
			}
			if !got.Replayed || got.ID != snap.ID || got.EffectiveState != StateExpired {
				t.Fatalf("replay = %+v, want the expired record", got)
			}
			if len(got.Sources) != 0 {
				t.Fatalf("released after its end: %d sources", len(got.Sources))
			}
		})
	}
}

// A replay of a publication succeeds only while the snapshot is still
// published (contract C7): past its retention it is refused as it is when the
// retention ended before the call.
func TestPGSnapshotPublishReplayDeadlinePassedBeforeCommit(t *testing.T) {
	e := newSnapEnv(t)
	p, m := e.setup()
	snap := e.publish(e.stage(p, m))
	got, err := e.expiringPeer(7*24*time.Hour).PublishSnapshot(context.Background(), snap.ID, e.owner, snap.ManifestDigest)
	wantErr(t, err, ErrStateConflict)
	if gotAnything(got) {
		t.Fatalf("released: %+v", got)
	}
}
