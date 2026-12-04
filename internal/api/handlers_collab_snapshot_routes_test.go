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

import "github.com/mctlhq/mctl-api/internal/collab"

// collabSnapshotRouteCount is the number of REST routes mountSnapshots
// adds to the collaboration router when its service is set (mctl-api#1231).
const collabSnapshotRouteCount = 0

// fakeCollabSnapshots mounts the feature in route listings; no method is called.
type fakeCollabSnapshots struct{ collab.SnapshotService }
