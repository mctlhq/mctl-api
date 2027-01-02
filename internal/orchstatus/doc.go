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

// Package orchstatus is the read-only projection contract for mctl-api#1337
// (A1/F2, Codex orchestrator status). It checks a publisher document and
// decides the tool outcome from a snapshot.
//
// The JSON Schema is a mirror of the F1 contract assumed by the #1337
// proposal, pending F1 confirmation of the complete-read proof
// (source_read.version_before equals version_after). health.state is the
// set named in the mctl-claude-remote#188 spike: healthy, unavailable,
// unknown. Task state, thread_state and reason_code are bounded tokens
// because that proposal does not list their closed sets.
//
// Nothing in this package serves MCP, checks a token, opens a database,
// or reaches a shell, socket, or Codex app server. A released result is
// advisory and is never a review receipt.
package orchstatus
