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

package mcp

import (
	"context"
	"time"

	"github.com/mark3labs/mcp-go/server"
)

// Test-only handles for the external mcp_test package.

// SetConnectExtraTools installs the test hook of the isolated Connect registry.
func (s *Server) SetConnectExtraTools(f func() []server.ServerTool) { s.connectExtraTools = f }

// ConnectRequest is the Connect-only loopback helper.
func (s *Server) ConnectRequest(ctx context.Context, method, path string) ([]byte, error) {
	return s.connectRequest(ctx, method, path)
}

// ConnectCall is the Connect loopback helper with a body.
func (s *Server) ConnectCall(ctx context.Context, method, path string, body any) ([]byte, error) {
	return s.connectCall(ctx, method, path, body)
}

// SetConnectTimeout shortens the Connect loopback deadline.
func (s *Server) SetConnectTimeout(d time.Duration) { s.connectTimeout = d }

// ConnectTimeout is the deadline the Server's Connect loopback calls run under.
func (s *Server) ConnectTimeout() time.Duration { return s.connectTimeout }

// CollabRequestNote exposes the fixed must-open reminder to the external tests.
const CollabRequestNote = collabRequestNote

// CollabStageNote exposes the must-open block of a stage answer.
const CollabStageNote = collabStageNote

// CollabReplyNote exposes the must-open block of a staged reply.
const CollabReplyNote = collabReplyNote
