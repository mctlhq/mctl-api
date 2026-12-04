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

import "github.com/mark3labs/mcp-go/server"

// collabInboxRoutes is what the question-inbox tools (mctl-api#1232) can
// reach. There are none yet.
var collabInboxRoutes []collabRoute

// collabInboxTools builds the question-inbox tools, registered once the feature is
// enabled. There are none yet.
func (s *Server) collabInboxTools() []server.ServerTool { return nil }
