// Copyright 2025 MCTL Authors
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

package accesslog

import (
	"context"
	"testing"

	"github.com/mctlhq/mctl-api/internal/auth"
)

// A tool call made through a delegation names the agent as the caller, not
// only the human it acts for.
func TestActorAttrsKeepsTheCallerApartFromTheSubject(t *testing.T) {
	caller := auth.NewSurfaceUser("telegram")
	human := auth.NewRelayedUser("linked-human", nil, caller)
	attrs := func(ctx context.Context) map[string]string {
		out := map[string]string{}
		for _, a := range ActorAttrs(ctx, human) {
			out[a.Key] = a.Value.Resolve().String()
		}
		return out
	}
	got := attrs(WithCaller(context.Background(), caller))
	if got["user"] != "surface:telegram" || got["on_behalf_of_user"] != "linked-human" {
		t.Errorf("relayed = %v", got)
	}
	if got := attrs(context.Background()); got["user"] != "linked-human" || got["on_behalf_of_user"] != "" {
		t.Errorf("no recorded caller = %v", got)
	}
}
