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

package main

import (
	"fmt"
	"log/slog"
	"net/http"

	"github.com/mctlhq/mctl-api/internal/api"
	"github.com/mctlhq/mctl-api/internal/auth"
)

// configureConnect wires the Agent Connect surface (mctl-api#1236). Connect
// is hard-wired not ready in this slice: no environment variable opens it
// (the collaboration flag is wired by a later slice), so every request with
// Host connect.mctl.ai answers 503 connect_unavailable. It refuses a
// configuration in which another resource, the base URL or the Glovo basket
// host collides with the reserved Connect host.
func configureConnect(o *auth.OAuthServer, basket *api.GlovoBasketRoutes, mcp http.Handler) (*api.ConnectRoutes, error) {
	const ready = false // M1e derives it from COLLAB_ENABLED and principal mode.
	if o == nil {
		return nil, fmt.Errorf("connect: no OAuth server")
	}
	o.ConnectReady = ready
	if err := o.ValidateConnectCollisions(); err != nil {
		return nil, err
	}
	if basket != nil {
		if isConnect, _ := auth.NormalizeConnectHost(basket.Host); isConnect {
			return nil, fmt.Errorf("the Glovo basket host %q equals the reserved Connect host", basket.Host)
		}
	}
	slog.Info("connect: not ready (COLLAB_ENABLED not wired until M1e); connect.mctl.ai answers 503")
	return &api.ConnectRoutes{Ready: ready, MCP: mcp}, nil
}
