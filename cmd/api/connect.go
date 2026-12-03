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

// connectInputs is what decides whether Connect opens (mctl-api#1245).
type connectInputs struct {
	// Enabled is COLLAB_ENABLED.
	Enabled bool
	// PrincipalMode is TENANT_AUTHZ_MODE=principal.
	PrincipalMode bool
	// Store is the collaboration store, nil when it was not built.
	Store api.CollabStore
	// StoreErr is why the store could not be built, when Enabled.
	StoreErr error
}

// deriveConnectReady is ready only when the flag is on, principal mode is
// on and the store exists; otherwise it names the first failing condition.
func deriveConnectReady(in connectInputs) (bool, string) {
	switch {
	case !in.Enabled:
		return false, "COLLAB_ENABLED not true"
	case !in.PrincipalMode:
		return false, "TENANT_AUTHZ_MODE not principal"
	case in.StoreErr != nil:
		return false, "collaboration store unavailable: " + in.StoreErr.Error()
	case in.Store == nil:
		return false, "collaboration store unavailable: not built"
	}
	return true, ""
}

// configureConnect wires the Agent Connect surface (mctl-api#1236, #1245).
// Connect is ready only when deriveConnectReady says so; otherwise every
// request with Host connect.mctl.ai answers 503 connect_unavailable. It
// refuses a configuration in which another resource, the base URL or the
// Glovo basket host collides with the reserved Connect host. It returns the
// store to set as api.Options.CollabStore, non-nil exactly when ready.
func configureConnect(o *auth.OAuthServer, basket *api.GlovoBasketRoutes, mcp http.Handler, in connectInputs) (*api.ConnectRoutes, api.CollabStore, error) {
	if o == nil {
		return nil, nil, fmt.Errorf("connect: no OAuth server")
	}
	ready, reason := deriveConnectReady(in)
	if ready && in.Store == nil {
		return nil, nil, fmt.Errorf("connect: ready without a collaboration store")
	}
	o.ConnectReady = ready
	if err := o.ValidateConnectCollisions(); err != nil {
		return nil, nil, err
	}
	if basket != nil {
		if isConnect, _ := auth.NormalizeConnectHost(basket.Host); isConnect {
			return nil, nil, fmt.Errorf("the Glovo basket host %q equals the reserved Connect host", basket.Host)
		}
	}
	if !ready {
		slog.Info("connect: not ready; connect.mctl.ai answers 503", "reason", reason)
		return &api.ConnectRoutes{Ready: false, MCP: mcp}, nil, nil
	}
	slog.Info("connect: ready")
	return &api.ConnectRoutes{Ready: true, MCP: mcp}, in.Store, nil
}

// connectWithPages opens /collab/* on the Connect host when the decide pages
// are configured. api.ConnectRoutes mounts the pages only when its UIEnabled is
// true AND Pages is set; the router fills Pages from Options.CollabPages, but
// nothing else set UIEnabled, so with COLLAB_UI_ENABLED "true" the log said the
// pages were enabled and every /collab/ path still answered 404. A nil pages
// value (flag off, Connect not ready, a dependency missing) leaves the routes
// exactly as they were. The input is copied: the caller's value is not mutated.
func connectWithPages(c *api.ConnectRoutes, pages *api.CollabPagesOptions) *api.ConnectRoutes {
	if c == nil || pages == nil {
		return c
	}
	cc := *c
	cc.UIEnabled = true
	return &cc
}
