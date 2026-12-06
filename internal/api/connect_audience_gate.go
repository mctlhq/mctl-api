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

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/mctlhq/mctl-api/internal/auth"
)

var connectAudienceRefusals = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "mctl_connect_audience_refusals_total",
	Help: "Requests refused because a connect-audience token was presented on a main-router route, by route class.",
}, []string{"route_class"})

func init() { prometheus.MustRegister(connectAudienceRefusals) }

// isConnectToken reports a Connect token: the verified flag, or, so a flag
// dropped by some future provider still fails closed, an audience naming the
// Connect resource.
func isConnectToken(u *auth.User) bool {
	if u == nil {
		return false
	}
	if u.IsConnectAudience() {
		return true
	}
	aud, _ := u.TokenAudience()
	for _, a := range aud {
		if a == auth.ConnectResource {
			return true
		}
	}
	return false
}

// connectAudienceGate refuses a Connect-audience token on every route of the
// main router's authenticated group, /mcp included. The Connect MCP endpoint
// and the collaboration routes are mounted on the Connect router only, so no
// route of this router is one a Connect token may reach. It runs first, so a
// route added later is closed to such a token by default. 401, like the
// Glovo and support gates.
func (h *Handlers) connectAudienceGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isConnectToken(auth.UserFromContext(r.Context())) {
			const desc = "this token's audience is the Connect resource; it is not valid for this route"
			connectAudienceRefusals.WithLabelValues(supportAudienceRouteClass(r.URL.Path)).Inc()
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token", error_description="`+desc+`"`)
			writeJSON(w, http.StatusUnauthorized, map[string]string{
				"error":             "invalid_token",
				"error_description": desc,
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}
