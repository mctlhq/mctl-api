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

package api

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/mctlhq/mctl-api/internal/accesslog"
	"github.com/mctlhq/mctl-api/internal/auth"
)

// The three routers that authenticate callers. Two of them serve /mcp too, so
// the record names which one answered.
const (
	listenerAPI         = "api"
	listenerConnect     = "connect"
	listenerGlovoBasket = "glovo_basket"
)

type accessSubjectKey struct{}

// accessLog writes one record for every request AuthMiddleware authenticated,
// whatever became of it. Mount it directly after AuthMiddleware. Health and
// metrics endpoints are outside every authenticated group and are never
// recorded.
//
// The route is chi's pattern, never the path: path values and the query are
// not recorded.
func accessLog(listener string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			caller := auth.UserFromContext(r.Context())
			if caller == nil {
				next.ServeHTTP(w, r)
				return
			}
			subject := new(*auth.User)
			r = r.WithContext(context.WithValue(accesslog.WithCaller(r.Context(), caller), accessSubjectKey{}, subject))
			ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
			start := time.Now()
			completed := false
			defer func() {
				// A status already written is what the client got, panic or
				// not. With none written, Recoverer answers a panic with 500
				// after us.
				status := ww.Status()
				if status == 0 {
					status = http.StatusOK
					if !completed {
						status = http.StatusInternalServerError
					}
				}
				route := unmatchedPathLabel
				if rctx := chi.RouteContext(r.Context()); rctx != nil && rctx.RoutePattern() != "" {
					route = rctx.RoutePattern()
				}
				attrs := []slog.Attr{
					slog.String("kind", "http"),
					slog.String("listener", listener),
					slog.String("method", metricsMethodLabel(r.Method)),
					slog.String("route", route),
					slog.Int("status", status),
					slog.Int64("duration_ms", time.Since(start).Milliseconds()),
				}
				if !completed {
					attrs = append(attrs, slog.Bool("panic", true))
				}
				attrs = append(attrs, accesslog.ActorAttrs(r.Context(), *subject)...)
				attrs = append(attrs, accesslog.ClientAttrs(r.Context())...)
				accesslog.Write(r.Context(), attrs...)
			}()
			next.ServeHTTP(ww, r)
			completed = true
		})
	}
}

// accessLogSubject notes the user the handlers see, which a gate may have
// substituted for the caller.
func accessLogSubject(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subject, ok := r.Context().Value(accessSubjectKey{}).(**auth.User); ok {
			*subject = auth.UserFromContext(r.Context())
		}
		next.ServeHTTP(w, r)
	})
}
