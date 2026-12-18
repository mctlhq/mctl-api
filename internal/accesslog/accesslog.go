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

// Package accesslog records who called what: one record for every
// authenticated HTTP request and one for every MCP tool call, successful
// reads included.
//
// A record holds identity and routing facts only. It never holds a token, a
// header other than the user agent and the request id, a query value, a path
// value, a request or response body, or a tool argument.
package accesslog

import (
	"context"
	"log/slog"
	"strings"

	"github.com/mctlhq/mctl-api/internal/auth"
)

// Message and Type mark a record, so that it can be selected (and retained)
// apart from the service's other log lines.
const (
	Message = "access"
	Type    = "access"
)

const maxRequestIDLen = 128

// ClientMeta is the request origin recorded on access records and audit
// events.
type ClientMeta struct {
	IP        string
	UserAgent string
	RequestID string
	// Loopback marks an in-process call made on behalf of the request the
	// other fields describe.
	Loopback bool
}

type clientMetaKey struct{}

// WithClientMeta returns ctx carrying m.
func WithClientMeta(ctx context.Context, m ClientMeta) context.Context {
	return context.WithValue(ctx, clientMetaKey{}, m)
}

// ClientMetaFrom returns the meta stored by WithClientMeta.
func ClientMetaFrom(ctx context.Context) (ClientMeta, bool) {
	m, ok := ctx.Value(clientMetaKey{}).(ClientMeta)
	return m, ok
}

// SafeRequestID bounds a request id, which a caller may set itself through
// X-Request-Id: one that is too long or has characters no id generator uses
// is replaced, so the header cannot carry free text into the log.
func SafeRequestID(id string) string {
	if len(id) > maxRequestIDLen {
		return "invalid"
	}
	if strings.IndexFunc(id, func(r rune) bool {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			return false
		}
		return !strings.ContainsRune("._-/:", r)
	}) >= 0 {
		return "invalid"
	}
	return id
}

// CallerAttrs describes the authenticated caller.
func CallerAttrs(u *auth.User) []slog.Attr {
	if u == nil {
		return nil
	}
	method, kind := u.Credential()
	attrs := []slog.Attr{
		slog.String("user", u.ID),
		slog.String("principal", u.PrincipalID()),
		slog.String("auth_method", method),
		slog.String("token_kind", kind),
	}
	if id, ok := u.Identity(); ok {
		attrs = append(attrs, slog.String("principal_type", id.Kind))
	}
	if c := u.OAuthClientID(); c != "" {
		attrs = append(attrs, slog.String("oauth_client_id", c))
	}
	if e := u.ExecutionID(); e != "" {
		attrs = append(attrs, slog.String("execution_id", e))
	}
	return attrs
}

type callerKey struct{}

// WithCaller returns ctx remembering u as the authenticated caller, before a
// gate may substitute the human it acts for.
func WithCaller(ctx context.Context, u *auth.User) context.Context {
	return context.WithValue(ctx, callerKey{}, u)
}

// ActorAttrs describes who made a request and, when a surface relay or an
// agent delegation substituted a user (subject), the human it acted for.
func ActorAttrs(ctx context.Context, subject *auth.User) []slog.Attr {
	caller, _ := ctx.Value(callerKey{}).(*auth.User)
	if caller == nil {
		caller = subject
	}
	attrs := CallerAttrs(caller)
	if subject != nil && subject != caller {
		attrs = append(attrs,
			slog.String("on_behalf_of_user", subject.ID),
			slog.String("on_behalf_of_principal", subject.PrincipalID()))
	}
	return attrs
}

// ClientAttrs describes where the request came from.
func ClientAttrs(ctx context.Context) []slog.Attr {
	m, ok := ClientMetaFrom(ctx)
	if !ok {
		return nil
	}
	attrs := []slog.Attr{
		slog.String("client_ip", m.IP),
		slog.String("user_agent", m.UserAgent),
		slog.String("request_id", m.RequestID),
	}
	if m.Loopback {
		attrs = append(attrs, slog.Bool("loopback", true))
	}
	return attrs
}

// Write emits one access record.
func Write(ctx context.Context, attrs ...slog.Attr) {
	all := append([]slog.Attr{slog.String("log_type", Type)}, attrs...)
	slog.LogAttrs(context.WithoutCancel(ctx), slog.LevelInfo, Message, all...)
}
