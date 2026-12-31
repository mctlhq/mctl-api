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

// Package registerlimit shares the POST /oauth/register daily budget across
// replicas. The per-minute httprate limiter is process-local; without a
// shared counter one IP can multiply the daily cap by the replica count.
package registerlimit

import "context"

// Store counts registration requests per client IP per UTC day.
type Store interface {
	// Allow increments today's counter for ip and reports whether the
	// request is still within limit. A store error is returned as an
	// error: the caller must not treat a failed read as "under the cap".
	Allow(ctx context.Context, ip string, limit int) (bool, error)
}

// Unavailable is a Store that fails every lookup. main uses it when a
// database is configured but the shared counter could not be opened, so a
// request that reaches the handler cannot fall back to a fresh per-process
// budget.
type Unavailable struct{}

// Allow implements Store.
func (Unavailable) Allow(context.Context, string, int) (bool, error) {
	return false, errUnavailable
}

var errUnavailable = errString("oauth register daily limit store unavailable")

type errString string

func (e errString) Error() string { return string(e) }
