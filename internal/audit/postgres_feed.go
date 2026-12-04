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

package audit

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// The query of the audit feed and its indexes.
//
// Collaboration rows a reader may not see can far outnumber the rest, so a walk
// of the timestamp index that rejects them one by one is not bounded by the
// size of the feed. For anyone but a reader of everything the feed is therefore
// the newest rows of other surfaces, read from a partial index that holds no
// collaboration row, merged with the newest collaboration rows that name the
// reader as caller, as owner and as recipient, each read from an index of that
// name. The operations are spelled as literals, not parameters: otherwise a
// generic plan cannot use a partial index.

const (
	feedColumns = `id, timestamp, user_id, operation, params, workflow, status, risk_level, message, client_ip, user_agent, request_id, refusal_code`

	feedNotSupport = `operation <> '` + OperationSupportRequest + `'`
	feedIsCollab   = `starts_with(operation, '` + CollabOperationPrefix + `')`
	// feedOtherSurface is the predicate of audit_events_feed.
	feedOtherSurface = feedNotSupport + ` AND NOT ` + feedIsCollab

	// feedReadableParams holds for the parameters scanAuditEntry can decode.
	// A row whose parameters cannot be read names nobody (CollabReader.Sees),
	// also when one of its values happens to be the reader's principal.
	feedReadableParams = `CASE WHEN jsonb_typeof(params) = 'object' THEN NOT EXISTS (
		SELECT 1 FROM jsonb_each(params) v WHERE jsonb_typeof(v.value) NOT IN ('string', 'null')) ELSE false END`
)

// feedNameKeys are the parameters by which a collaboration row names who may
// read it.
var feedNameKeys = []string{"caller_principal", "owner_principal", "recipient_principal"}

// feedQuery is the query of ListFeed. Its conditions on collaboration rows are
// CollabReader.Sees.
func feedQuery(limit int, collab CollabReader) (string, []any) {
	newest := func(where string) string {
		return `SELECT ` + feedColumns + ` FROM audit_events WHERE ` + where + ` ORDER BY timestamp DESC LIMIT $1`
	}
	switch {
	case collab.All:
		return newest(feedNotSupport), []any{limit}
	case collab.Principal == "":
		return newest(feedOtherSurface), []any{limit}
	}
	parts := []string{"(" + newest(feedOtherSurface) + ")"}
	for _, key := range feedNameKeys {
		parts = append(parts, "("+newest(feedIsCollab+` AND params->>'`+key+`' = $2::text AND `+feedReadableParams)+")")
	}
	// UNION: a row that names the reader twice is one row.
	return `SELECT ` + feedColumns + ` FROM (` + strings.Join(parts, " UNION ") +
		`) AS feed ORDER BY timestamp DESC LIMIT $1`, []any{limit, collab.Principal}
}

// feedIndexBudget bounds one background build of the feed indexes.
const feedIndexBudget = 10 * time.Minute

type feedIndex struct{ name, definition string }

func feedIndexes() []feedIndex {
	out := []feedIndex{{"audit_events_feed", `(timestamp DESC) WHERE ` + feedOtherSurface}}
	for _, key := range feedNameKeys {
		out = append(out, feedIndex{"audit_events_feed_" + strings.TrimSuffix(key, "_principal"),
			`((params->>'` + key + `'), timestamp DESC) WHERE ` + feedIsCollab})
	}
	return out
}

// buildFeedIndexes creates the indexes of the feed that are missing, without
// blocking reads or writes of the table (CONCURRENTLY). An index left invalid
// by a build that was cut off is dropped and built again: IF NOT EXISTS alone
// would keep it for ever. One process builds at a time; another one finds the
// lock taken and leaves the work to it, so that it can never drop an index that
// is being built.
func (p *PostgresLogger) buildFeedIndexes(ctx context.Context) (err error) {
	conn, err := p.pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire: %w", err)
	}
	defer conn.Release()
	var locked bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtextextended('audit_feed_indexes', 0))`).Scan(&locked); err != nil {
		return fmt.Errorf("lock: %w", err)
	}
	if !locked {
		return nil
	}
	defer func() {
		unlock, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditWriteBudget)
		defer cancel()
		if _, uerr := conn.Exec(unlock, `SELECT pg_advisory_unlock(hashtextextended('audit_feed_indexes', 0))`); uerr != nil {
			// The lock belongs to the session, so end the session.
			err = errors.Join(err, fmt.Errorf("unlock: %w", uerr), conn.Conn().Close(unlock))
		}
	}()
	built := false
	for _, idx := range feedIndexes() {
		var valid bool
		switch err := conn.QueryRow(ctx, `SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass($1)`, idx.name).Scan(&valid); {
		case errors.Is(err, pgx.ErrNoRows):
		case err != nil:
			return fmt.Errorf("look up %s: %w", idx.name, err)
		case valid:
			continue
		default:
			if _, err := conn.Exec(ctx, `DROP INDEX CONCURRENTLY IF EXISTS `+idx.name); err != nil {
				return fmt.Errorf("drop invalid %s: %w", idx.name, err)
			}
		}
		if _, err := conn.Exec(ctx, `CREATE INDEX CONCURRENTLY IF NOT EXISTS `+idx.name+` ON audit_events `+idx.definition); err != nil {
			return fmt.Errorf("create %s: %w", idx.name, err)
		}
		built = true
	}
	// An index on an expression has no statistics until the table is analyzed.
	if built {
		if _, err := conn.Exec(ctx, `ANALYZE audit_events`); err != nil {
			return fmt.Errorf("analyze: %w", err)
		}
	}
	return nil
}
