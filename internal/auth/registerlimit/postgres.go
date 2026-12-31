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

package registerlimit

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mctlhq/mctl-api/internal/pgshared"
)

const schema = `
CREATE TABLE IF NOT EXISTS oauth_register_daily (
    client_ip TEXT    NOT NULL,
    day       DATE    NOT NULL,
    count     INTEGER NOT NULL,
    PRIMARY KEY (client_ip, day)
);
`

// schemaLockID serialises schema creation across replicas. See
// clientstore.schemaLockID for why CREATE TABLE IF NOT EXISTS is not
// enough. "oauthreg" in ASCII.
const schemaLockID int64 = 0x6f61757468726567

// PostgresStore is a Postgres-backed Store shared by every replica.
type PostgresStore struct {
	pool        *pgxpool.Pool
	releaseOnce sync.Once
}

// NewPostgresStore creates a PostgresStore and auto-creates the schema.
func NewPostgresStore(ctx context.Context, connStr string) (*PostgresStore, error) {
	pool, err := pgshared.Open(ctx, connStr)
	if err != nil {
		return nil, fmt.Errorf("oauth register daily limit: connect: %w", err)
	}
	if err := createSchema(ctx, pool); err != nil {
		pgshared.Release(pool)
		return nil, fmt.Errorf("oauth register daily limit: create schema: %w", err)
	}
	slog.Info("oauth register daily limit store initialized")
	return &PostgresStore{pool: pool}, nil
}

func createSchema(ctx context.Context, pool *pgxpool.Pool) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, schemaLockID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, schema); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Allow implements Store.
func (s *PostgresStore) Allow(ctx context.Context, ip string, limit int) (bool, error) {
	if limit <= 0 {
		return true, nil
	}
	if ip == "" {
		ip = "unknown"
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var count int
	err := s.pool.QueryRow(ctx,
		`INSERT INTO oauth_register_daily (client_ip, day, count)
		 VALUES ($1, (NOW() AT TIME ZONE 'UTC')::date, 1)
		 ON CONFLICT (client_ip, day)
		 DO UPDATE SET count = oauth_register_daily.count + 1
		 RETURNING count`,
		ip,
	).Scan(&count)
	if err != nil {
		return false, fmt.Errorf("oauth register daily limit: increment: %w", err)
	}
	return count <= limit, nil
}

// GC deletes counters older than yesterday.
func (s *PostgresStore) GC() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := s.pool.Exec(ctx,
		`DELETE FROM oauth_register_daily
		 WHERE day < ((NOW() AT TIME ZONE 'UTC')::date - 1)`,
	); err != nil {
		return fmt.Errorf("oauth register daily limit: gc: %w", err)
	}
	return nil
}

// Close releases the connection pool.
func (s *PostgresStore) Close() {
	s.releaseOnce.Do(func() { pgshared.Release(s.pool) })
}
