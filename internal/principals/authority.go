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

package principals

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// AuthorityDirectory is opt-in. Existing principal readers and the default
// schema have no dependency on grant tracking.
type AuthorityDirectory struct{ pool *pgxpool.Pool }

// Keep lifecycle changes transactional across writers, including identity
// moves and disable/enable events between two observations. Display and
// verified_at changes are deliberately not revocations.
const authoritySchema = `
ALTER TABLE principals ADD COLUMN IF NOT EXISTS authority_generation uuid NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE external_identities ADD COLUMN IF NOT EXISTS authority_generation uuid NOT NULL DEFAULT gen_random_uuid();
CREATE OR REPLACE FUNCTION rotate_authority_generation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 NEW.authority_generation := gen_random_uuid();
 RETURN NEW;
END
$$;
DROP TRIGGER IF EXISTS principal_authority_change ON principals;
CREATE TRIGGER principal_authority_change BEFORE UPDATE ON principals FOR EACH ROW
 WHEN ((OLD.id,OLD.status,OLD.kind) IS DISTINCT FROM (NEW.id,NEW.status,NEW.kind))
 EXECUTE FUNCTION rotate_authority_generation();
DROP TRIGGER IF EXISTS identity_authority_change ON external_identities;
CREATE TRIGGER identity_authority_change BEFORE UPDATE ON external_identities FOR EACH ROW
 WHEN ((OLD.id,OLD.principal_id,OLD.provider,OLD.issuer,OLD.subject,OLD.revoked_at)
 IS DISTINCT FROM (NEW.id,NEW.principal_id,NEW.provider,NEW.issuer,NEW.subject,NEW.revoked_at))
 EXECUTE FUNCTION rotate_authority_generation();
-- A grant requires exactly one live identity per principal, provider and
-- issuer. Adding or removing a sibling must change the others' generation,
-- or removing it again would restore the earlier grant. Only the provider the
-- gate reads is covered: rotating sibling surface links would let two
-- concurrent revocations deadlock.
CREATE OR REPLACE FUNCTION rotate_sibling_authority_generation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 -- Nested: OLD is unassigned on INSERT and NEW on DELETE.
 IF TG_OP <> 'INSERT' THEN
  IF OLD.provider = 'zitadel' THEN
   UPDATE external_identities SET authority_generation = gen_random_uuid()
   WHERE principal_id = OLD.principal_id AND provider = OLD.provider AND issuer = OLD.issuer AND id <> OLD.id;
  END IF;
 END IF;
 IF TG_OP <> 'DELETE' THEN
  IF NEW.provider = 'zitadel' THEN
   UPDATE external_identities SET authority_generation = gen_random_uuid()
   WHERE principal_id = NEW.principal_id AND provider = NEW.provider AND issuer = NEW.issuer AND id <> NEW.id;
  END IF;
 END IF;
 RETURN NULL;
END
$$;
DROP TRIGGER IF EXISTS identity_sibling_membership ON external_identities;
CREATE TRIGGER identity_sibling_membership AFTER INSERT OR DELETE ON external_identities FOR EACH ROW
 EXECUTE FUNCTION rotate_sibling_authority_generation();
-- The WHEN clause also stops the sibling update above from recursing.
DROP TRIGGER IF EXISTS identity_sibling_change ON external_identities;
CREATE TRIGGER identity_sibling_change AFTER UPDATE ON external_identities FOR EACH ROW
 WHEN ((OLD.id,OLD.principal_id,OLD.provider,OLD.issuer,OLD.subject,OLD.revoked_at)
 IS DISTINCT FROM (NEW.id,NEW.principal_id,NEW.provider,NEW.issuer,NEW.subject,NEW.revoked_at))
 EXECUTE FUNCTION rotate_sibling_authority_generation();
`

// OpenAuthority does not create tables or run migrations. The listener
// uses a read-only credential separate from the one-shot schema job.
func OpenAuthority(ctx context.Context, dsn string) (*AuthorityDirectory, func(), error) {
	if dsn == "" {
		return nil, nil, ErrInvalid
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, nil, err
	}
	if err = pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, nil, err
	}
	return &AuthorityDirectory{pool: pool}, pool.Close, nil
}
func (d *AuthorityDirectory) Migrate(ctx context.Context) error {
	return pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext('principals-schema'))"); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, authoritySchema)
		return err
	})
}

// The two generations and active state must come from the same snapshot.
func (d *AuthorityDirectory) ActiveHumanIdentities(ctx context.Context, principalID, provider, issuer string) ([]ExternalIdentity, error) {
	rows, err := d.pool.Query(ctx, `SELECT x.id,x.principal_id,x.provider,x.issuer,x.subject,x.verified_at,
 p.authority_generation::text || '/' || x.authority_generation::text
 FROM external_identities x JOIN principals p ON p.id=x.principal_id
 WHERE x.principal_id=$1 AND x.provider=$2 AND x.issuer=$3 AND x.revoked_at IS NULL
 AND p.status='active' AND p.kind='human' LIMIT 2`, principalID, provider, issuer)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExternalIdentity
	for rows.Next() {
		var x ExternalIdentity
		if err := rows.Scan(&x.ID, &x.PrincipalID, &x.Provider, &x.Issuer, &x.Subject, &x.VerifiedAt, &x.AuthorityGeneration); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}
