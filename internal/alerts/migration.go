package alerts

import (
	"context"
	"errors"
	"fmt"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"strings"
	"time"
)

type queryRow interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// PostgreSQL 16 canonical predicate. Unknown definitions require owner review.
const activeFingerprintPredicate = `((fingerprint <> ''::text) AND (status <> ALL (ARRAY['resolved'::text, 'suppressed'::text])))`

func checkRevisionFunction(ctx context.Context, q queryRow) error {
	var ok bool
	_, src, _ := strings.Cut(alertSchema, "LANGUAGE plpgsql AS $$")
	body, _, _ := strings.Cut(src, "$$;")
	err := q.QueryRow(ctx, `SELECT NOT EXISTS (SELECT FROM pg_proc p JOIN pg_language l ON p.prolang=l.oid
 WHERE p.oid=to_regprocedure('alerts_bump_revision()') AND
 (p.prosrc<>$1 OR l.lanname<>'plpgsql' OR p.prosecdef OR p.prorettype<>'trigger'::regtype))`, body).Scan(&ok)
	if err != nil {
		return fmt.Errorf("inspect alerts revision function: %w", err)
	}
	if !ok {
		return errors.New("unexpected alerts_bump_revision definition: owner review required")
	}
	return nil
}

// Verify the revision trigger and the two projections without issuing DDL.
func ready(ctx context.Context, q queryRow) error {
	if err := checkRevisionFunction(ctx, q); err != nil {
		return err
	}
	var trigger, column, index, projection bool
	err := q.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_trigger WHERE tgrelid='alerts'::regclass
AND tgname='alerts_revision' AND tgenabled IN ('O','A') AND tgfoid='alerts_bump_revision()'::regprocedure AND tgtype=19
 AND tgqual IS NULL AND tgattr=''::int2vector AND tgnargs=0),
 EXISTS (SELECT FROM pg_attribute a JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
 WHERE a.attrelid='alerts'::regclass AND a.attname='metadata_revision' AND a.atttypid='bigint'::regtype
 AND NOT a.attisdropped AND a.attgenerated='' AND a.attidentity=''
 AND a.attnotnull AND pg_get_expr(d.adbin,d.adrelid)='1'),
 EXISTS (SELECT FROM pg_index WHERE indrelid='alerts'::regclass AND indexrelid='alerts_tenant_fingerprint_open'::regclass AND indisvalid AND indisunique
 AND indisready AND indimmediate AND indnkeyatts=2 AND indnatts=2
 AND pg_get_indexdef(indexrelid,1,false)='tenant' AND pg_get_indexdef(indexrelid,2,false)='fingerprint'
 AND pg_get_expr(indpred,indrelid)=$1),
 NOT EXISTS(SELECT `+alertColumns+` FROM alerts WHERE false)
AND NOT EXISTS(SELECT id,alert_id,type,content,collected_at FROM alert_evidence WHERE false)`, activeFingerprintPredicate).Scan(&trigger, &column, &index, &projection)
	if err != nil {
		return fmt.Errorf("inspect alerts schema: %w", err)
	}
	if !trigger || !column || !index || !projection {
		return fmt.Errorf("alerts schema incompatible: revision trigger=%t, revision column=%t, fingerprint index=%t, projections=%t (check PostgreSQL predicate rendering)", trigger, column, index, projection)
	}
	return nil
}

// Migrate serializes the entire bootstrap, including initial table creation.
// The connection is retried while the database cannot be reached. After that
// only transient lock failures are retried, each in a fresh transaction.
func Migrate(ctx context.Context, dsn string) error {
	c, e := connectMigration(ctx, dsn, migrationConnectPolicy)
	if e != nil {
		return fmt.Errorf("connect alerts migration: %w", e)
	}
	defer func() { _ = c.Close(context.Background()) }()
	for attempt := 1; attempt <= 3; attempt++ {
		e = pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
			if _, e := tx.Exec(ctx, "SET LOCAL lock_timeout='1s'; SET LOCAL statement_timeout='8s'; SELECT pg_advisory_xact_lock(71204, 11)"); e != nil {
				return fmt.Errorf("lock alerts schema: %w", e)
			}
			if err := checkRevisionFunction(ctx, tx); err != nil {
				return err
			}
			if _, e := tx.Exec(ctx, alertSchema); e != nil {
				return fmt.Errorf("apply alerts schema: %w", e)
			}
			return ready(ctx, tx)
		})
		if e == nil {
			return nil
		}
		var pe *pgconn.PgError
		if !errors.As(e, &pe) || (pe.Code != "55P03" && pe.Code != "40P01") || attempt == 3 {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(attempt) * 100 * time.Millisecond):
		}
	}
	return fmt.Errorf("alerts migration: %w", e)
}
