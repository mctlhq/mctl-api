package alerts

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

var ErrTransition = errors.New("invalid incident transition")
var ErrMetadataConflict = errors.New("incident revision changed")

// MetadataDelta deliberately excludes hydrated evidence and immutable identity.
type MetadataDelta struct {
	Status, Analysis, ProposedFix, PRURL, Confidence *string
	PRNumber                                         *int
	TraceID                                          string
	AckBy                                            *string
	Resolver, Reason                                 string
}

// Both PATCH and ACK use this policy under the same row lock.
// Terminal incidents allow annotations, but no implicit reopen.
func validateTransition(current string, d MetadataDelta) error {
	target := current
	if d.Status != nil {
		target = *d.Status
	}
	if d.AckBy != nil {
		if *d.AckBy == "" || (d.Status != nil && target != StatusAcknowledged) {
			return ErrTransition
		}
		target = StatusAcknowledged
	} else if d.Status != nil && target == StatusAcknowledged {
		return ErrTransition
	}
	if target == current {
		return nil
	}
	if current == StatusResolved || current == StatusSuppressed {
		return ErrTransition
	}
	switch target {
	case StatusOpen, StatusAnalyzing, StatusFixProposed, StatusAcknowledged, StatusSuppressed:
		return nil
	case StatusResolved:
		if d.Resolver != "" {
			return nil
		}
	}
	return ErrTransition
}

func (s *Store) UpdateMetadata(ctx context.Context, tenant, id string, revision int64, d MetadataDelta) (*Alert, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("alerts metadata: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var current string
	err = tx.QueryRow(ctx, "SELECT status FROM alerts WHERE tenant=$1 AND id=$2 AND metadata_revision=$3 FOR UPDATE", tenant, id, revision).Scan(&current)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrMetadataConflict
	}
	if err != nil {
		return nil, fmt.Errorf("alerts metadata: lock incident: %w", err)
	}
	if err := validateTransition(current, d); err != nil {
		return nil, fmt.Errorf("alerts metadata: validate transition: %w", err)
	}
	// A PATCH may echo the current status while editing another field.
	// Only a dedicated ACK (nil Status) may explicitly re-acknowledge.
	if current == StatusAcknowledged && d.Status != nil && *d.Status == current {
		d.AckBy = nil
	}
	a := &Alert{}
	err = scanAlert(tx.QueryRow(ctx, `
 UPDATE alerts SET
 status=CASE WHEN $4::text IS NOT NULL THEN $5 ELSE COALESCE($6,status) END,
 acknowledged_by=COALESCE($4,acknowledged_by),
 acknowledged_at=CASE WHEN $4::text IS NOT NULL THEN statement_timestamp() ELSE acknowledged_at END,
 resolved_by=CASE WHEN $6::text=$7 AND status<>$7 THEN $8 ELSE resolved_by END,
 resolved_at=CASE WHEN $6=$7 AND status<>$7 THEN statement_timestamp() ELSE resolved_at END,
 analysis=COALESCE($9,analysis) || CASE WHEN $10::text='' THEN '' ELSE E'\n\nResolution: ' || $10 END,
 proposed_fix=COALESCE($11,proposed_fix), pr_url=COALESCE($12,pr_url),
 pr_number=COALESCE($13,pr_number), confidence=COALESCE($14,confidence),
 trace_id=COALESCE(NULLIF($15,''),trace_id),updated_at=statement_timestamp()
 WHERE tenant=$1 AND id=$2 AND metadata_revision=$3 AND ($4::text IS NULL OR status<>$7)
 RETURNING `+alertColumns, tenant, id, revision, d.AckBy, StatusAcknowledged, d.Status, StatusResolved, d.Resolver, d.Analysis, d.Reason, d.ProposedFix, d.PRURL, d.PRNumber, d.Confidence, d.TraceID), a)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrMetadataConflict
	}
	if err != nil {
		return nil, fmt.Errorf("alerts metadata: write metadata: %w", err)
	}
	a.Evidence, err = s.getEvidence(ctx, tx, id)
	if err != nil {
		return nil, fmt.Errorf("alerts metadata: load evidence: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("alerts metadata: commit: %w", err)
	}
	return a, nil
}
