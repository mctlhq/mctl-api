package alerts

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestMetadataTransitions(t *testing.T) {
	ack, open, resolved, actor := StatusAcknowledged, StatusOpen, StatusResolved, "user"
	for _, tc := range []struct {
		name, current string
		d             MetadataDelta
		allowed       bool
	}{
		{"resolve", open, MetadataDelta{Status: &resolved, Resolver: actor}, true},
		{"missing resolver", open, MetadataDelta{Status: &resolved}, false},
		{"ack", open, MetadataDelta{AckBy: &actor}, true},
		{"ack without actor", open, MetadataDelta{Status: &ack}, false},
		{"mismatched ack", open, MetadataDelta{Status: &open, AckBy: &actor}, false},
		{"terminal ack", resolved, MetadataDelta{AckBy: &actor}, false},
		{"suppressed reopen", StatusSuppressed, MetadataDelta{Status: &open}, false},
		{"annotation", resolved, MetadataDelta{Analysis: &actor}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if (validateTransition(tc.current, tc.d) == nil) != tc.allowed {
				t.Fatal("unexpected transition decision")
			}
		})
	}
}
func TestMetadataConcurrentOccurrence(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	a := newAlert("edit", "edit-fp")
	a.Evidence = []Evidence{{Type: "logs", Content: "one", CollectedAt: time.Now()}}
	if _, err := s.Create(ctx, a); err != nil {
		t.Fatal(err)
	}
	prior, err := s.Get(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(ctx, prior); err == nil {
		t.Fatal("hydrated update accepted")
	}
	if _, err := s.Create(ctx, newAlert("another", "edit-fp")); err != nil {
		t.Fatal(err)
	}
	note := "updated"
	x, err := s.UpdateMetadata(ctx, a.Tenant, a.ID, prior.Revision, MetadataDelta{Analysis: &note})
	if err != nil {
		t.Fatal(err)
	}
	if x.OccurrenceCount != 2 || x.Analysis != note || len(x.Evidence) != 1 {
		t.Fatal("lost edit or occurrence")
	}
	if _, err = s.UpdateMetadata(ctx, a.Tenant, a.ID, prior.Revision, MetadataDelta{}); !errors.Is(err, ErrMetadataConflict) {
		t.Fatal("stale edit accepted")
	}
}
