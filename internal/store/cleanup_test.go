package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
)

// TestDeleteExpired makes sure that the cleanup of the worker runs. It removes a risk
// signal after one day and keeps a new one. Before, PostgreSQL read the time
// parameter as an interval, and each cleanup stopped with an error.
func TestDeleteExpired(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	q := s.Q()
	ten := &store.Tenant{ID: "ten_clean", Slug: "clean", Name: "Clean", Issuer: "https://clean.example.com", UIURL: "https://clean.example.com/ui"}
	if err := q.CreateTenant(ctx, ten); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := q.InsertRiskSignal(ctx, ten.ID, "ip_submit", "192.0.2.1", "", now.Add(-25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := q.InsertRiskSignal(ctx, ten.ID, "ip_submit", "192.0.2.1", "", now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := q.DeleteExpired(ctx, ten.ID, now); err != nil {
		t.Fatal(err)
	}
	if err := q.DeleteExpiredIdempotency(ctx, now); err != nil {
		t.Fatal(err)
	}
	n, err := q.CountRiskSignals(ctx, ten.ID, "ip_submit", "192.0.2.1", now.Add(-48*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("risk signals after the cleanup: %d %v", n, err)
	}
}
