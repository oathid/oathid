package store_test

import (
	"context"
	"testing"

	"github.com/oathid/oathid/internal/store"
)

// migrationApplied tells if schema_migrations has the version.
func migrationApplied(t *testing.T, ctx context.Context, s *store.Store, version string) bool {
	t.Helper()
	var ok bool
	if err := s.Pool().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)`, version).Scan(&ok); err != nil {
		t.Fatal(err)
	}
	return ok
}
