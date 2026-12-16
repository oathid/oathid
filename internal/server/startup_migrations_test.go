package server

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/config"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
)

// TestStartRefusesChangedMigration makes sure that the server start, the command
// "oathid migrate up" and the bootstrap of the first API key use the check of the
// migration checksums. A database with a changed migration file refuses each of them.
func TestStartRefusesChangedMigration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	s := storetest.New(t)
	var name string
	if err := s.Pool().QueryRow(ctx, `SELECT current_database()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(storetest.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	cfg := config.Config{DatabaseURL: u.String(), Role: config.RoleAll, Dev: true}

	if err := MigrateUp(ctx, cfg); err != nil {
		t.Fatalf("migrate up on a correct database: %v", err)
	}
	if _, err := s.Pool().Exec(ctx, `UPDATE schema_migrations SET checksum = $1 WHERE version = '0002_client_assertions'`,
		strings.Repeat("0", 64)); err != nil {
		t.Fatal(err)
	}
	for what, err := range map[string]error{
		"migrate up": MigrateUp(ctx, cfg),
		"start":      Run(ctx, cfg, BuildInfo{}),
		"bootstrap":  func() error { _, err := Bootstrap(ctx, cfg, "owner"); return err }(),
	} {
		if !errors.Is(err, store.ErrMigrationsChanged) || !strings.Contains(err.Error(), "0002_client_assertions.sql") {
			t.Errorf("%s: error %v, want ErrMigrationsChanged with the file name", what, err)
		}
	}
}
