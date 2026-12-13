// Package storetest gives integration tests a new, migrated PostgreSQL database.
// Set OATHID_TEST_DATABASE_URL to a PostgreSQL 17 server. If it is not set, or if
// the tests run with -short, the integration tests skip.
package storetest

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/store"
)

// URL returns the test database URL, or skips the test.
func URL(t testing.TB) string {
	t.Helper()
	if testing.Short() {
		t.Skip("integration test skipped in short mode")
	}
	u := os.Getenv("OATHID_TEST_DATABASE_URL")
	if u == "" {
		t.Skip("OATHID_TEST_DATABASE_URL is not set: integration test skipped")
	}
	return u
}

// New makes a new database, applies the migrations and returns the store. The
// cleanup of the test removes the database.
func New(t testing.TB) *store.Store {
	t.Helper()
	base := URL(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatalf("connect to the test database: %v", err)
	}
	name := "oathid_test_" + strings.ToLower(strings.ReplaceAll(id.New("t"), "_", ""))
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		admin.Close(ctx)
		t.Fatalf("create the test database: %v", err)
	}
	admin.Close(ctx)
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	s, err := store.Open(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	t.Cleanup(func() {
		s.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		c, err := pgx.Connect(ctx, base)
		if err != nil {
			return
		}
		defer c.Close(ctx)
		_, _ = c.Exec(ctx, fmt.Sprintf("DROP DATABASE IF EXISTS %s WITH (FORCE)", name))
	})
	return s
}

// MasterKey returns a fixed master key for tests.
func MasterKey(t testing.TB) *keys.MasterKey {
	t.Helper()
	mk, err := keys.NewMasterKey([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	return mk
}
