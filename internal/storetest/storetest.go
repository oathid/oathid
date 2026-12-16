// Package storetest gives integration tests a new, migrated PostgreSQL database.
// Set OATHID_TEST_DATABASE_URL to a PostgreSQL 17 server. If it is not set, or if
// the tests run with -short, the integration tests skip.
//
// If OATHID_TEST_REQUIRE_COLLATIONS is set, a test stops with an error, and does not
// skip, when the server cannot make a database with a linguistic collation. CI sets
// it.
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
	return NewWith(t, Options{})
}

// The collations of NewWithCollation.
const (
	// CollationICU is the ICU root locale "und".
	CollationICU = "icu"
	// CollationGlibc is the glibc locale en_US.utf8.
	CollationGlibc = "glibc"
)

// NewWithCollation is New with a database of a different default collation:
// CollationICU or CollationGlibc ("" is the default of the server). If the server
// cannot make the collation, or if the collation sorts like "C", the test skips.
func NewWithCollation(t testing.TB, collation string) *store.Store {
	t.Helper()
	return NewWith(t, Options{Collation: collation})
}

// Options change the database of NewWith.
type Options struct {
	// Collation is the default collation of the database: CollationICU,
	// CollationGlibc or "" (the default of the server).
	Collation string
	// MigrateTo is the number of the last migration to apply, for example "0004".
	// If it is empty, NewWith applies all migrations.
	MigrateTo string
	// NoMigrations makes an empty database: NewWith applies no migration.
	NoMigrations bool
}

// NewWith makes a new database with the values of o, applies the migrations and
// returns the store. The cleanup of the test removes the database. If the server
// cannot make the collation, or if the collation sorts in the same order as "C", the
// test skips (or stops with an error, if OATHID_TEST_REQUIRE_COLLATIONS is set).
func NewWith(t testing.TB, o Options) *store.Store {
	t.Helper()
	collation := o.Collation
	base := URL(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatalf("connect to the test database: %v", err)
	}
	name := "oathid_test_" + strings.ToLower(strings.ReplaceAll(id.New("t"), "_", ""))
	create := "CREATE DATABASE " + name
	switch collation {
	case CollationICU:
		create += " TEMPLATE template0 LOCALE_PROVIDER icu ICU_LOCALE 'und' LOCALE 'C.UTF-8'"
	case CollationGlibc:
		create += " TEMPLATE template0 LOCALE_PROVIDER libc LOCALE 'en_US.utf8'"
	}
	if _, err := admin.Exec(ctx, create); err != nil {
		admin.Close(ctx)
		if collation != "" {
			skipCollation(t, "the server cannot make a database with the collation %s: %v", collation, err)
		}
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
	if !o.NoMigrations {
		if _, err := s.MigrateTo(ctx, o.MigrateTo); err != nil {
			t.Fatalf("migrate: %v", err)
		}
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
	if collation != "" {
		// In "C", "B" sorts before "a". A collation that does the same does not test
		// anything (for example glibc locales on musl).
		var linguistic bool
		if err := s.Pool().QueryRow(ctx, `SELECT 'a' < 'B'`).Scan(&linguistic); err != nil || !linguistic {
			skipCollation(t, "the collation %s of the server sorts like C", collation)
		}
	}
	return s
}

// skipCollation skips the test. If OATHID_TEST_REQUIRE_COLLATIONS is set, it stops
// the test with an error. Then a server without the collation does not hide a fault.
func skipCollation(t testing.TB, format string, args ...any) {
	t.Helper()
	if os.Getenv("OATHID_TEST_REQUIRE_COLLATIONS") != "" {
		t.Fatalf(format+" (OATHID_TEST_REQUIRE_COLLATIONS is set)", args...)
	}
	t.Skipf(format, args...)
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
