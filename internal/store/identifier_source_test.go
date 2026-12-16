package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
)

// sourceTenant makes a tenant with the identities idn_a and idn_b.
func sourceTenant(t *testing.T, s *store.Store) string {
	t.Helper()
	ctx := context.Background()
	q := s.Q()
	if err := q.CreateTenant(ctx, &store.Tenant{ID: "ten_src", Slug: "src", Name: "Src", Issuer: "https://src.example.com",
		UIURL: "https://src.example.com/ui"}); err != nil {
		t.Fatal(err)
	}
	if err := q.CreateSchema(ctx, &store.IdentitySchema{TenantID: "ten_src", ID: "sch_src", Name: "Src", Schema: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	for _, i := range []string{"idn_a", "idn_b"} {
		if err := q.CreateIdentity(ctx, &store.Identity{TenantID: "ten_src", ID: i, SchemaID: "sch_src", State: "active",
			Traits: json.RawMessage(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	return "ten_src"
}

// sourceOf reads the source column of an identifier: "NULL" for NULL.
func sourceOf(t *testing.T, s *store.Store, tenantID, value string) string {
	t.Helper()
	var src *string
	if err := s.Pool().QueryRow(context.Background(), `SELECT source FROM identifiers WHERE tenant_id = $1 AND type = 'email'
		AND value = $2`, tenantID, value).Scan(&src); err != nil {
		t.Fatal(err)
	}
	if src == nil {
		return "NULL"
	}
	return *src
}

// TestIdentifierSource makes sure that a sign-in finds an identity only through a
// verified identifier, or through an unverified identifier that no hook, no
// connection and no person added (record 0032, items 12 and 28). A person gives an
// unverified identifier in the profile step.
func TestIdentifierSource(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	q := s.Q()
	tid := sourceTenant(t, s)
	now := time.Now().UTC()
	cases := []struct {
		value    string
		source   string
		verified bool
		signIn   bool
	}{
		{"hook@example.com", store.IdentifierSourceHook, false, false},
		{"conn@example.com", store.IdentifierSourceConnection, false, false},
		{"hook-verified@example.com", store.IdentifierSourceHook, true, true},
		{"person@example.com", store.IdentifierSourcePerson, false, false},
		{"person-verified@example.com", store.IdentifierSourcePerson, true, true},
		{"admin@example.com", store.IdentifierSourceAdmin, false, true},
		{"import@example.com", store.IdentifierSourceImport, false, true},
		{"unknown@example.com", "", false, true},
	}
	for _, c := range cases {
		idf := &store.Identifier{TenantID: tid, Type: "email", Value: c.value, IdentityID: "idn_a", Verified: c.verified, Source: c.source}
		if c.verified {
			idf.VerifiedAt = &now
		}
		if err := q.AddIdentifier(ctx, idf); err != nil {
			t.Fatal(err)
		}
		want := c.source
		if want == "" {
			want = "NULL"
		}
		if got := sourceOf(t, s, tid, c.value); got != want {
			t.Errorf("%s: source %s, want %s", c.value, got, want)
		}
		got, err := q.FindSignInIdentifier(ctx, tid, "email", c.value)
		if c.signIn != (err == nil) {
			t.Errorf("%s: FindSignInIdentifier %+v %v, want a result %v", c.value, got, err, c.signIn)
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s: %v", c.value, err)
		}
		if err == nil && (got.IdentityID != "idn_a" || got.Source != c.source) {
			t.Errorf("%s: %+v", c.value, got)
		}
		// FindIdentifier finds each identifier, as before, with its source.
		if got, err := q.FindIdentifier(ctx, tid, "email", c.value); err != nil || got.Source != c.source || got.Owned() != c.signIn {
			t.Errorf("%s: FindIdentifier: %+v %v", c.value, got, err)
		}
	}

	// ListIdentifiers gives the source of each identifier. Identifier.Owned is the
	// rule of FindSignInIdentifier and ListIdentityAddresses: one rule in Go and in
	// SQL.
	idfs, err := q.ListIdentifiers(ctx, tid, "idn_a")
	if err != nil {
		t.Fatal(err)
	}
	addrs, err := q.ListIdentityAddresses(ctx, tid, "idn_a")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		i := slices.IndexFunc(idfs, func(idf store.Identifier) bool { return idf.Value == c.value })
		if i < 0 {
			t.Fatalf("%s: not in ListIdentifiers", c.value)
		}
		if idfs[i].Source != c.source || idfs[i].Owned() != c.signIn {
			t.Errorf("%s: source %q, Owned %v, want %q and %v", c.value, idfs[i].Source, idfs[i].Owned(), c.source, c.signIn)
		}
		if slices.Contains(addrs, c.value) != c.signIn {
			t.Errorf("%s: in ListIdentityAddresses %v, want %v", c.value, !c.signIn, c.signIn)
		}
	}

	// DeleteUnprovedIdentifier removes only an unverified identifier from a hook, a
	// connection or a person, and only of the named identity. With owned, it also
	// removes an unverified identifier of a different source: the registration flow.
	if _, err := q.DeleteUnprovedIdentifier(ctx, tid, "idn_b", "email", "hook@example.com", true); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a different identity: %v", err)
	}
	for _, owned := range []bool{false, true} {
		for _, v := range []string{"hook-verified@example.com", "person-verified@example.com"} {
			if _, err := q.DeleteUnprovedIdentifier(ctx, tid, "idn_a", "email", v, owned); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("%s, owned %v: %v", v, owned, err)
			}
		}
	}
	for _, v := range []string{"admin@example.com", "import@example.com", "unknown@example.com"} {
		if _, err := q.DeleteUnprovedIdentifier(ctx, tid, "idn_a", "email", v, false); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s without owned: %v", v, err)
		}
	}
	for v, want := range map[string]string{"hook@example.com": "hook", "conn@example.com": "connection", "person@example.com": "person",
		"admin@example.com": "admin", "import@example.com": "import", "unknown@example.com": ""} {
		owned := want == "admin" || want == "import" || want == ""
		if src, err := q.DeleteUnprovedIdentifier(ctx, tid, "idn_a", "email", v, owned); err != nil || src != want {
			t.Errorf("%s: %q %v", v, src, err)
		}
		if _, err := q.FindIdentifier(ctx, tid, "email", v); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s stays: %v", v, err)
		}
	}

	// The column accepts only the known sources.
	if err := q.AddIdentifier(ctx, &store.Identifier{TenantID: tid, Type: "email", Value: "x@example.com", IdentityID: "idn_a",
		Source: "other"}); err == nil {
		t.Error("the source other was accepted")
	}

	// SetIdentifierVerified changes only an identifier of the named identity. The
	// proof gives an unverified identifier the source person. A verified identifier
	// keeps its source.
	for _, c := range []struct{ value, source string }{
		{"proof-admin@example.com", store.IdentifierSourceAdmin}, {"proof-import@example.com", store.IdentifierSourceImport},
		{"proof-unknown@example.com", ""},
	} {
		if err := q.AddIdentifier(ctx, &store.Identifier{TenantID: tid, Type: "email", Value: c.value, IdentityID: "idn_a",
			Source: c.source}); err != nil {
			t.Fatal(err)
		}
		if err := q.SetIdentifierVerified(ctx, tid, "idn_b", "email", c.value, now); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s: a different identity: %v", c.value, err)
		}
		want := c.source
		if want == "" {
			want = "NULL"
		}
		if got := sourceOf(t, s, tid, c.value); got != want {
			t.Errorf("%s: the source changed to %s", c.value, got)
		}
		if err := q.SetIdentifierVerified(ctx, tid, "idn_a", "email", c.value, now); err != nil {
			t.Error(err)
		}
		if got := sourceOf(t, s, tid, c.value); got != store.IdentifierSourcePerson {
			t.Errorf("%s: source %s after the proof, want person", c.value, got)
		}
	}
	if err := q.SetIdentifierVerified(ctx, tid, "idn_a", "email", "hook-verified@example.com", now); err != nil {
		t.Error(err)
	}
	if got := sourceOf(t, s, tid, "hook-verified@example.com"); got != store.IdentifierSourceHook {
		t.Errorf("a verified identifier: source %s after the proof, want hook", got)
	}
}

// TestReplaceIdentifiersKeepsRows makes sure that an identifier that stays keeps
// its row: its verified state, its source and its creation time. Thus a change of
// the traits does not give a sign-in to an identifier from a hook.
func TestReplaceIdentifiersKeepsRows(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	q := s.Q()
	tid := sourceTenant(t, s)
	now := time.Now().UTC()
	for _, idf := range []*store.Identifier{
		{TenantID: tid, Type: "email", Value: "a@example.com", IdentityID: "idn_a", Verified: true, VerifiedAt: &now, Source: store.IdentifierSourcePerson},
		{TenantID: tid, Type: "email", Value: "hook@example.com", IdentityID: "idn_a", Source: store.IdentifierSourceHook},
		{TenantID: tid, Type: "email", Value: "gone@example.com", IdentityID: "idn_a", Source: store.IdentifierSourceHook},
		{TenantID: tid, Type: "email", Value: "b@example.com", IdentityID: "idn_b", Source: store.IdentifierSourcePerson},
	} {
		if err := q.AddIdentifier(ctx, idf); err != nil {
			t.Fatal(err)
		}
	}
	before, err := q.ListIdentifiers(ctx, tid, "idn_a")
	if err != nil {
		t.Fatal(err)
	}
	err = q.ReplaceIdentifiers(ctx, tid, "idn_a", []store.Identifier{
		{Type: "email", Value: "a@example.com", Source: store.IdentifierSourceAdmin},
		{Type: "email", Value: "hook@example.com", Source: store.IdentifierSourcePerson},
		{Type: "email", Value: "new@example.com", Source: store.IdentifierSourceAdmin},
	})
	if err != nil {
		t.Fatal(err)
	}
	after, err := q.ListIdentifiers(ctx, tid, "idn_a")
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 3 || after[0].Value != "a@example.com" || after[1].Value != "hook@example.com" || after[2].Value != "new@example.com" {
		t.Fatalf("identifiers: %+v", after)
	}
	if !after[0].Verified || !after[0].CreatedAt.Equal(before[0].CreatedAt) || !after[1].CreatedAt.Equal(before[2].CreatedAt) {
		t.Fatalf("the rows that stay changed: before %+v, after %+v", before, after)
	}
	for v, want := range map[string]string{"a@example.com": "person", "hook@example.com": "hook", "new@example.com": "admin"} {
		if got := sourceOf(t, s, tid, v); got != want {
			t.Errorf("%s: source %s, want %s", v, got, want)
		}
	}
	if _, err := q.FindSignInIdentifier(ctx, tid, "email", "hook@example.com"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the identifier from the hook gives a sign-in: %v", err)
	}

	// A taken identifier and the same identifier two times give ErrDuplicate.
	for name, ids := range map[string][]store.Identifier{
		"taken": {{Type: "email", Value: "a@example.com"}, {Type: "email", Value: "b@example.com"}},
		"twice": {{Type: "email", Value: "a@example.com"}, {Type: "email", Value: "a@example.com"}},
	} {
		err := s.Tx(ctx, func(q *store.Q) error { return q.ReplaceIdentifiers(ctx, tid, "idn_a", ids) })
		if !errors.Is(err, store.ErrDuplicate) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestIdentifierSourceMigration applies migration 0009 to the schema of the previous
// release (record 0025). A row that the previous release wrote gets the source
// NULL and gives a sign-in, as before. The previous release can write rows on the
// new schema. The primary key stays, and the new index covers the verified
// identifiers.
func TestIdentifierSourceMigration(t *testing.T) {
	ctx := context.Background()
	s := storetest.NewWith(t, storetest.Options{MigrateTo: previousSchema})
	tid := sourceTenant(t, s)
	// The INSERT of the previous release.
	insert := `INSERT INTO identifiers (tenant_id, type, value, identity_id, verified, verified_at) VALUES ($1, 'email', $2, $3, $4, NULL)`
	if _, err := s.Pool().Exec(ctx, insert, tid, "old@example.com", "idn_a", false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	restart(s)
	if _, err := s.Pool().Exec(ctx, insert, tid, "n1@example.com", "idn_b", true); err != nil {
		t.Fatalf("the INSERT of the previous release on the new schema: %v", err)
	}
	for _, v := range []string{"old@example.com", "n1@example.com"} {
		if got := sourceOf(t, s, tid, v); got != "NULL" {
			t.Errorf("%s: source %s", v, got)
		}
		if _, err := s.Q().FindSignInIdentifier(ctx, tid, "email", v); err != nil {
			t.Errorf("%s: %v", v, err)
		}
	}
	// The primary key stays: an address is on one identity only.
	if _, err := s.Pool().Exec(ctx, insert, tid, "old@example.com", "idn_b", false); err == nil {
		t.Error("two identities have the same address")
	}
	var def string
	if err := s.Pool().QueryRow(ctx, `SELECT indexdef FROM pg_indexes WHERE tablename = 'identifiers'
		AND indexname = 'identifiers_verified_key'`).Scan(&def); err != nil {
		t.Fatal(err)
	}
	if def != "CREATE UNIQUE INDEX identifiers_verified_key ON public.identifiers USING btree (tenant_id, type, value) WHERE verified" {
		t.Errorf("index: %s", def)
	}
	if valid, ok := indexValid(t, ctx, s, "identifiers_verified_key"); !ok || !valid {
		t.Errorf("identifiers_verified_key: exists %v, valid %v", ok, valid)
	}
}

// TestIdentifierVerifiedIndexMigration makes sure that migration 0011 stops with a
// clear error if two verified rows have the same address, and that a second run
// after the correction drops the invalid index and builds it again. The primary key
// does not let two rows have the same address. Thus the test removes the primary
// key, as the contract step of a subsequent release does.
func TestIdentifierVerifiedIndexMigration(t *testing.T) {
	ctx := context.Background()
	s := storetest.NewWith(t, storetest.Options{MigrateTo: "0009"})
	tid := sourceTenant(t, s)
	if _, err := s.Pool().Exec(ctx, `ALTER TABLE identifiers DROP CONSTRAINT identifiers_pkey`); err != nil {
		t.Fatal(err)
	}
	for _, identityID := range []string{"idn_a", "idn_b"} {
		if _, err := s.Pool().Exec(ctx, `INSERT INTO identifiers (tenant_id, type, value, identity_id, verified, verified_at)
			VALUES ($1, 'email', 'same@example.com', $2, true, now())`, tid, identityID); err != nil {
			t.Fatal(err)
		}
	}
	_, err := s.Migrate(ctx)
	if err == nil {
		t.Fatal("the build of the index on two verified rows with the same address gave no error")
	}
	var pgErr *pgconn.PgError
	if !strings.Contains(err.Error(), "migration 0011_identifier_verified_index.sql: index identifiers_verified_key:") ||
		!errors.As(err, &pgErr) || pgErr.Code != "23505" {
		t.Fatalf("error %v, want the migration, the index and unique_violation (23505)", err)
	}
	if valid, ok := indexValid(t, ctx, s, "identifiers_verified_key"); !ok || valid {
		t.Fatalf("after the failed build: exists %v, valid %v, want an invalid index", ok, valid)
	}
	if migrationApplied(t, ctx, s, "0011_identifier_verified_index") {
		t.Fatal("the store recorded the migration after the failed build")
	}

	// The correction: one of the two rows becomes unverified.
	if _, err := s.Pool().Exec(ctx, `UPDATE identifiers SET verified = false, verified_at = NULL
		WHERE tenant_id = $1 AND identity_id = 'idn_b'`, tid); err != nil {
		t.Fatal(err)
	}
	applied, err := s.Migrate(ctx)
	if err != nil || !slices.Contains(applied, "0011_identifier_verified_index") {
		t.Fatalf("second run: applied %v, error %v", applied, err)
	}
	if valid, ok := indexValid(t, ctx, s, "identifiers_verified_key"); !ok || !valid {
		t.Fatalf("after the second run: exists %v, valid %v, want a valid index", ok, valid)
	}
	// The index refuses a second verified row with the same address.
	_, err = s.Pool().Exec(ctx, `UPDATE identifiers SET verified = true WHERE tenant_id = $1 AND identity_id = 'idn_b'`, tid)
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" || pgErr.ConstraintName != "identifiers_verified_key" {
		t.Fatalf("a second verified row: %v", err)
	}
}

// TestEraseIdentitySkipsAddressesFromAHook makes sure that the erasure does not use
// an unverified identifier from a hook as an address of an identity (record 0032,
// item 12):
//   - The rows of an address from a hook on the erased identity stay.
//   - A previous address of the erased identity is not an address of a different
//     identity because of an unverified identifier from a hook there: its rows go.
func TestEraseIdentitySkipsAddressesFromAHook(t *testing.T) {
	s := storetest.New(t)
	ctx := context.Background()
	q := s.Q()
	tid := sourceTenant(t, s)
	verifiedAt := time.Now().UTC()
	for _, idf := range []*store.Identifier{
		{TenantID: tid, Type: "email", Value: "a@example.com", IdentityID: "idn_a", Source: store.IdentifierSourcePerson,
			Verified: true, VerifiedAt: &verifiedAt},
		{TenantID: tid, Type: "email", Value: "victim@example.com", IdentityID: "idn_a", Source: store.IdentifierSourceHook},
		{TenantID: tid, Type: "email", Value: "old@example.com", IdentityID: "idn_b", Source: store.IdentifierSourceHook},
	} {
		if err := q.AddIdentifier(ctx, idf); err != nil {
			t.Fatal(err)
		}
	}
	// The notice of a change of the email address of idn_a to its previous address.
	if _, err := s.Pool().Exec(ctx, `INSERT INTO outbox (tenant_id, id, kind, payload) VALUES ($1, 'obx_notice', 'email',
		'{"to": "old@example.com", "identity_id": "idn_a", "kind": "email_changed"}')`, tid); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"a@example.com", "victim@example.com", "old@example.com"} {
		if _, err := s.Pool().Exec(ctx, `INSERT INTO risk_signals (tenant_id, kind, key) VALUES ($1, 'code_failure', $2)`, tid, key); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Pool().Exec(ctx, `INSERT INTO flows (tenant_id, id, type, mode, state, client_id, expires_at, data)
		VALUES ($1, 'flw_victim', 'sign_in', 'browser', 'active', 'cli_x', now() + interval '1 hour',
		'{"identifier": "victim@example.com"}')`, tid); err != nil {
		t.Fatalf("the flow of the victim: %v", err)
	}
	if err := s.Tx(ctx, func(q *store.Q) error { return q.EraseIdentity(ctx, tid, "idn_a", "") }); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]int{"a@example.com": 0, "victim@example.com": 1, "old@example.com": 0} {
		var n int
		if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM risk_signals WHERE tenant_id = $1 AND key = $2`, tid, key).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != want {
			t.Errorf("risk signals of %s: %d, want %d", key, n, want)
		}
	}
	var flows int
	if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM flows WHERE tenant_id = $1 AND id = 'flw_victim'`, tid).Scan(&flows); err != nil {
		t.Fatal(err)
	}
	if flows != 1 {
		t.Error("the erasure removed the flow of the address from the hook")
	}
}
