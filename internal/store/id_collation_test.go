package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
)

// previousSchema is the number of the last migration of the previous release
// (release 0.16.0 has the migrations 0001 to 0008). The lists of this release must
// give the same order on the schema of the previous release and on the schema of
// all migrations (record 0025).
const previousSchema = "0008"

// beforeIDCollation is the number of the last migration before migration 0003, the
// schema of release 0.1.0. On this schema the text ID columns have the default
// collation of the database. The tests of migration 0003 start on this schema.
const beforeIDCollation = "0002"

// mixedIDs are ID suffixes. Their order in a linguistic collation (glibc
// en_US.utf8, ICU "und") is not their byte order ("C").
var mixedIDs = []string{"Zeta", "alpha", "beta_2", "beta2", "Beta"}

// linguistic are the default collations of the test databases.
var linguistic = []string{storetest.CollationGlibc, storetest.CollationICU}

// The tenant and the identity that own the rows of seedMixed.
const (
	mixedTenant   = "ten_alpha"
	mixedIdentity = "idn_alpha"
	mixedEmail    = "alpha@example.com"
)

// list is one list query of the store.
type list struct {
	name string
	// index is the index that must give the order of the list.
	index string
	// newestFirst tells that the list gives the IDs in descending order.
	newestFirst bool
	// want is the IDs of seedMixed in the order of the list.
	want []string
	// since is the first migration that adds a column that the query names. The
	// code of release N runs only on schema N (the migration job runs before the
	// rolling restart), and the deployment needs only N-1 code on schema N. Thus a
	// list with a later column does not run on the previous schema.
	since string
	// page reads one page of one item after the cursor.
	page func(ctx context.Context, q *store.Q, cursor string) (ids []string, next string, err error)
}

// onSchema tells if the query of the list can run on the schema.
func (l list) onSchema(schema string) bool {
	return schema == "latest" || l.since == "" || l.since <= schema
}

// lists returns each list that orders by a text ID.
func lists() []list {
	p := func(cursor string) store.Page { return store.Page{Limit: 1, Cursor: cursor} }
	return []list{
		{name: "ListTenants", index: "tenants_pkey", want: byteOrder("ten_", mixedIDs, false),
			page: func(ctx context.Context, q *store.Q, c string) ([]string, string, error) {
				l, next, err := q.ListTenants(ctx, p(c))
				return idsOf(l, func(v *store.Tenant) string { return v.ID }), next, err
			}},
		{name: "ListTenantsIn", index: "tenants_pkey", want: byteOrder("ten_", []string{"Zeta", "alpha", "Beta"}, false),
			page: func(ctx context.Context, q *store.Q, c string) ([]string, string, error) {
				l, next, err := q.ListTenantsIn(ctx, []string{"ten_alpha", "ten_Beta", "ten_Zeta"}, p(c))
				return idsOf(l, func(v *store.Tenant) string { return v.ID }), next, err
			}},
		{name: "ListTenantIDs", index: "tenants_pkey", want: byteOrder("ten_", mixedIDs, false),
			page: func(ctx context.Context, q *store.Q, _ string) ([]string, string, error) {
				l, err := q.ListTenantIDs(ctx)
				return l, "", err
			}},
		{name: "ListAPIKeys", index: "api_keys_pkey", since: "0015", want: byteOrder("key_", mixedIDs, false),
			page: func(ctx context.Context, q *store.Q, c string) ([]string, string, error) {
				l, next, err := q.ListAPIKeys(ctx, p(c))
				return idsOf(l, func(v *store.APIKey) string { return v.ID }), next, err
			}},
		{name: "ListClients", index: "clients_pkey", since: "0007", want: byteOrder("cli_", mixedIDs, false),
			page: func(ctx context.Context, q *store.Q, c string) ([]string, string, error) {
				l, next, err := q.ListClients(ctx, mixedTenant, p(c))
				return idsOf(l, func(v *store.Client) string { return v.ID }), next, err
			}},
		{name: "ListSchemas", index: "identity_schemas_pkey", want: byteOrder("sch_", mixedIDs, false),
			page: func(ctx context.Context, q *store.Q, c string) ([]string, string, error) {
				l, next, err := q.ListSchemas(ctx, mixedTenant, p(c))
				return idsOf(l, func(v *store.IdentitySchema) string { return v.ID }), next, err
			}},
		{name: "ListThemes", index: "themes_pkey", want: byteOrder("thm_", mixedIDs, false),
			page: func(ctx context.Context, q *store.Q, c string) ([]string, string, error) {
				l, next, err := q.ListThemes(ctx, mixedTenant, p(c))
				return idsOf(l, func(v *store.Theme) string { return v.ID }), next, err
			}},
		{name: "ListIdentities", index: "identities_pkey", since: "0009", want: byteOrder("idn_", mixedIDs, false),
			page: func(ctx context.Context, q *store.Q, c string) ([]string, string, error) {
				l, next, err := q.ListIdentities(ctx, mixedTenant, store.IdentityFilter{}, p(c))
				return idsOf(l, func(v *store.Identity) string { return v.ID }), next, err
			}},
		{name: "ListIdentities/identifier", index: "identities_pkey", since: "0009", want: []string{mixedIdentity},
			page: func(ctx context.Context, q *store.Q, c string) ([]string, string, error) {
				f := store.IdentityFilter{IdentifierType: "email", IdentifierValue: mixedEmail}
				l, next, err := q.ListIdentities(ctx, mixedTenant, f, p(c))
				return idsOf(l, func(v *store.Identity) string { return v.ID }), next, err
			}},
		{name: "ListWebhooks", index: "webhooks_pkey", want: byteOrder("whk_", mixedIDs, false),
			page: func(ctx context.Context, q *store.Q, c string) ([]string, string, error) {
				l, next, err := q.ListWebhooks(ctx, mixedTenant, p(c))
				return idsOf(l, func(v *store.Webhook) string { return v.ID }), next, err
			}},
		{name: "ListSessions", index: "sessions_pkey", newestFirst: true, since: "0004", want: byteOrder("ses_", mixedIDs, true),
			page: func(ctx context.Context, q *store.Q, c string) ([]string, string, error) {
				l, next, err := q.ListSessions(ctx, mixedTenant, mixedIdentity, false, p(c))
				return idsOf(l, func(v *store.Session) string { return v.ID }), next, err
			}},
		{name: "ListAuditEvents", index: "audit_events_pkey", newestFirst: true, since: "0015", want: byteOrder("aud_", mixedIDs, true),
			page: func(ctx context.Context, q *store.Q, c string) ([]string, string, error) {
				l, next, err := q.ListAuditEvents(ctx, mixedTenant, store.AuditFilter{}, p(c))
				return idsOf(l, func(v *store.AuditEvent) string { return v.ID }), next, err
			}},
		// The list of the install does not read api_keys, thus it runs on the previous
		// schema.
		{name: "ListAuditEvents/install", index: "audit_events_pkey", newestFirst: true, want: byteOrder("aui_", mixedIDs, true),
			page: func(ctx context.Context, q *store.Q, c string) ([]string, string, error) {
				l, next, err := q.ListAuditEvents(ctx, "", store.AuditFilter{}, p(c))
				return idsOf(l, func(v *store.AuditEvent) string { return v.ID }), next, err
			}},
		{name: "ListDevices", index: "devices_identity_idx", newestFirst: true, since: "0006", want: byteOrder("dev_", mixedIDs, true),
			page: func(ctx context.Context, q *store.Q, c string) ([]string, string, error) {
				l, next, err := q.ListDevices(ctx, mixedTenant, mixedIdentity, time.Now(), p(c))
				return idsOf(l, func(v *store.Device) string { return v.ID }), next, err
			}},
	}
}

// TestListsOnPreviousAndCurrentSchema runs the list queries of this release on the
// schema of the previous release and then on the schema of all migrations. The
// database has a linguistic default collation. The queries have no explicit
// collation on the text ID columns: they use the collation "C" of the columns. On the
// two schemas, the cursor pages must give each ID one time, in byte order.
func TestListsOnPreviousAndCurrentSchema(t *testing.T) {
	for _, collation := range linguistic {
		t.Run(collation, func(t *testing.T) {
			ctx := context.Background()
			s := storetest.NewWith(t, storetest.Options{Collation: collation, MigrateTo: previousSchema})
			seedMixed(t, s)

			// The test data can find a fault: in the default collation of the
			// database, the IDs are not in byte order. Thus a text ID column without
			// the collation "C" gives a different order.
			for _, table := range orderedTables {
				if idOrderIsByteOrder(t, s, table, `COLLATE "default"`) {
					t.Errorf("the IDs of %s are in byte order in the collation %s: the test cannot find a fault",
						table, collation)
				}
			}

			checkSchema := func(schema string) {
				t.Helper()
				for _, l := range lists() {
					if !l.onSchema(schema) {
						continue
					}
					if got := readPages(t, ctx, s.Q(), l); !slices.Equal(got, l.want) {
						t.Errorf("schema %s, %s: pages give %v, want %v", schema, l.name, got, l.want)
					}
				}
				// The column itself has the collation "C".
				for _, table := range orderedTables {
					if !idOrderIsByteOrder(t, s, table, "") {
						t.Errorf("schema %s: ORDER BY id of %s does not give the byte order", schema, table)
					}
				}
			}

			checkSchema(previousSchema)
			if _, err := s.Migrate(ctx); err != nil {
				t.Fatalf("migrate the populated database: %v", err)
			}
			restart(s)
			checkSchema("latest")
		})
	}
}

// TestListPlansUseIndexOrder examines the plan of each list on a database with a
// linguistic default collation. The test uses the schema of the previous release
// and the schema of all migrations. On each schema, an index scan must give the
// order of the list: the plan has no Sort node. A newest-first list scans the index
// backward. A query that orders the IDs in the default collation of the database
// must have a Sort node, because the index has the collation "C". Thus the check can
// find a fault.
//
// The test tables are small. For a small table a sequential scan and a sort cost
// less than an index scan. Thus the test sets enable_seqscan and enable_sort to off.
// Then the planner uses an index if an index can give the order. If no index can give
// the order, the plan has a Sort node.
func TestListPlansUseIndexOrder(t *testing.T) {
	for _, collation := range linguistic {
		t.Run(collation, func(t *testing.T) {
			ctx := context.Background()
			s := storetest.NewWith(t, storetest.Options{Collation: collation, MigrateTo: previousSchema})
			seedMixed(t, s)

			// The check can find a fault.
			plan := explainSQL(t, ctx, s, `SELECT id FROM tenants WHERE id > $1 ORDER BY id COLLATE "default" LIMIT 2`, "")
			if ok, _ := indexOrder(plan, "tenants_pkey", false); ok {
				t.Fatalf("an ORDER BY in the collation %s gives index order, want a Sort node\nplan: %s",
					collation, planText(plan))
			}

			checkPlans := func(schema string) {
				t.Helper()
				for _, l := range lists() {
					if !l.onSchema(schema) {
						continue
					}
					// The first page and a page after a cursor.
					for _, cursor := range []string{"", l.want[0]} {
						plan := explainList(t, ctx, s, l, cursor)
						if ok, why := indexOrder(plan, l.index, l.newestFirst); !ok {
							t.Errorf("schema %s, %s, cursor %q: no index order: %s\nplan: %s",
								schema, l.name, cursor, why, planText(plan))
						}
					}
				}
			}

			checkPlans(previousSchema)
			if _, err := s.Migrate(ctx); err != nil {
				t.Fatalf("migrate: %v", err)
			}
			restart(s)
			checkPlans("latest")
		})
	}
}

// TestIDColumnsUseCollationC makes sure that each text ID column has the collation
// "C" after the migrations. New text ID columns must use COLLATE "C". On the schema
// before migration 0003 the check must find the columns. Thus the check can find a
// fault.
func TestIDColumnsUseCollationC(t *testing.T) {
	ctx := context.Background()
	s := storetest.NewWith(t, storetest.Options{MigrateTo: beforeIDCollation})
	if cols := idColumnsWithoutC(t, ctx, s); !slices.Contains(cols, "audit_events.id") ||
		!slices.Contains(cols, "sessions.tenant_id") || !slices.Contains(cols, "api_keys.tenant_ids") {
		t.Fatalf("schema %s: the check found %v, want each text ID column", beforeIDCollation, cols)
	}
	if _, err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if cols := idColumnsWithoutC(t, ctx, s); len(cols) > 0 {
		t.Fatalf("text ID columns without COLLATE \"C\": %v", cols)
	}
}

// TestIDCollationMigrationLockTimeout makes sure that migration 0003 does not wait
// long for a lock while a running process holds one. Then the migration must stop
// with the error lock_not_available and change nothing. After the lock is released,
// the migration applies.
func TestIDCollationMigrationLockTimeout(t *testing.T) {
	ctx := context.Background()
	s := storetest.NewWith(t, storetest.Options{MigrateTo: beforeIDCollation})
	// An open read transaction holds an ACCESS SHARE lock on audit_events.
	tx, err := s.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if _, err := tx.Exec(ctx, `SELECT count(*) FROM audit_events`); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = s.Migrate(ctx)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Fatalf("migrate with a held lock: error %v, want lock_not_available (55P03)", err)
	}
	if d := time.Since(start); d > 30*time.Second {
		t.Fatalf("the migration waited %v for the lock", d)
	}
	if cols := idColumnsWithoutC(t, ctx, s); len(cols) == 0 {
		t.Fatal("the migration that stopped changed the columns")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	applied, err := s.Migrate(ctx)
	if err != nil || !slices.Contains(applied, "0003_id_collation") {
		t.Fatalf("migrate after the lock: applied %v, error %v", applied, err)
	}
}

// TestMigrateToUnknownNumber makes sure that MigrateTo refuses a number that no
// migration has.
func TestMigrateToUnknownNumber(t *testing.T) {
	s := storetest.New(t)
	for _, last := range []string{"9999", "0000", "2"} {
		if _, err := s.MigrateTo(context.Background(), last); err == nil {
			t.Errorf("MigrateTo(%q) gave no error", last)
		}
	}
	if applied, err := s.MigrateTo(context.Background(), beforeIDCollation); err != nil || len(applied) > 0 {
		t.Errorf("MigrateTo(%q) on the latest schema: applied %v, error %v", beforeIDCollation, applied, err)
	}
}

// idColumnsWithoutC returns the text ID columns (table.column) that do not have the
// collation "C". A text ID column has the name id, kid or subject, or a name that
// ends with _id or _ids.
func idColumnsWithoutC(t *testing.T, ctx context.Context, s *store.Store) []string {
	t.Helper()
	rows, err := s.Pool().Query(ctx, `SELECT c.relname || '.' || a.attname
		FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = current_schema() AND c.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped
		AND a.atttypid IN ('text'::regtype, 'text[]'::regtype)
		AND (a.attname IN ('id', 'kid', 'subject') OR a.attname LIKE '%\_id' OR a.attname LIKE '%\_ids')
		AND a.attcollation <> 'pg_catalog."C"'::regcollation
		ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	cols, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return cols
}

// orderedTables are the tables of seedMixed that have an id column.
var orderedTables = []string{"tenants", "api_keys", "clients", "identity_schemas", "themes", "identities",
	"webhooks", "sessions", "audit_events", "devices"}

// seedMixed adds rows with the IDs of mixedIDs in each table of lists.
func seedMixed(t *testing.T, s *store.Store) {
	t.Helper()
	ctx := context.Background()
	q := s.Q()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range mixedIDs {
		// The host of an issuer is in lower case (the host rules of the store).
		host := strings.ToLower(m) + ".example.com"
		must(q.CreateTenant(ctx, &store.Tenant{ID: "ten_" + m, Slug: "s-" + m, Name: m,
			Issuer: "https://" + host, UIURL: "https://" + host + "/ui"}))
		// The INSERT of the previous release: it names no column of a subsequent migration.
		_, err := s.Pool().Exec(ctx, `INSERT INTO api_keys (id, name, role, key_hash) VALUES ($1, $2, 'owner', $3)`,
			"key_"+m, m, id.Hash(m))
		must(err)
	}
	empty := json.RawMessage(`{}`)
	for _, m := range mixedIDs {
		// The INSERT of the previous release: it names no column of a subsequent migration.
		_, err := s.Pool().Exec(ctx, `INSERT INTO clients (tenant_id, id, name, token_endpoint_auth_method)
			VALUES ($1, $2, $3, 'none')`, mixedTenant, "cli_"+m, m)
		must(err)
		must(q.CreateSchema(ctx, &store.IdentitySchema{TenantID: mixedTenant, ID: "sch_" + m, Name: m, Schema: empty}))
		must(q.CreateTheme(ctx, &store.Theme{TenantID: mixedTenant, ID: "thm_" + m, Name: m, Document: empty}))
		i := &store.Identity{TenantID: mixedTenant, ID: "idn_" + m, SchemaID: "sch_alpha", State: "active", Traits: empty}
		must(q.CreateIdentity(ctx, i))
		if i.ID == mixedIdentity {
			// The INSERT of the previous release: it names no column of a subsequent migration.
			_, err := s.Pool().Exec(ctx, `INSERT INTO identifiers (tenant_id, type, value, identity_id, verified, verified_at)
				VALUES ($1, 'email', $2, $3, false, NULL)`, mixedTenant, mixedEmail, mixedIdentity)
			must(err)
		}
		must(q.CreateWebhook(ctx, &store.Webhook{TenantID: mixedTenant, ID: "whk_" + m, URL: "https://example.com/" + m,
			EventTypes: []string{"identity.created"}, Enabled: true, SecretEnc: []byte("test-only")}))
		must(q.InsertAuditEvent(ctx, &store.AuditEvent{TenantID: mixedTenant, ID: "aud_" + m, Action: "test",
			ActorType: "system", TargetType: "tenant"}))
		must(q.InsertAuditEvent(ctx, &store.AuditEvent{TenantID: "", ID: "aui_" + m, Action: "test",
			ActorType: "system", TargetType: "tenant"}))
	}
	now := time.Now()
	for _, m := range mixedIDs {
		// The seed runs on the previous schema: the INSERT of the previous release names no column of a later migration.
		_, err := s.Pool().Exec(ctx, `INSERT INTO sessions (tenant_id, id, identity_id, token_hash, amr, acr,
			authenticated_at, expires_at) VALUES ($1, $2, $3, $4, '{}', 'aal1', $5, $6)`,
			mixedTenant, "ses_"+m, mixedIdentity, id.Hash("ses_"+m), now, now.Add(time.Hour))
		must(err)
		must(q.CreateDevice(ctx, &store.Device{TenantID: mixedTenant, ID: "dev_" + m, IdentityID: mixedIdentity,
			SecretHash: id.Hash("dev_" + m), CreatedAt: now, ExpiresAt: now.Add(time.Hour)}))
	}
}

// restart closes the connections of the store, as a rolling restart after the
// migration does. The migration changes the result type of the queries (the
// collation of the ID columns). A connection that prepared a query before the
// migration gets the error "cached plan must not change result type" one time for
// that query.
func restart(s *store.Store) { s.Pool().Reset() }

// readPages reads all pages of a list and returns the IDs in the order of the pages.
func readPages(t *testing.T, ctx context.Context, q *store.Q, l list) []string {
	t.Helper()
	var all []string
	cursor := ""
	for range 100 {
		ids, next, err := l.page(ctx, q, cursor)
		if err != nil {
			t.Fatalf("%s: %v", l.name, err)
		}
		all = append(all, ids...)
		if next == "" {
			return all
		}
		cursor = next
	}
	t.Fatalf("%s: more than 100 pages: %v", l.name, all)
	return nil
}

// idOrderIsByteOrder tells if ORDER BY id, with the collation clause collate (for
// example `COLLATE "default"`, or "" for the collation of the column), gives the IDs
// of the table in byte order.
func idOrderIsByteOrder(t *testing.T, s *store.Store, table, collate string) bool {
	t.Helper()
	rows, err := s.Pool().Query(context.Background(), `SELECT id FROM `+table+` ORDER BY id `+collate)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return slices.IsSorted(got)
}

// recorder is a DBTX that records the SQL text and the arguments of the first
// query. The first query of a list method is the list. Some methods then read more
// rows, for example ListIdentities reads the identifiers of each identity.
type recorder struct {
	store.DBTX
	sql  string
	args []any
}

func (r *recorder) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if r.sql == "" {
		r.sql, r.args = sql, args
	}
	return r.DBTX.Query(ctx, sql, args...)
}

// explainList runs one page of the list, and returns the plan of its query with the
// same arguments.
func explainList(t *testing.T, ctx context.Context, s *store.Store, l list, cursor string) map[string]any {
	t.Helper()
	rec := &recorder{DBTX: s.Pool()}
	if _, _, err := l.page(ctx, store.NewQ(rec), cursor); err != nil {
		t.Fatalf("%s: %v", l.name, err)
	}
	if rec.sql == "" {
		t.Fatalf("%s: no query recorded", l.name)
	}
	return explainSQL(t, ctx, s, rec.sql, rec.args...)
}

// explainSQL returns the plan of the query with enable_seqscan and enable_sort set
// to off.
func explainSQL(t *testing.T, ctx context.Context, s *store.Store, sql string, args ...any) map[string]any {
	t.Helper()
	tx, err := s.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if _, err := tx.Exec(ctx, `SET LOCAL enable_seqscan = off; SET LOCAL enable_sort = off`); err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	if err := tx.QueryRow(ctx, `EXPLAIN (FORMAT JSON) `+sql, args...).Scan(&out); err != nil {
		t.Fatalf("explain %s: %v", sql, err)
	}
	plan, ok := out[0]["Plan"].(map[string]any)
	if !ok {
		t.Fatalf("no plan in %v", out)
	}
	return plan
}

// indexOrder tells if the plan gets its order from a scan of the index, without a
// Sort node. why gives the cause if not.
func indexOrder(plan map[string]any, index string, backward bool) (ok bool, why string) {
	direction := "Forward"
	if backward {
		direction = "Backward"
	}
	scan := false
	var walk func(n map[string]any) string
	walk = func(n map[string]any) string {
		switch n["Node Type"] {
		case "Sort", "Incremental Sort":
			return fmt.Sprintf("the plan has a %s node with the key %v", n["Node Type"], n["Sort Key"])
		case "Index Scan", "Index Only Scan":
			if n["Index Name"] == index && n["Scan Direction"] == direction {
				scan = true
			}
		}
		children, _ := n["Plans"].([]any)
		for _, c := range children {
			if child, ok := c.(map[string]any); ok {
				if why := walk(child); why != "" {
					return why
				}
			}
		}
		return ""
	}
	if why := walk(plan); why != "" {
		return false, why
	}
	if !scan {
		return false, fmt.Sprintf("the plan has no %s index scan of %s", strings.ToLower(direction), index)
	}
	return true, ""
}

// planText returns the plan as JSON for a failure message.
func planText(plan map[string]any) string {
	b, _ := json.Marshal(plan)
	return string(b)
}

// byteOrder returns the IDs prefix+suffix in byte order, or in descending byte order.
func byteOrder(prefix string, suffixes []string, descending bool) []string {
	out := make([]string, 0, len(suffixes))
	for _, s := range suffixes {
		out = append(out, prefix+s)
	}
	slices.Sort(out)
	if descending {
		slices.Reverse(out)
	}
	return out
}

func idsOf[T any](items []T, id func(T) string) []string {
	out := make([]string, 0, len(items))
	for _, v := range items {
		out = append(out, id(v))
	}
	return out
}
