package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
)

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
	// page reads one page of one item after the cursor.
	page func(ctx context.Context, q *store.Q, cursor string) (ids []string, next string, err error)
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
		{name: "ListAPIKeys", index: "api_keys_pkey", want: byteOrder("key_", mixedIDs, false),
			page: func(ctx context.Context, q *store.Q, c string) ([]string, string, error) {
				l, next, err := q.ListAPIKeys(ctx, p(c))
				return idsOf(l, func(v *store.APIKey) string { return v.ID }), next, err
			}},
		{name: "ListClients", index: "clients_pkey", want: byteOrder("cli_", mixedIDs, false),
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
		{name: "ListIdentities", index: "identities_pkey", want: byteOrder("idn_", mixedIDs, false),
			page: func(ctx context.Context, q *store.Q, c string) ([]string, string, error) {
				l, next, err := q.ListIdentities(ctx, mixedTenant, store.IdentityFilter{}, p(c))
				return idsOf(l, func(v *store.Identity) string { return v.ID }), next, err
			}},
		{name: "ListIdentities/identifier", index: "identities_pkey", want: []string{mixedIdentity},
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
		{name: "ListSessions", index: "sessions_pkey", newestFirst: true, want: byteOrder("ses_", mixedIDs, true),
			page: func(ctx context.Context, q *store.Q, c string) ([]string, string, error) {
				l, next, err := q.ListSessions(ctx, mixedTenant, mixedIdentity, false, p(c))
				return idsOf(l, func(v *store.Session) string { return v.ID }), next, err
			}},
		{name: "ListAuditEvents", index: "audit_events_pkey", newestFirst: true, want: byteOrder("aud_", mixedIDs, true),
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
		{name: "ListDevices", index: "devices_identity_idx", newestFirst: true, want: byteOrder("dev_", mixedIDs, true),
			page: func(ctx context.Context, q *store.Q, c string) ([]string, string, error) {
				l, next, err := q.ListDevices(ctx, mixedTenant, mixedIdentity, time.Now(), p(c))
				return idsOf(l, func(v *store.Device) string { return v.ID }), next, err
			}},
	}
}

// TestListsGiveByteOrder runs the list queries on a database with a linguistic
// default collation. The queries have no explicit collation on the text ID columns:
// they use the collation "C" of the columns. The cursor pages must give each ID one
// time, in byte order.
func TestListsGiveByteOrder(t *testing.T) {
	for _, collation := range linguistic {
		t.Run(collation, func(t *testing.T) {
			ctx := context.Background()
			s := storetest.NewWith(t, storetest.Options{Collation: collation})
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
			for _, l := range lists() {
				if got := readPages(t, ctx, s.Q(), l); !slices.Equal(got, l.want) {
					t.Errorf("%s: pages give %v, want %v", l.name, got, l.want)
				}
			}
			// The column itself has the collation "C".
			for _, table := range orderedTables {
				if !idOrderIsByteOrder(t, s, table, "") {
					t.Errorf("ORDER BY id of %s does not give the byte order", table)
				}
			}
		})
	}
}

// TestListPlansUseIndexOrder examines the plan of each list on a database with a
// linguistic default collation. An index scan must give the order of the list: the
// plan has no Sort node. A newest-first list scans the index backward. A query that
// orders the IDs in the default collation of the database must have a Sort node,
// because the index has the collation "C". Thus the check can find a fault.
//
// The test tables are small. For a small table a sequential scan and a sort cost
// less than an index scan. Thus the test sets enable_seqscan and enable_sort to off.
// Then the planner uses an index if an index can give the order. If no index can give
// the order, the plan has a Sort node.
func TestListPlansUseIndexOrder(t *testing.T) {
	for _, collation := range linguistic {
		t.Run(collation, func(t *testing.T) {
			ctx := context.Background()
			s := storetest.NewWith(t, storetest.Options{Collation: collation})
			seedMixed(t, s)

			// The check can find a fault.
			plan := explainSQL(t, ctx, s, `SELECT id FROM tenants WHERE id > $1 ORDER BY id COLLATE "default" LIMIT 2`, "")
			if ok, _ := indexOrder(plan, "tenants_pkey", false); ok {
				t.Fatalf("an ORDER BY in the collation %s gives index order, want a Sort node\nplan: %s",
					collation, planText(plan))
			}
			for _, l := range lists() {
				// The first page and a page after a cursor.
				for _, cursor := range []string{"", l.want[0]} {
					plan := explainList(t, ctx, s, l, cursor)
					if ok, why := indexOrder(plan, l.index, l.newestFirst); !ok {
						t.Errorf("%s, cursor %q: no index order: %s\nplan: %s", l.name, cursor, why, planText(plan))
					}
				}
			}
		})
	}
}

// TestIDColumnsUseCollationC makes sure that each text ID column has the collation
// "C" after the migrations. New text ID columns must use COLLATE "C". The check must
// find the columns of a table without COLLATE "C". Thus the check can find a fault.
func TestIDColumnsUseCollationC(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	if cols := idColumnsWithoutC(t, ctx, s); len(cols) > 0 {
		t.Fatalf("text ID columns without COLLATE \"C\": %v", cols)
	}
	if _, err := s.Pool().Exec(ctx, `CREATE TABLE collation_probe (tenant_id text, id text, kid text,
		subject text, client_ids text[], name text)`); err != nil {
		t.Fatal(err)
	}
	want := []string{"collation_probe.client_ids", "collation_probe.id", "collation_probe.kid",
		"collation_probe.subject", "collation_probe.tenant_id"}
	if cols := idColumnsWithoutC(t, ctx, s); !slices.Equal(cols, want) {
		t.Fatalf("the check found %v, want %v", cols, want)
	}
}

// TestMigrateToUnknownNumber makes sure that MigrateTo refuses a number that no
// migration has. The numbers have gaps: a number of a removed migration is unknown.
func TestMigrateToUnknownNumber(t *testing.T) {
	s := storetest.New(t)
	for _, last := range []string{"9999", "0000", "2", "0002", "0015"} {
		if _, err := s.MigrateTo(context.Background(), last); err == nil {
			t.Errorf("MigrateTo(%q) gave no error", last)
		}
	}
	if applied, err := s.MigrateTo(context.Background(), "0004"); err != nil || len(applied) > 0 {
		t.Errorf("MigrateTo(%q) on the latest schema: applied %v, error %v", "0004", applied, err)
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
		must(q.CreateTenant(ctx, &store.Tenant{ID: "ten_" + m, Slug: "s-" + m, Name: m,
			Issuer: "https://" + m + ".example.com", UIURL: "https://" + m + ".example.com/ui"}))
		// An INSERT that names only the columns of 0001_init.sql.
		_, err := s.Pool().Exec(ctx, `INSERT INTO api_keys (id, name, role, key_hash) VALUES ($1, $2, 'owner', $3)`,
			"key_"+m, m, id.Hash(m))
		must(err)
	}
	empty := json.RawMessage(`{}`)
	for _, m := range mixedIDs {
		// An INSERT that names only the columns of 0001_init.sql.
		_, err := s.Pool().Exec(ctx, `INSERT INTO clients (tenant_id, id, name, token_endpoint_auth_method)
			VALUES ($1, $2, $3, 'none')`, mixedTenant, "cli_"+m, m)
		must(err)
		must(q.CreateSchema(ctx, &store.IdentitySchema{TenantID: mixedTenant, ID: "sch_" + m, Name: m, Schema: empty}))
		must(q.CreateTheme(ctx, &store.Theme{TenantID: mixedTenant, ID: "thm_" + m, Name: m, Document: empty}))
		i := &store.Identity{TenantID: mixedTenant, ID: "idn_" + m, SchemaID: "sch_alpha", State: "active", Traits: empty}
		must(q.CreateIdentity(ctx, i))
		if i.ID == mixedIdentity {
			// An INSERT that does not name the column source.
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
		// An INSERT that names only the columns of 0001_init.sql.
		_, err := s.Pool().Exec(ctx, `INSERT INTO sessions (tenant_id, id, identity_id, token_hash, amr, acr,
			authenticated_at, expires_at) VALUES ($1, $2, $3, $4, '{}', 'aal1', $5, $6)`,
			mixedTenant, "ses_"+m, mixedIdentity, id.Hash("ses_"+m), now, now.Add(time.Hour))
		must(err)
		must(q.CreateDevice(ctx, &store.Device{TenantID: mixedTenant, ID: "dev_" + m, IdentityID: mixedIdentity,
			SecretHash: id.Hash("dev_" + m), CreatedAt: now, ExpiresAt: now.Add(time.Hour)}))
	}
}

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
