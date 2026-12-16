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
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
)

// planTenants are the tenants of seedPlanData. Each tenant has planIdentities
// identities.
var planTenants = []string{"ten_plan_a", "ten_plan_b"}

const planIdentities = 2000

// planUse is one statement of the erasure, the export or the cleanup, and the
// indexes that its plan must use. The statement is the statement whose SQL text
// (spaces collapsed) contains sql.
type planUse struct {
	sql     string
	indexes []string
	// customOnly tells that each run of the statement gets a plan for its parameter
	// values (the batches of the cleanup). Thus the check does not examine the
	// generic plan of the statement.
	customOnly bool
	// tenantRange tells that the plan must use one of indexes, not each index. The
	// statement then reads the rows of the tenant from that index.
	tenantRange bool
}

// planUses are the statements of the erasure (issue #23), the data export and the
// cleanup.
var planUses = []planUse{
	// Export and erasure: the identity and its rows.
	{sql: `FROM identities WHERE tenant_id = $1 AND id = $2`, indexes: []string{"identities_pkey"}},
	{sql: `FROM identifiers WHERE tenant_id = $1 AND identity_id = $2`, indexes: []string{"identifiers_identity_idx"}},
	{sql: `FROM credentials WHERE tenant_id = $1 AND identity_id = $2`, indexes: []string{"credentials_identity_idx"}},
	{sql: `FROM sessions WHERE tenant_id = $1 AND identity_id = $2`, indexes: []string{"sessions_identity_idx"}},
	{sql: `FROM devices WHERE tenant_id = $1 AND identity_id = $2`, indexes: []string{"devices_identity_idx"}},
	{sql: `FROM consents cs LEFT JOIN clients cl`, indexes: []string{"consents_pkey"}},
	{sql: `FROM audit_events WHERE tenant_id = $1 AND (actor_id = $2 OR target_id = $2 OR details->>'identity_id' = $2)`,
		indexes: []string{"audit_events_actor_idx", "audit_events_target_idx", "audit_events_identity_idx"}},
	// Erasure.
	{sql: `UPDATE sessions SET revoked_at = $3`, indexes: []string{"sessions_identity_idx"}},
	{sql: `UPDATE refresh_tokens SET revoked_at = $3 WHERE tenant_id = $1 AND identity_id = $2`,
		indexes: []string{"refresh_tokens_identity_idx"}},
	{sql: `SELECT DISTINCT o.payload->>'to' FROM outbox o`, indexes: []string{"outbox_identity_idx", "identifiers_pkey"}},
	{sql: `DELETE FROM refresh_tokens WHERE tenant_id = $1 AND identity_id = $2`, indexes: []string{"refresh_tokens_identity_idx"}},
	{sql: `DELETE FROM auth_requests WHERE tenant_id = $1 AND subject = $2`, indexes: []string{"auth_requests_subject_idx"}},
	// The erasure of the flows reads the flows of the tenant: no index has the
	// identity. An index on an expression of flows.data stops the HOT updates at each
	// step of a flow. The time of a flow step is important. The erasure is rare, and
	// the expiry and the cleanup keep the flows of a tenant few.
	{sql: `DELETE FROM flows WHERE tenant_id = $1 AND id <> $2`, indexes: []string{"flows_pkey", "flows_expiry_idx"},
		tenantRange: true},
	{sql: `DELETE FROM risk_signals WHERE tenant_id = $1 AND (key = $2`,
		indexes: []string{"risk_signals_key_idx", "risk_signals_value_idx"}},
	{sql: `DELETE FROM outbox WHERE tenant_id = $1 AND kind = 'email'`,
		indexes: []string{"outbox_recipient_idx", "outbox_identity_idx"}},
	// Only a pending SMS entry has personal data (store.OutboxSMSPersonal). The
	// statement reads the pending entries of the tenant: the worker delivers each
	// entry in seconds, thus they are few.
	{sql: `DELETE FROM outbox WHERE tenant_id = $1 AND kind = 'sms'`, indexes: []string{"outbox_pending_idx"},
		tenantRange: true},
	{sql: `UPDATE audit_events SET ip_address = NULL`,
		indexes: []string{"audit_events_actor_idx", "audit_events_target_idx", "audit_events_identity_idx"}},
	// Cleanup: the batches of each table.
	{sql: `SELECT ctid FROM flows WHERE`, indexes: []string{"flows_expiry_idx"}, customOnly: true},
	{sql: `SELECT ctid FROM auth_requests WHERE`, indexes: []string{"auth_requests_expiry_idx"}, customOnly: true},
	{sql: `SELECT ctid FROM risk_signals WHERE`, indexes: []string{"risk_signals_time_idx"}, customOnly: true},
	{sql: `SELECT ctid FROM refresh_tokens WHERE`, indexes: []string{"refresh_tokens_expiry_idx"}, customOnly: true},
	{sql: `SELECT ctid FROM outbox WHERE`, indexes: []string{"outbox_delivered_idx", "outbox_failed_idx"}, customOnly: true},
	{sql: `SELECT ctid FROM client_assertions WHERE`, indexes: []string{"client_assertions_expiry_idx"}, customOnly: true},
	{sql: `SELECT ctid FROM saml_assertions WHERE`, indexes: []string{"saml_assertions_expiry_idx"}, customOnly: true},
	{sql: `SELECT ctid FROM devices WHERE`, indexes: []string{"devices_expiry_idx", "devices_revoked_idx"}, customOnly: true},
	{sql: `SELECT ctid FROM idempotency_keys WHERE`, indexes: []string{"idempotency_keys_created_idx"}, customOnly: true},
}

// smallTables are tables with few rows for each tenant (configuration). A
// sequential scan of these tables is correct.
var smallTables = []string{"tenants", "clients", "webhooks"}

// TestErasureExportCleanupPlans makes sure that each statement of the erasure, the
// data export and the cleanup uses an index (issue #139). The database has many
// identities in two tenants. Without the index, a statement reads all rows of the
// tenant.
//
// The test runs the statements in a transaction that it rolls back. Before each
// statement, it gets two plans with EXPLAIN: the plan for the arguments of the
// statement, and the generic plan. After five runs of a prepared statement,
// PostgreSQL can use the generic plan. The planner uses the statistics of ANALYZE,
// thus the test does not change enable_seqscan.
//
// The test also makes sure that each index of erasureIndexes is in a plan. Then it
// makes sure that the check can find a fault. Without these indexes, each statement
// that uses one of them must give a problem.
func TestErasureExportCleanupPlans(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	seedPlanData(t, ctx, s)
	newIndexes := erasureIndexes

	plans := explainOperations(t, ctx, s, "")
	if problems := checkPlans(plans); len(problems) > 0 {
		t.Errorf("plans that do not use the indexes:\n%s", strings.Join(problems, "\n"))
	}
	for _, u := range planUses {
		if !slices.ContainsFunc(plans, func(p explained) bool { return strings.Contains(p.sql, u.sql) }) {
			t.Errorf("no statement of the operations contains %q", u.sql)
		}
	}
	used := map[string]bool{}
	for _, p := range plans {
		for _, sc := range p.scans {
			used[sc.index] = true
		}
	}
	for _, ix := range newIndexes {
		if !used[ix] {
			t.Errorf("no statement uses the index %s", ix)
		}
	}

	// Without the indexes of erasureIndexes (DROP INDEX in the transaction of the
	// test), each statement that uses one of them must give a problem.
	problems := checkPlans(explainOperations(t, ctx, s, "DROP INDEX "+strings.Join(newIndexes, ", ")))
	for _, u := range planUses {
		if !slices.ContainsFunc(u.indexes, func(ix string) bool { return slices.Contains(newIndexes, ix) }) {
			continue
		}
		if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, u.sql) }) {
			t.Errorf("without the indexes of erasureIndexes, the check finds no problem for %q", u.sql)
		}
	}
}

// TestCleanupUsesNoGenericPlan makes sure that the batches of the cleanup do not use
// a generic plan. The generic plan of a batch reads the table from the start and
// does not use the index of the condition. The test runs the cleanup more than five
// times on one connection. Then PostgreSQL uses the generic plan of a prepared
// statement if it costs less than the plans for the arguments. The batches use
// unnamed statements: PostgreSQL does not keep their plans, and the view
// pg_prepared_statements does not show them. Thus the test finds a batch that uses a
// prepared statement with a generic plan.
func TestCleanupUsesNoGenericPlan(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	seedPlanData(t, ctx, s)
	conn, err := s.Pool().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	q := store.NewQ(conn.Conn())
	for range 8 {
		for _, ten := range planTenants {
			if err := q.DeleteExpired(ctx, ten, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
		if err := q.DeleteExpiredIdempotency(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := conn.Query(ctx, `SELECT statement, generic_plans FROM pg_prepared_statements
		WHERE statement LIKE 'WITH batch AS%' AND generic_plans > 0`)
	if err != nil {
		t.Fatal(err)
	}
	type prepared struct {
		SQL     string
		Generic int64
	}
	got, err := pgx.CollectRows(rows, pgx.RowToStructByPos[prepared])
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range got {
		t.Errorf("the cleanup used %d generic plans of %s", p.Generic, strings.Join(strings.Fields(p.SQL), " "))
	}
}

// explained is one statement and its plans.
type explained struct {
	op, sql string
	// plan is the plan for the arguments, generic the generic plan.
	plan, generic       map[string]any
	scans, genericScans []planScan
}

// planScan is one scan node of a plan.
type planScan struct {
	node, table, index string
}

// planRecorder is a DBTX that gets the plans of each statement with EXPLAIN before
// it runs the statement, in the same transaction.
type planRecorder struct {
	t     testing.TB
	tx    pgx.Tx
	op    string
	plans []explained
}

func (r *planRecorder) explain(ctx context.Context, sql string, args []any) {
	r.t.Helper()
	var out []map[string]any
	if err := r.tx.QueryRow(ctx, `EXPLAIN (FORMAT JSON) `+sql, args...).Scan(&out); err != nil {
		r.t.Fatalf("%s: explain %q: %v", r.op, sql, err)
	}
	plan, _ := out[0]["Plan"].(map[string]any)
	// PgConn.Exec sends the text without arguments (simple query protocol).
	// GENERIC_PLAN accepts the parameters ($1) in the text.
	res, err := r.tx.Conn().PgConn().Exec(ctx, `EXPLAIN (GENERIC_PLAN, FORMAT JSON) `+sql).ReadAll()
	if err != nil {
		r.t.Fatalf("%s: explain the generic plan of %q: %v", r.op, sql, err)
	}
	var genericOut []map[string]any
	if err := json.Unmarshal(res[0].Rows[0][0], &genericOut); err != nil {
		r.t.Fatal(err)
	}
	generic, _ := genericOut[0]["Plan"].(map[string]any)
	r.plans = append(r.plans, explained{op: r.op, sql: strings.Join(strings.Fields(sql), " "),
		plan: plan, generic: generic, scans: scansOf(plan), genericScans: scansOf(generic)})
}

func (r *planRecorder) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	r.explain(ctx, sql, args)
	return r.tx.Exec(ctx, sql, args...)
}

func (r *planRecorder) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	r.explain(ctx, sql, args)
	return r.tx.Query(ctx, sql, args...)
}

func (r *planRecorder) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	r.explain(ctx, sql, args)
	return r.tx.QueryRow(ctx, sql, args...)
}

// explainOperations runs the export of one identity, the deletion of a different
// identity and the cleanup of the first tenant. It runs them in a transaction that
// it rolls back.
// If before is not empty, it runs before first in the transaction. It returns each
// statement and its plans.
func explainOperations(t *testing.T, ctx context.Context, s *store.Store, before string) []explained {
	t.Helper()
	tx, err := s.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if before != "" {
		if _, err := tx.Exec(ctx, before); err != nil {
			t.Fatal(err)
		}
	}
	rec := &planRecorder{t: t, tx: tx}
	q := store.NewQ(rec)
	ten := planTenants[0]
	rec.op = "export"
	if _, err := identity.BuildExport(ctx, q, ten, planIdentity(ten, 10)); err != nil {
		t.Fatalf("export: %v", err)
	}
	rec.op = "erasure"
	if err := identity.Delete(ctx, q, ten, planIdentity(ten, 20)); err != nil {
		t.Fatalf("erasure: %v", err)
	}
	rec.op = "cleanup"
	now := time.Now()
	if err := q.DeleteExpired(ctx, ten, now); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if err := q.DeleteExpiredIdempotency(ctx, now); err != nil {
		t.Fatalf("cleanup of the idempotency keys: %v", err)
	}
	return rec.plans
}

// checkPlans returns a problem for each statement that reads a large table (a table
// that is not in smallTables) and has one of these faults:
//
//   - The statement has no planUse.
//   - A plan has a sequential scan of a large table.
//   - A plan does not use each index of the planUse (or one of them, if the
//     planUse is tenantRange).
//
// It examines the generic plan only if the planUse is not customOnly. A statement
// that reads no large table (for example an INSERT) has no problem.
func checkPlans(plans []explained) []string { return checkPlansOf(planUses, plans) }

// checkPlansOf is checkPlans with the statements uses.
func checkPlansOf(uses []planUse, plans []explained) []string {
	var problems []string
	seen := map[string]bool{}
	for _, p := range plans {
		large := slices.ContainsFunc(p.scans, func(sc planScan) bool {
			return sc.table != "" && !slices.Contains(smallTables, sc.table)
		})
		if seen[p.sql] || !large {
			continue
		}
		seen[p.sql] = true
		i := slices.IndexFunc(uses, func(u planUse) bool { return strings.Contains(p.sql, u.sql) })
		if i < 0 {
			problems = append(problems, fmt.Sprintf("%s: %s: the statement has no planUse", p.op, p.sql))
			continue
		}
		u := uses[i]
		kinds := []struct {
			name  string
			plan  map[string]any
			scans []planScan
		}{{"plan", p.plan, p.scans}, {"generic plan", p.generic, p.genericScans}}
		if u.customOnly {
			kinds = kinds[:1]
		}
		for _, k := range kinds {
			var why []string
			for _, sc := range k.scans {
				if sc.node == "Seq Scan" && !slices.Contains(smallTables, sc.table) {
					why = append(why, "sequential scan of "+sc.table)
				}
			}
			usesIndex := func(ix string) bool {
				return slices.ContainsFunc(k.scans, func(sc planScan) bool { return sc.index == ix })
			}
			if u.tenantRange {
				if !slices.ContainsFunc(u.indexes, usesIndex) {
					why = append(why, "no scan of one of the indexes "+strings.Join(u.indexes, ", "))
				}
			} else {
				for _, ix := range u.indexes {
					if !usesIndex(ix) {
						why = append(why, "no scan of the index "+ix)
					}
				}
			}
			if len(why) > 0 {
				b, _ := json.Marshal(k.plan)
				problems = append(problems, fmt.Sprintf("%s: %s: %s: %s\n  %s: %s",
					p.op, p.sql, k.name, strings.Join(why, ", "), k.name, b))
			}
		}
	}
	return problems
}

// scansOf returns the scan nodes of a plan: the nodes with a table or an index,
// except the node that writes the rows (ModifyTable).
func scansOf(plan map[string]any) []planScan {
	var out []planScan
	var walk func(n map[string]any)
	walk = func(n map[string]any) {
		node, _ := n["Node Type"].(string)
		table, _ := n["Relation Name"].(string)
		index, _ := n["Index Name"].(string)
		if node != "ModifyTable" && (table != "" || index != "") {
			out = append(out, planScan{node: node, table: table, index: index})
		}
		children, _ := n["Plans"].([]any)
		for _, c := range children {
			if child, ok := c.(map[string]any); ok {
				walk(child)
			}
		}
	}
	if plan != nil {
		walk(plan)
	}
	return out
}

// erasureIndexes are the indexes for the erasure, the data export and the cleanup.
// Each index must be in the plan of a statement.
var erasureIndexes = []string{
	"audit_events_actor_idx", "audit_events_target_idx", "audit_events_identity_idx",
	"refresh_tokens_identity_idx", "auth_requests_subject_idx",
	"risk_signals_key_idx", "risk_signals_value_idx",
	"outbox_identity_idx", "outbox_recipient_idx",
	"auth_requests_expiry_idx", "refresh_tokens_expiry_idx", "risk_signals_time_idx",
	"outbox_delivered_idx", "outbox_failed_idx",
	"devices_expiry_idx", "devices_revoked_idx",
	"idempotency_keys_created_idx",
}

// planIdentity returns the ID of the identity n of a tenant of seedPlanData.
func planIdentity(tenant string, n int) string { return fmt.Sprintf("%s_idn_%d", tenant, n) }

// seedPlanData writes planIdentities identities for each tenant of planTenants. It
// also writes their identifiers, credentials, sessions, tokens, authorization
// requests, flows, risk signals, outbox entries, audit events, devices and consents. About 1%
// of the rows with a time are expired, as on a database that the cleanup keeps
// small. Then it runs ANALYZE.
func seedPlanData(t *testing.T, ctx context.Context, s *store.Store) {
	t.Helper()
	q := s.Q()
	for _, ten := range planTenants {
		slug := strings.ReplaceAll(ten, "_", "-")
		if err := q.CreateTenant(ctx, &store.Tenant{ID: ten, Slug: slug, Name: ten,
			Issuer: "https://" + slug + ".example.com", UIURL: "https://" + slug + ".example.com/ui"}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Pool().Exec(ctx, `INSERT INTO clients (tenant_id, id, name, token_endpoint_auth_method)
			VALUES ($1, $1 || '_cli', 'App', 'none')`, ten); err != nil {
			t.Fatal(err)
		}
	}
	// $1 is the tenant, and $2 is the number of identities. The expression idn is
	// the identity of the row g. The expression email is the email address of that
	// identity. The rows with g % 100 = 0 are expired.
	const idn = `$1 || '_idn_' || (g % $2 + 1)`
	const email = `'user' || (g % $2 + 1) || '@' || $1 || '.example.com'`
	stmts := []string{
		`INSERT INTO identities (tenant_id, id, schema_id) SELECT $1, ` + idn + `, 'default' FROM generate_series(0, $2 - 1) g`,
		`INSERT INTO identifiers (tenant_id, type, value, identity_id, verified)
			SELECT $1, 'email', ` + email + `, ` + idn + `, true FROM generate_series(0, $2 - 1) g`,
		`INSERT INTO credentials (tenant_id, id, identity_id, type)
			SELECT $1, $1 || '_cred_' || g, ` + idn + `, 'password' FROM generate_series(0, $2 - 1) g`,
		`INSERT INTO sessions (tenant_id, id, identity_id, token_hash, acr, authenticated_at, expires_at)
			SELECT $1, $1 || '_ses_' || g, ` + idn + `, sha256(($1 || '_ses_' || g)::bytea), '', now(), now() + interval '1 day'
			FROM generate_series(0, 2 * $2 - 1) g`,
		`INSERT INTO refresh_tokens (tenant_id, id, token_hash, session_id, identity_id, client_id, auth_time, expires_at)
			SELECT $1, $1 || '_rt_' || g, sha256(($1 || '_rt_' || g)::bytea), $1 || '_ses_' || g, ` + idn + `, $1 || '_cli', now(),
				CASE WHEN g % 100 = 0 THEN now() - interval '2 days' ELSE now() + interval '30 days' END
			FROM generate_series(0, 5 * $2 - 1) g`,
		`INSERT INTO auth_requests (tenant_id, id, client_id, subject, expires_at)
			SELECT $1, $1 || '_ar_' || g, $1 || '_cli', ` + idn + `,
				CASE WHEN g % 100 = 0 THEN now() - interval '1 hour' ELSE now() + interval '10 minutes' END
			FROM generate_series(0, 3 * $2 - 1) g`,
		`INSERT INTO flows (tenant_id, id, type, mode, state, client_id, data, expires_at)
			SELECT $1, $1 || '_flow_' || g, 'login', 'browser', 'active', $1 || '_cli',
				CASE g % 3 WHEN 0 THEN jsonb_build_object('identity_id', ` + idn + `)
					WHEN 1 THEN jsonb_build_object('identifier', ` + email + `) ELSE '{}' END,
				CASE WHEN g % 100 = 0 THEN now() - interval '2 days' ELSE now() + interval '1 hour' END
			FROM generate_series(0, 3 * $2 - 1) g`,
		`INSERT INTO risk_signals (tenant_id, kind, key, value, at)
			SELECT $1, k.kind, CASE k.key WHEN 'ip' THEN '198.51.100.' || (g % 250) WHEN 'email' THEN ` + email + `
				ELSE ` + idn + ` END, CASE WHEN k.kind = 'ip_identifier' THEN ` + email + ` ELSE '' END,
				CASE WHEN g % 100 = 0 THEN now() - interval '2 days' ELSE now() - interval '1 hour' END
			FROM generate_series(0, $2 - 1) g,
				(VALUES ('ip_submit', 'ip'), ('ip_identifier', 'ip'), ('identifier_submit', 'email'),
					('code_sent', 'email'), ('code_failure', 'email'), ('totp_failure', 'identity')) k (kind, key)`,
		`INSERT INTO outbox (tenant_id, id, kind, payload, delivered_at)
			SELECT $1, $1 || '_out_' || g, CASE WHEN g % 3 = 2 THEN 'webhook' ELSE 'email' END,
				CASE g % 3 WHEN 2 THEN jsonb_build_object('type', 'oathid.identity.updated')
					ELSE jsonb_build_object('to', ` + email + `, 'identity_id', ` + idn + `,
						'kind', CASE WHEN g % 3 = 0 THEN 'email_changed' ELSE 'code' END) END,
				CASE WHEN g % 100 = 0 THEN now() - interval '8 days' WHEN g % 10 = 1 THEN NULL ELSE now() - interval '1 hour' END
			FROM generate_series(0, 3 * $2 - 1) g`,
		`INSERT INTO audit_events (tenant_id, id, action, actor_type, actor_id, target_type, target_id, details, ip_address)
			SELECT $1, $1 || '_aud_' || g, 'identity.updated',
				CASE WHEN g % 5 = 4 THEN 'api_key' ELSE 'identity' END,
				CASE WHEN g % 5 = 4 THEN 'key_admin' WHEN g % 5 IN (0, 1) THEN ` + idn + ` END,
				CASE WHEN g % 5 = 2 THEN 'session' ELSE 'identity' END,
				CASE WHEN g % 5 = 2 THEN $1 || '_ses_' || g ELSE ` + idn + ` END,
				CASE WHEN g % 5 = 2 THEN jsonb_build_object('identity_id', ` + idn + `) ELSE '{}' END, '192.0.2.1'
			FROM generate_series(0, 5 * $2 - 1) g`,
		`INSERT INTO devices (tenant_id, id, identity_id, secret_hash, expires_at, revoked_at)
			SELECT $1, $1 || '_dev_' || g, ` + idn + `, sha256(($1 || '_dev_' || g)::bytea),
				CASE WHEN g % 100 = 0 THEN now() - interval '2 days' ELSE now() + interval '30 days' END,
				CASE WHEN g % 100 = 1 THEN now() - interval '2 days' END
			FROM generate_series(0, 2 * $2 - 1) g`,
		`INSERT INTO consents (tenant_id, identity_id, client_id, purpose, policy_version)
			SELECT $1, ` + idn + `, $1 || '_cli', 'sign-in', '1' FROM generate_series(0, $2 - 1) g`,
		`INSERT INTO client_assertions (tenant_id, client_id, jti, expires_at)
			SELECT $1, $1 || '_cli', 'jti_' || g,
				CASE WHEN g % 100 = 0 THEN now() - interval '1 hour' ELSE now() + interval '5 minutes' END
			FROM generate_series(0, $2 - 1) g`,
		`INSERT INTO connections (tenant_id, id, type, name) SELECT $1, $1 || '_con', 'saml', 'IdP' WHERE $2::int > 0`,
		`INSERT INTO saml_assertions (tenant_id, connection_id, assertion_id, expires_at)
			SELECT $1, $1 || '_con', 'id-' || g,
				CASE WHEN g % 100 = 0 THEN now() - interval '1 hour' ELSE now() + interval '5 minutes' END
			FROM generate_series(0, $2 - 1) g`,
	}
	for _, ten := range planTenants {
		for _, st := range stmts {
			if _, err := s.Pool().Exec(ctx, st, ten, planIdentities); err != nil {
				t.Fatalf("seed: %v\n%s", err, st)
			}
		}
	}
	if _, err := s.Pool().Exec(ctx, `INSERT INTO idempotency_keys (scope, key, request_hash, status, body, created_at)
		SELECT 'admin:key_admin', 'key_' || g, '\x00', 200, '\x00',
			CASE WHEN g % 100 = 0 THEN now() - interval '2 days' ELSE now() - interval '1 hour' END
		FROM generate_series(0, $1 - 1) g`, 2*planIdentities); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool().Exec(ctx, `ANALYZE`); err != nil {
		t.Fatal(err)
	}
}
