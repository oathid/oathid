package store_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/storetest"
)

// clientPlanTenant is the tenant of seedClientPlanData. It has clientPlanClients
// clients.
const (
	clientPlanTenant  = "ten_clients"
	clientPlanClients = 200
)

// clientPlanUses are the statements of the changes of a client (issue #260), and the
// indexes that their plans must use.
var clientPlanUses = []planUse{
	// RemoveRefreshTokenScopes.
	{sql: `UPDATE refresh_tokens SET scopes =`, indexes: []string{"refresh_tokens_client_idx"}},
	// RevokeRefreshTokensOfClient, and RevokeClientTokens.
	{sql: `UPDATE refresh_tokens SET revoked_at = $3 WHERE tenant_id = $1 AND client_id = $2`,
		indexes: []string{"refresh_tokens_client_idx"}},
	// RemoveCodeScopes.
	{sql: `UPDATE auth_requests SET scopes =`, indexes: []string{"auth_requests_client_idx"}},
	// RevokeClientTokens and DeleteClientCodes.
	{sql: `DELETE FROM auth_requests WHERE tenant_id = $1 AND client_id = $2`, indexes: []string{"auth_requests_client_idx"}},
}

// clientIndexes are the indexes of the changes of a client.
var clientIndexes = []string{"refresh_tokens_client_idx", "auth_requests_client_idx"}

// seedClientPlanData writes one tenant with clientPlanClients clients. Each client
// has refresh tokens (used, revoked and active) and codes (pending and used). Then it
// runs ANALYZE.
func seedClientPlanData(t *testing.T, ctx context.Context, s *store.Store) {
	t.Helper()
	if err := s.Q().CreateTenant(ctx, &store.Tenant{ID: clientPlanTenant, Slug: "clients", Name: "Clients",
		Issuer: "https://clients.example.com", UIURL: "https://clients.example.com/ui"}); err != nil {
		t.Fatal(err)
	}
	const client = `$1 || '_cli_' || (g % $2)`
	for _, st := range []string{
		`INSERT INTO clients (tenant_id, id, name, token_endpoint_auth_method)
			SELECT $1, $1 || '_cli_' || g, 'App', 'none' FROM generate_series(0, $2 - 1) g`,
		`INSERT INTO identities (tenant_id, id, schema_id) SELECT $1, $1 || '_idn', 'default' WHERE $2::int > 0`,
		`INSERT INTO refresh_tokens (tenant_id, id, token_hash, identity_id, client_id, scopes, auth_time, expires_at,
				used_at, revoked_at)
			SELECT $1, $1 || '_rt_' || g, sha256(($1 || '_rt_' || g)::bytea), $1 || '_idn', ` + client + `,
				'{openid,email,offline_access}', now(), now() + interval '30 days',
				CASE WHEN g % 3 = 1 THEN now() END, CASE WHEN g % 3 = 2 THEN now() END
			FROM generate_series(0, 100 * $2 - 1) g`,
		`INSERT INTO auth_requests (tenant_id, id, client_id, redirect_uri, scopes, done, expires_at)
			SELECT $1, $1 || '_ar_' || g, ` + client + `, 'https://app.example.com/cb', '{openid,email}', g % 2 = 0,
				now() + interval '10 minutes'
			FROM generate_series(0, 50 * $2 - 1) g`,
	} {
		if _, err := s.Pool().Exec(ctx, st, clientPlanTenant, clientPlanClients); err != nil {
			t.Fatalf("seed: %v\n%s", err, st)
		}
	}
	if _, err := s.Pool().Exec(ctx, `ANALYZE`); err != nil {
		t.Fatal(err)
	}
}

// explainClientOperations runs the changes of one client in a transaction that it
// rolls back. The changes are the removal of scopes, the revocation of its tokens and
// the removal of the codes of a redirect URI. If before is not empty, it runs before
// first in the transaction. It returns each statement and its plans.
func explainClientOperations(t *testing.T, ctx context.Context, s *store.Store, before string) []explained {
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
	rec := &planRecorder{t: t, tx: tx, op: "client"}
	q := store.NewQ(rec)
	client := clientPlanTenant + "_cli_7"
	if _, err := q.RemoveRefreshTokenScopes(ctx, clientPlanTenant, client, []string{"email"}); err != nil {
		t.Fatal(err)
	}
	if _, err := q.RemoveCodeScopes(ctx, clientPlanTenant, client, []string{"email"}); err != nil {
		t.Fatal(err)
	}
	if _, err := q.DeleteClientCodes(ctx, clientPlanTenant, client, []string{"https://app.example.com/cb"}); err != nil {
		t.Fatal(err)
	}
	if _, err := q.RevokeClientTokens(ctx, clientPlanTenant, client, time.Now()); err != nil {
		t.Fatal(err)
	}
	return rec.plans
}

// TestClientStatementPlans makes sure that each statement of the changes of a client
// uses an index (issue #260), for its arguments and in its generic plan. The tenant
// has many clients. Without the indexes, each statement must give a problem: thus the
// check can find a fault.
func TestClientStatementPlans(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	seedClientPlanData(t, ctx, s)

	plans := explainClientOperations(t, ctx, s, "")
	if problems := checkPlansOf(clientPlanUses, plans); len(problems) > 0 {
		t.Errorf("plans that do not use the indexes:\n%s", strings.Join(problems, "\n"))
	}
	for _, u := range clientPlanUses {
		if !slices.ContainsFunc(plans, func(p explained) bool { return strings.Contains(p.sql, u.sql) }) {
			t.Errorf("no statement of the operations contains %q", u.sql)
		}
	}

	problems := checkPlansOf(clientPlanUses, explainClientOperations(t, ctx, s, "DROP INDEX "+strings.Join(clientIndexes, ", ")))
	for _, u := range clientPlanUses {
		if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, u.sql) }) {
			t.Errorf("without the indexes of the clients, the check finds no problem for %q", u.sql)
		}
	}
}
