package admin_test

import (
	"context"
	"slices"
	"sort"
	"testing"

	"github.com/oathid/oathid/internal/admin"
	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

// scopedRoles are the roles with a list of tenants (issue #237).
var scopedRoles = []string{admin.RoleTenantAdmin, admin.RoleSupportAgent, admin.RoleAuditor}

// insertOldKey is an INSERT of an API key that does not name the column all_tenants.
const insertOldKey = `INSERT INTO api_keys (id, name, role, tenant_ids, key_hash) VALUES ($1, $2, $3, $4, $5)`

// oldKey writes an API key with insertOldKey and returns the key.
func oldKey(t *testing.T, s *store.Store, role string, tenants []string) string {
	t.Helper()
	raw := "oak_" + id.Secret(32)
	if tenants == nil {
		tenants = []string{}
	}
	if _, err := s.Pool().Exec(context.Background(), insertOldKey, id.New(id.APIKey), role, role, tenants, id.Hash(raw)); err != nil {
		t.Fatal(err)
	}
	return raw
}

// tenantIDs gives the IDs of all pages of GET /tenants for the key, sorted.
func (h *harness) tenantIDs(key string) []string {
	h.t.Helper()
	ids := []string{}
	cursor := ""
	for range 10 {
		path := "/tenants?limit=200"
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		r := h.do("GET", path, key, nil)
		h.expect(r, 200, "")
		var page struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
			NextCursor *string `json:"next_cursor"`
		}
		r.decode(h.t, &page)
		for _, d := range page.Data {
			ids = append(ids, d.ID)
		}
		if page.NextCursor == nil {
			sort.Strings(ids)
			return ids
		}
		cursor = *page.NextCursor
	}
	h.t.Fatal("GET /tenants: more than 10 pages")
	return nil
}

// principalTenants gives the tenant_ids of GET /me for the key.
func (h *harness) principalTenants(key string) []string {
	h.t.Helper()
	r := h.do("GET", "/me", key, nil)
	h.expect(r, 200, "")
	var p struct {
		TenantIDs []string `json:"tenant_ids"`
	}
	r.decode(h.t, &p)
	return p.TenantIDs
}

// noTenant stops the test if the key can use the tenant. The response must be the
// response for a tenant that does not exist.
func (h *harness) noTenant(key, tid string) {
	h.t.Helper()
	for _, path := range []string{"/tenants/" + tid, "/tenants/" + tid + "/audit-events"} {
		r := h.do("GET", path, key, nil)
		h.expect(r, 404, "not_found")
		var p httpx.Problem
		r.decode(h.t, &p)
		if p.Detail != "the tenant does not exist" {
			h.t.Fatalf("GET %s: %s", path, r.body)
		}
	}
}

// keyItem is an API key in the response of GET /api-keys.
type keyItem struct {
	ID        string   `json:"id"`
	TenantIDs []string `json:"tenant_ids"`
}

// sorted gives a sorted copy of ids.
func sorted(ids ...string) []string {
	out := slices.Clone(ids)
	sort.Strings(out)
	return out
}

// TestAPIKeyTenantScope examines the tenants of the API keys of the roles
// tenant_admin, support_agent and auditor (issue #237). An empty list gives no
// tenant. Only the value ["*"] gives all tenants, also a tenant that is newer than
// the key.
func TestAPIKeyTenantScope(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	t1 := h.tenant("acme")
	t2 := h.tenant("globex")
	// The constraint api_keys_tenant_scope refuses a key of these roles with an
	// empty list (TestAPIKeyTenantScopeConstraint in internal/store). Without the
	// constraint, the code must also give such a key no tenant.
	if _, err := h.s.Pool().Exec(ctx, `ALTER TABLE api_keys DROP CONSTRAINT api_keys_tenant_scope`); err != nil {
		t.Fatal(err)
	}

	for _, role := range scopedRoles {
		// A key with an empty list in the store: no tenant.
		empty := oldKey(t, h.s, role, nil)
		if got := h.tenantIDs(empty); len(got) != 0 {
			t.Fatalf("%s without tenants lists %v", role, got)
		}
		h.noTenant(empty, t1)
		if got := h.principalTenants(empty); got == nil || len(got) != 0 {
			t.Fatalf("%s without tenants: GET /me gives %v", role, got)
		}

		// A key with one tenant gets only this tenant.
		one, _ := h.key(role, []string{t1})
		if got := h.tenantIDs(one); !slices.Equal(got, []string{t1}) {
			t.Fatalf("%s of %s lists %v", role, t1, got)
		}
		h.noTenant(one, t2)

		// The value ["*"] gives all tenants, also a tenant that is newer than the key.
		r := h.do("POST", "/api-keys", h.owner, map[string]any{"name": "All " + role, "role": role, "tenant_ids": []string{"*"}})
		h.expect(r, 201, "")
		var created struct {
			ID        string   `json:"id"`
			Key       string   `json:"key"`
			TenantIDs []string `json:"tenant_ids"`
		}
		r.decode(t, &created)
		if !slices.Equal(created.TenantIDs, []string{"*"}) {
			t.Fatalf("%s: the create response gives the tenants %v", role, created.TenantIDs)
		}
		// The owner lists all tenants.
		if got, want := h.tenantIDs(created.Key), h.tenantIDs(h.owner); !slices.Equal(got, want) || !slices.Contains(got, t2) {
			t.Fatalf("%s with all tenants lists %v, want %v", role, got, want)
		}
		newer := h.tenant("newer-" + role[:4])
		if got, want := h.tenantIDs(created.Key), h.tenantIDs(h.owner); !slices.Equal(got, want) || !slices.Contains(got, newer) {
			t.Fatalf("%s with all tenants lists %v after a new tenant, want %v", role, got, want)
		}
		h.expect(h.do("GET", "/tenants/"+newer+"/audit-events", created.Key, nil), 200, "")
		h.expect(h.do("GET", "/tenants/"+newer, created.Key, nil), 200, "")
		if got := h.principalTenants(created.Key); !slices.Equal(got, []string{"*"}) {
			t.Fatalf("%s with all tenants: GET /me gives %v", role, got)
		}

		// GET /api-keys and the audit event give ["*"]. The store keeps the flag and
		// an empty list: "*" is never a tenant ID in the store.
		var list struct {
			Data []keyItem `json:"data"`
		}
		h.do("GET", "/api-keys?limit=200", h.owner, nil).decode(t, &list)
		i := slices.IndexFunc(list.Data, func(k keyItem) bool { return k.ID == created.ID })
		if i < 0 || !slices.Equal(list.Data[i].TenantIDs, []string{"*"}) {
			t.Fatalf("%s: GET /api-keys gives %+v", role, list.Data)
		}
		ev := h.audit("/audit-events?target="+created.ID, h.owner)
		if len(ev.Data) != 1 || ev.Data[0].Action != "api_key.created" ||
			!slices.Equal(anyStrings(ev.Data[0].Details["tenant_ids"]), []string{"*"}) {
			t.Fatalf("%s: audit events %+v", role, ev.Data)
		}
		var stored []string
		var all bool
		if err := h.s.Pool().QueryRow(ctx, `SELECT tenant_ids, all_tenants FROM api_keys WHERE id = $1`, created.ID).
			Scan(&stored, &all); err != nil {
			t.Fatal(err)
		}
		if len(stored) != 0 || !all {
			t.Fatalf("%s: the store has tenant_ids %v and all_tenants %v", role, stored, all)
		}
	}

	// The owner key keeps all tenants with an empty list.
	if got := h.principalTenants(h.owner); got == nil || len(got) != 0 {
		t.Fatalf("owner: GET /me gives %v", got)
	}
	if got := h.tenantIDs(h.owner); len(got) < 2 {
		t.Fatalf("owner lists %v", got)
	}
}

// anyStrings gives the strings of a JSON array.
func anyStrings(v any) []string {
	list, _ := v.([]any)
	out := []string{}
	for _, x := range list {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

// TestCreateAPIKeyTenantList examines the validation of tenant_ids at the creation
// of an API key (issue #237).
func TestCreateAPIKeyTenantList(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("acme")
	count := func() int {
		var page struct {
			Data []any `json:"data"`
		}
		h.do("GET", "/api-keys?limit=200", h.owner, nil).decode(t, &page)
		return len(page.Data)
	}
	refused := func(body map[string]any, code string) {
		t.Helper()
		before := count()
		r := h.do("POST", "/api-keys", h.owner, body)
		h.expect(r, 400, "validation_failed")
		var p httpx.Problem
		r.decode(t, &p)
		if len(p.Errors) != 1 || p.Errors[0].Pointer != "/tenant_ids" || p.Errors[0].Code != code {
			t.Fatalf("%v: errors %+v", body, p.Errors)
		}
		if after := count(); after != before {
			t.Fatalf("%v: the refused request made a key", body)
		}
	}

	for _, role := range scopedRoles {
		// No tenant: the key can do nothing.
		refused(map[string]any{"name": "x", "role": role}, "required")
		refused(map[string]any{"name": "x", "role": role, "tenant_ids": []string{}}, "required")
		// "*" must be the only item.
		refused(map[string]any{"name": "x", "role": role, "tenant_ids": []string{"*", tid}}, "not_permitted")
		refused(map[string]any{"name": "x", "role": role, "tenant_ids": []string{tid, "*"}}, "not_permitted")
		refused(map[string]any{"name": "x", "role": role, "tenant_ids": []string{"*", "*"}}, "not_permitted")
		// ["*"] and a list of tenants are correct.
		for _, tenants := range [][]string{{"*"}, {tid}} {
			r := h.do("POST", "/api-keys", h.owner, map[string]any{"name": "x", "role": role, "tenant_ids": tenants})
			h.expect(r, 201, "")
			if got := anyStrings(r.m(t)["tenant_ids"]); !slices.Equal(got, tenants) {
				t.Fatalf("%s %v: the response gives %v", role, tenants, got)
			}
		}
	}
	// The check of "*" does not need a valid role: one response gives the two errors.
	r := h.do("POST", "/api-keys", h.owner, map[string]any{"name": "x", "role": "auditr", "tenant_ids": []string{"*", tid}})
	h.expect(r, 400, "validation_failed")
	if got := fieldCodes(t, r); !slices.Equal(got, []string{"/role invalid_enum", "/tenant_ids not_permitted"}) {
		t.Fatalf("an unknown role with \"*\" and a tenant: %v", got)
	}
	// The owner key does not change: its list must be empty, also without "*".
	refused(map[string]any{"name": "x", "role": admin.RoleOwner, "tenant_ids": []string{"*"}}, "not_permitted")
	refused(map[string]any{"name": "x", "role": admin.RoleOwner, "tenant_ids": []string{"*", tid}}, "not_permitted")
	r = h.do("POST", "/api-keys", h.owner, map[string]any{"name": "x", "role": admin.RoleOwner})
	h.expect(r, 201, "")
	if got := anyStrings(r.m(t)["tenant_ids"]); len(got) != 0 {
		t.Fatalf("owner: the response gives %v", got)
	}
}

// TestAPIKeyDeletedTenant deletes the only tenant of a tenant_admin key. The key
// keeps the ID of the deleted tenant: its list does not become empty, and it does
// not get all tenants. Tenant IDs are never used again.
func TestAPIKeyDeletedTenant(t *testing.T) {
	h := newHarness(t)
	gone := h.tenant("gone")
	other := h.tenant("other")
	key, kid := h.key(admin.RoleTenantAdmin, []string{gone})
	h.expect(h.do("GET", "/tenants/"+gone, key, nil), 200, "")
	h.expect(h.do("DELETE", "/tenants/"+gone, h.owner, nil), 204, "")

	if got := h.tenantIDs(key); len(got) != 0 {
		t.Fatalf("the key of a deleted tenant lists %v", got)
	}
	h.noTenant(key, gone)
	h.noTenant(key, other)
	k, err := h.s.Q().GetAPIKey(context.Background(), kid)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(k.TenantIDs, []string{gone}) || k.AllTenants {
		t.Fatalf("after the delete of the tenant: tenant_ids %v, all_tenants %v", k.TenantIDs, k.AllTenants)
	}
	if got := h.principalTenants(key); !slices.Equal(got, []string{gone}) {
		t.Fatalf("GET /me gives %v", got)
	}
}
