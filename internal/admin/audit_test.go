package admin_test

import (
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/admin"
)

type auditRef struct {
	Type string  `json:"type"`
	ID   *string `json:"id"`
}

type auditItem struct {
	ID      string         `json:"id"`
	Action  string         `json:"action"`
	Actor   auditRef       `json:"actor"`
	Target  auditRef       `json:"target"`
	Details map[string]any `json:"details"`
}

type auditPage struct {
	Data       []auditItem `json:"data"`
	NextCursor *string     `json:"next_cursor"`
}

func (h *harness) audit(path, key string) auditPage {
	h.t.Helper()
	r := h.do("GET", path, key, nil)
	h.expect(r, 200, "")
	var p auditPage
	r.decode(h.t, &p)
	return p
}

func actions(p auditPage) []string {
	out := []string{}
	for _, e := range p.Data {
		out = append(out, e.Action)
	}
	return out
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// TestInstallAuditEvents examines GET /admin/v1/audit-events and the tenants of the
// audit events of API keys (issue 12).
func TestInstallAuditEvents(t *testing.T) {
	h := newHarness(t)
	ta := h.tenant("aud-a")
	tb := h.tenant("aud-b")
	tc := h.tenant("aud-c")

	// The owner makes a key for two tenants and an owner key, and then revokes them.
	r := h.do("POST", "/api-keys", h.owner, map[string]any{"name": "Two", "role": "tenant_admin", "tenant_ids": []string{ta, tb}})
	h.expect(r, 201, "")
	two := r.m(t)["id"].(string)
	r = h.do("POST", "/api-keys", h.owner, map[string]any{"name": "Ops", "role": "owner"})
	h.expect(r, 201, "")
	ops := r.m(t)["id"].(string)
	h.expect(h.do("DELETE", "/api-keys/"+two, h.owner, nil), 204, "")
	h.expect(h.do("DELETE", "/api-keys/"+ops, h.owner, nil), 204, "")

	// The list without a tenant has the four events of the keys, the newest first,
	// with the actor, the action and the target. It has no events of a tenant.
	all := h.audit("/audit-events", h.owner)
	want := []string{"api_key.revoked", "api_key.revoked", "api_key.created", "api_key.created"}
	if !slices.Equal(actions(all), want) {
		t.Fatalf("actions %v, want %v", actions(all), want)
	}
	targets := []string{ops, two, ops, two}
	for i, e := range all.Data {
		if e.Actor.Type != "api_key" || str(e.Actor.ID) != h.ownerID {
			t.Fatalf("event %d: actor %+v, want the owner key %s", i, e.Actor, h.ownerID)
		}
		if e.Target.Type != "api_key" || str(e.Target.ID) != targets[i] {
			t.Fatalf("event %d: target %+v, want %s", i, e.Target, targets[i])
		}
	}
	created := all.Data[3]
	if created.Details["role"] != "tenant_admin" || len(created.Details["tenant_ids"].([]any)) != 2 {
		t.Fatalf("details of api_key.created %v", created.Details)
	}

	// Each tenant of the key gets a copy of its events. The copy does not show the
	// other tenant of the key.
	for _, pair := range [][2]string{{ta, tb}, {tb, ta}} {
		r := h.do("GET", "/tenants/"+pair[0]+"/audit-events?target="+two, h.owner, nil)
		h.expect(r, 200, "")
		if strings.Contains(string(r.body), pair[1]) {
			t.Fatalf("the events of %s show the tenant %s: %s", pair[0], pair[1], r.body)
		}
		var p auditPage
		r.decode(t, &p)
		if !slices.Equal(actions(p), []string{"api_key.revoked", "api_key.created"}) {
			t.Fatalf("events of the key in %s: %v", pair[0], actions(p))
		}
		if p.Data[1].Details["role"] != "tenant_admin" || str(p.Data[1].Actor.ID) != h.ownerID {
			t.Fatalf("copy in %s: %+v", pair[0], p.Data[1])
		}
	}
	// A tenant that the key cannot use gets no event of the key. An owner key can use
	// each tenant, thus each tenant shows its events (issue #242).
	if p := h.audit("/tenants/"+tc+"/audit-events?action=api_key.created", h.owner); len(p.Data) != 1 || str(p.Data[0].Target.ID) != ops {
		t.Fatalf("events of the keys in %s: %+v", tc, p.Data)
	}
	if p := h.audit("/tenants/"+ta+"/audit-events?target="+ops, h.owner); !slices.Equal(actions(p), []string{"api_key.revoked", "api_key.created"}) {
		t.Fatalf("events of the owner key in %s: %v", ta, actions(p))
	}

	// An action of an API key on a resource of a tenant has the tenant.
	adminA, adminAID := h.key(admin.RoleTenantAdmin, []string{ta})
	h.expect(h.do("POST", "/tenants/"+ta+"/identities", adminA, map[string]any{"traits": map[string]any{"email": "a@example.com"}}), 201, "")
	p := h.audit("/tenants/"+ta+"/audit-events?action=identity.created", adminA)
	if len(p.Data) != 1 || str(p.Data[0].Actor.ID) != adminAID {
		t.Fatalf("identity.created in %s: %+v", ta, p.Data)
	}
	if p := h.audit("/audit-events?action=identity.created", h.owner); len(p.Data) != 0 {
		t.Fatalf("identity.created without a tenant: %+v", p.Data)
	}

	// The filter tenant_id selects the events of one tenant. For a deleted tenant, the
	// event tenant.deleted stays.
	p = h.audit("/audit-events?tenant_id="+ta, h.owner)
	if got := actions(p); !slices.Contains(got, "tenant.created") || !slices.Contains(got, "api_key.created") ||
		!slices.Contains(got, "identity.created") {
		t.Fatalf("events of %s: %v", ta, got)
	}
	h.expect(h.do("DELETE", "/tenants/"+tb, h.owner, nil), 204, "")
	if p := h.audit("/audit-events?tenant_id="+tb+"&action=tenant.deleted", h.owner); len(p.Data) != 1 {
		t.Fatalf("tenant.deleted of %s: %v", tb, actions(p))
	}
	if p := h.audit("/audit-events?tenant_id=ten_nothere", h.owner); len(p.Data) != 0 {
		t.Fatalf("events of an unknown tenant: %v", actions(p))
	}

	// The filters actor, target, action and time.
	future := url.QueryEscape(time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	past := url.QueryEscape(time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))
	for query, n := range map[string]int{
		"action=api_key.created": 2,
		"target=" + ops:          2,
		"actor=" + h.ownerID:     4,
		"actor=key_nothere":      0,
		"actor=" + h.ownerID + "&target=" + two + "&action=api_key.revoked": 1,
		"since=" + future: 0,
		"since=" + past:   4,
		"until=" + future: 4,
		"until=" + past:   0,
	} {
		if p := h.audit("/audit-events?"+query, h.owner); len(p.Data) != n {
			t.Fatalf("filter %s: %d events, want %d: %v", query, len(p.Data), n, actions(p))
		}
	}
	h.expect(h.do("GET", "/audit-events?since=yesterday", h.owner, nil), 400, "validation_failed")
	h.expect(h.do("GET", "/audit-events?until=yesterday", h.owner, nil), 400, "validation_failed")
	h.expect(h.do("GET", "/audit-events?limit=0", h.owner, nil), 400, "validation_failed")
	h.expect(h.do("GET", "/audit-events?tenant_id="+strings.Repeat("t", 201), h.owner, nil), 400, "validation_failed")

	// Cursor pagination: two pages, the newest events first, no event two times.
	first := h.audit("/audit-events?limit=3", h.owner)
	if len(first.Data) != 3 || first.NextCursor == nil {
		t.Fatalf("page 1: %d events, cursor %v", len(first.Data), first.NextCursor)
	}
	second := h.audit("/audit-events?limit=3&cursor="+url.QueryEscape(*first.NextCursor), h.owner)
	if len(second.Data) != 1 || second.NextCursor != nil {
		t.Fatalf("page 2: %d events, cursor %v", len(second.Data), second.NextCursor)
	}
	var ids []string
	for _, e := range append(first.Data, second.Data...) {
		ids = append(ids, e.ID)
	}
	for i, e := range all.Data {
		if ids[i] != e.ID {
			t.Fatalf("pages %v, want the order of %v", ids, all.Data)
		}
	}

	// Only the owner role can read the events without a tenant, with or without the
	// filter tenant_id. A key with access to all tenants does not have access to
	// this list.
	for _, role := range []string{admin.RoleTenantAdmin, admin.RoleSupportAgent, admin.RoleAuditor} {
		for _, tenants := range [][]string{allTenants, {ta}} {
			key, _ := h.key(role, tenants)
			h.expect(h.do("GET", "/audit-events", key, nil), 403, "forbidden")
			h.expect(h.do("GET", "/audit-events?tenant_id="+ta, key, nil), 403, "forbidden")
		}
	}

	// The revocation of a key writes no event to a deleted tenant of the key.
	td := h.tenant("aud-d")
	r = h.do("POST", "/api-keys", h.owner, map[string]any{"name": "Late", "role": "auditor", "tenant_ids": []string{ta, td}})
	h.expect(r, 201, "")
	late := r.m(t)["id"].(string)
	h.expect(h.do("DELETE", "/tenants/"+td, h.owner, nil), 204, "")
	h.expect(h.do("DELETE", "/api-keys/"+late, h.owner, nil), 204, "")
	if p := h.audit("/audit-events?tenant_id="+td, h.owner); !slices.Equal(actions(p), []string{"tenant.deleted"}) {
		t.Fatalf("events of the deleted tenant %s: %v", td, actions(p))
	}
	if p := h.audit("/tenants/"+ta+"/audit-events?target="+late, h.owner); !slices.Equal(actions(p), []string{"api_key.revoked", "api_key.created"}) {
		t.Fatalf("events of the key in %s: %v", ta, actions(p))
	}

	// A tenant_admin cannot read the events of a different tenant.
	h.expect(h.do("GET", "/tenants/"+ta+"/audit-events", adminA, nil), 200, "")
	h.expect(h.do("GET", "/tenants/"+tc+"/audit-events", adminA, nil), 404, "not_found")
	h.expect(h.do("GET", "/tenants/"+tc+"/audit-events?tenant_id="+tc, adminA, nil), 404, "not_found")
}
