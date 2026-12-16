package admin_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/admin"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

// TestExportIdentity makes sure that staff export the data of one identity, with the
// roles of the support task, without secrets, and with the audit event
// identity.exported.
func TestExportIdentity(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	tid := h.tenant("export")
	base := "/tenants/" + tid + "/identities"
	r := h.do("POST", base, h.owner, map[string]any{"traits": map[string]any{"email": "staff-export@example.com", "name": "Ada"}, "verified": true})
	h.expect(r, 201, "")
	iid := r.m(t)["id"].(string)
	// An authenticator app with an encrypted secret, and a session.
	if err := h.s.Q().CreateCredential(ctx, &store.Credential{TenantID: tid, ID: "crd_totp_export", IdentityID: iid, Type: store.CredentialTOTP,
		Data: json.RawMessage(`{"secret_enc": "c2VjcmV0LXNlY3JldC1zZWNyZXQ=", "algorithm": "SHA1"}`)}); err != nil {
		t.Fatal(err)
	}
	ten, err := h.s.Q().GetTenant(ctx, tid)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.s.Tx(ctx, func(q *store.Q) error {
		_, _, err := session.New(h.s).Create(ctx, q, ten, session.CreateParams{IdentityID: iid, AMR: []string{"otp"}, ACR: session.AAL1, IP: "198.51.100.7"})
		return err
	}); err != nil {
		t.Fatal(err)
	}

	support, supportID := h.key(admin.RoleSupportAgent, allTenants)
	tenantAdmin, _ := h.key(admin.RoleTenantAdmin, []string{tid})
	auditor, _ := h.key(admin.RoleAuditor, allTenants)
	path := base + "/" + iid + "/export"
	h.expect(h.do("GET", path, auditor, nil), 403, "forbidden")
	h.expect(h.do("GET", base+"/idn_unknown/export", h.owner, nil), 404, "not_found")
	h.expect(h.do("GET", path, tenantAdmin, nil), 200, "")
	h.expect(h.do("GET", path, h.owner, nil), 200, "")

	r = h.do("GET", path, support, nil)
	h.expect(r, 200, "")
	if r.header.Get("Content-Disposition") != `attachment; filename="oathid-export.json"` {
		t.Fatalf("headers: %v", r.header)
	}
	var doc struct {
		Identity struct {
			ID     string         `json:"id"`
			Traits map[string]any `json:"traits"`
		} `json:"identity"`
		Identifiers []map[string]any `json:"identifiers"`
		Credentials []map[string]any `json:"credentials"`
		Sessions    []map[string]any `json:"sessions"`
		Consents    []any            `json:"consents"`
		AuditEvents []map[string]any `json:"audit_events"`
	}
	r.decode(t, &doc)
	if doc.Identity.ID != iid || doc.Identity.Traits["name"] != "Ada" || len(doc.Identifiers) != 1 ||
		len(doc.Credentials) != 1 || doc.Credentials[0]["type"] != "totp" || len(doc.Sessions) != 1 || doc.Consents == nil {
		t.Fatalf("export: %s", r.body)
	}
	if _, ok := doc.Sessions[0]["token_hash"]; ok {
		t.Fatalf("the session has its token hash: %s", r.body)
	}
	body := string(r.body)
	if strings.Contains(body, "c2VjcmV0") || strings.Contains(body, "secret_enc") {
		t.Fatalf("the export contains the TOTP secret: %s", r.body)
	}
	// The audit events of staff do not give the address of the staff member.
	for _, ev := range doc.AuditEvents {
		if ev["actor"].(map[string]any)["type"] != "identity" && ev["ip_address"] != nil {
			t.Fatalf("an audit event of a different actor has an IP address: %v", ev)
		}
	}

	var evs struct {
		Data []struct {
			Actor struct {
				Type string `json:"type"`
				ID   string `json:"id"`
			} `json:"actor"`
		} `json:"data"`
	}
	h.do("GET", "/tenants/"+tid+"/audit-events?action=identity.exported&target="+iid, h.owner, nil).decode(t, &evs)
	if len(evs.Data) != 3 {
		t.Fatalf("identity.exported events: %+v", evs)
	}
	if evs.Data[0].Actor.Type != "api_key" || evs.Data[0].Actor.ID != supportID {
		t.Fatalf("actor of the last export: %+v", evs.Data[0])
	}
}
