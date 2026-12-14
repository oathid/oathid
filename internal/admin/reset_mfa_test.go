package admin_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/oathid/oathid/internal/admin"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

func TestResetMFA(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	tid := h.tenant("mfa")
	base := "/tenants/" + tid + "/identities"
	var ident map[string]any
	r := h.do("POST", base, h.owner, map[string]any{"traits": map[string]any{"email": "mfa@example.com"}})
	h.expect(r, 201, "")
	r.decode(t, &ident)
	iid := ident["id"].(string)
	for _, c := range []*store.Credential{
		{Type: store.CredentialPasskey, WebAuthnID: []byte("pk-1")},
		{Type: store.CredentialSecurityKey, WebAuthnID: []byte("sk-1")},
		{Type: store.CredentialTOTP},
		{Type: store.CredentialRecoveryCodes},
	} {
		c.TenantID, c.ID, c.IdentityID, c.Data = tid, id.New(id.Credential), iid, json.RawMessage(`{}`)
		if err := h.s.Q().CreateCredential(ctx, c); err != nil {
			t.Fatal(err)
		}
	}

	// An auditor cannot reset MFA.
	au, _ := h.key(admin.RoleAuditor, []string{tid})
	h.expect(h.do("POST", base+"/"+iid+"/reset-mfa", au, nil), 403, "forbidden")

	sa, _ := h.key(admin.RoleSupportAgent, []string{tid})
	h.expect(h.do("POST", base+"/"+iid+"/reset-mfa", sa, nil), 204, "")
	creds, err := h.s.Q().ListCredentials(ctx, tid, iid)
	if err != nil {
		t.Fatal(err)
	}
	if len(creds) != 1 || creds[0].Type != store.CredentialPasskey {
		t.Fatalf("credentials after the reset: %v", creds)
	}
	evs, _, err := h.s.Q().ListAuditEvents(ctx, tid, store.AuditFilter{Action: "identity.mfa_reset", Target: iid}, store.Page{Limit: 10})
	if err != nil || len(evs) != 1 {
		t.Fatalf("audit events: %v %v", evs, err)
	}
	var details struct {
		CredentialIDs []string `json:"credential_ids"`
	}
	if err := json.Unmarshal(evs[0].Details, &details); err != nil || len(details.CredentialIDs) != 3 {
		t.Fatalf("audit details: %s", evs[0].Details)
	}
	h.expect(h.do("POST", base+"/idn_none/reset-mfa", sa, nil), 404, "not_found")
}

func TestDeleteLastSecondFactorRemovesRecoveryCodes(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	tid := h.tenant("mfa2")
	base := "/tenants/" + tid + "/identities"
	var ident map[string]any
	r := h.do("POST", base, h.owner, map[string]any{"traits": map[string]any{"email": "mfa2@example.com"}})
	h.expect(r, 201, "")
	r.decode(t, &ident)
	iid := ident["id"].(string)
	totp := &store.Credential{TenantID: tid, ID: id.New(id.Credential), IdentityID: iid, Type: store.CredentialTOTP, Data: json.RawMessage(`{}`)}
	codes := &store.Credential{TenantID: tid, ID: id.New(id.Credential), IdentityID: iid, Type: store.CredentialRecoveryCodes, Data: json.RawMessage(`{}`)}
	for _, c := range []*store.Credential{totp, codes} {
		if err := h.s.Q().CreateCredential(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	h.expect(h.do("DELETE", base+"/"+iid+"/credentials/"+totp.ID, h.owner, nil), 204, "")
	creds, err := h.s.Q().ListCredentials(ctx, tid, iid)
	if err != nil || len(creds) != 0 {
		t.Fatalf("credentials: %v %v", creds, err)
	}
}

func TestReauthenticationMaxAgeSetting(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("reauth")
	r := h.do("GET", "/tenants/"+tid, h.owner, nil)
	h.expect(r, 200, "")
	if r.m(t)["settings"].(map[string]any)["reauthentication_max_age_seconds"] != float64(900) {
		t.Fatalf("default: %s", r.body)
	}
	for _, v := range []int{0, 59, 86401} {
		h.expect(h.do("PATCH", "/tenants/"+tid, h.owner, map[string]any{
			"settings": map[string]any{"reauthentication_max_age_seconds": v},
		}, "If-Match", `"v1"`), 400, "validation_failed")
	}
	r = h.do("PATCH", "/tenants/"+tid, h.owner, map[string]any{
		"settings": map[string]any{"reauthentication_max_age_seconds": 300},
	}, "If-Match", `"v1"`)
	h.expect(r, 200, "")
	if r.m(t)["settings"].(map[string]any)["reauthentication_max_age_seconds"] != float64(300) {
		t.Fatalf("after the change: %s", r.body)
	}
	tn, err := h.s.Q().GetTenant(context.Background(), tid)
	if err != nil || tn.Settings.ReauthenticationMaxAge().Seconds() != 300 {
		t.Fatalf("stored: %+v %v", tn, err)
	}
}

func TestSettingsFlowDefinition(t *testing.T) {
	h := newHarness(t)
	tid := h.tenant("setfd")
	base := "/tenants/" + tid + "/flow-definitions/settings"
	r := h.do("GET", base, h.owner, nil)
	h.expect(r, 200, "")
	if len(r.m(t)["methods"].([]any)) != 4 {
		t.Fatalf("default: %s", r.body)
	}
	h.expect(h.do("PUT", base, h.owner, map[string]any{"enabled": true, "methods": []string{"email_code"}}, "If-Match", `"v0"`),
		400, "validation_failed")
	r = h.do("PUT", base, h.owner, map[string]any{"enabled": true, "methods": []string{"passkey", "recovery_code"}}, "If-Match", `"v0"`)
	h.expect(r, 200, "")
	h.expect(h.do("PUT", "/tenants/"+tid+"/flow-definitions/sign_in", h.owner,
		map[string]any{"enabled": true, "methods": []string{"totp"}}, "If-Match", `"v0"`), 400, "validation_failed")
}
