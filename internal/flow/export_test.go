package flow

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/store"
)

// forbiddenKeys are the member names that an export must not have at a level of the
// document: hashes, secrets and key material.
var forbiddenKeys = map[string]bool{
	"token_hash": true, "code_hash": true, "key_hash": true, "secret": true, "secret_enc": true, "hash": true, "hashes": true,
	"password": true, "password_hash": true, "public_key": true, "publicKey": true, "private_key": true, "data": true,
	"secret_hash": true,
}

// findKeys returns the forbidden member names of v at each level.
func findKeys(v any, path string, out *[]string) {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			if forbiddenKeys[k] {
				*out = append(*out, path+"/"+k)
			}
			findKeys(child, path+"/"+k, out)
		}
	case []any:
		for _, child := range x {
			findKeys(child, path+"[]", out)
		}
	}
}

// TestSessionExport is the acceptance test of the export of issue #23. The export
// contains the traits, the identifiers, the credentials without secrets, the
// sessions and the consents. It contains no password hash, TOTP secret or private
// key.
func TestSessionExport(t *testing.T) {
	h := newHarness(t)
	auth := &softAuthenticator{rpID: "localhost", origin: "http://localhost:8000"}
	b := h.browser()
	res := b.start(map[string]any{"type": "registration", "client_id": "cli_app"})
	regID := res.body["id"].(string)
	expectStatus(t, b.submit(regID, "identifier", map[string]any{"identifier": "export@example.com", "name": "Ada Export", "method": "email_code"}), http.StatusOK, "")
	res = b.submit(regID, "code", map[string]any{"code": h.lastCode()})
	_, nodes := stepOf(t, res)
	expectStatus(t, b.submit(regID, "passkey_enroll", map[string]any{"passkey": auth.create(t, nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any))}), http.StatusOK, "")
	identityID := identityIDOf(t, b)
	secret := enrollTOTP(t, h, b)
	other, _ := h.newSession(identityID, "Other browser", "198.51.100.40")
	h.grantConsent(identityID, "cli_third", true)

	res = b.do("GET", "/v1/session/export", nil, nil)
	expectStatus(t, res, http.StatusOK, "")
	if res.header.Get("Content-Disposition") != `attachment; filename="oathid-export.json"` ||
		res.header.Get("Content-Type") != "application/json" || res.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("headers: %v", res.header)
	}
	var doc struct {
		Identity struct {
			ID     string         `json:"id"`
			Traits map[string]any `json:"traits"`
		} `json:"identity"`
		Identifiers []struct {
			Type     string `json:"type"`
			Value    string `json:"value"`
			Verified bool   `json:"verified"`
		} `json:"identifiers"`
		Credentials []struct {
			ID         string   `json:"id"`
			Type       string   `json:"type"`
			Transports []string `json:"transports"`
		} `json:"credentials"`
		Sessions []struct {
			ID     string `json:"id"`
			Device struct {
				UserAgent *string `json:"user_agent"`
				IPAddress *string `json:"ip_address"`
			} `json:"device"`
		} `json:"sessions"`
		Devices []struct {
			ID        string  `json:"id"`
			ExpiresAt string  `json:"expires_at"`
			RevokedAt *string `json:"revoked_at"`
		} `json:"devices"`
		Consents []struct {
			ClientID      string   `json:"client_id"`
			ClientName    string   `json:"client_name"`
			Purpose       string   `json:"purpose"`
			PolicyVersion string   `json:"policy_version"`
			Scopes        []string `json:"scopes"`
			RevokedAt     *string  `json:"revoked_at"`
		} `json:"consents"`
		AuditEvents []struct {
			Action string `json:"action"`
			Actor  struct {
				Type string  `json:"type"`
				ID   *string `json:"id"`
			} `json:"actor"`
			IPAddress *string `json:"ip_address"`
		} `json:"audit_events"`
	}
	if err := json.Unmarshal(res.raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Identity.ID != identityID || doc.Identity.Traits["name"] != "Ada Export" || doc.Identity.Traits["email"] != "export@example.com" {
		t.Fatalf("identity: %s", res.raw)
	}
	if len(doc.Identifiers) != 1 || doc.Identifiers[0].Value != "export@example.com" || !doc.Identifiers[0].Verified {
		t.Fatalf("identifiers: %s", res.raw)
	}
	types := map[string]bool{}
	for _, c := range doc.Credentials {
		types[c.Type] = true
		if c.ID == "" || c.Transports == nil {
			t.Fatalf("credential: %+v", c)
		}
	}
	if !types["passkey"] || !types["totp"] || !types["recovery_codes"] {
		t.Fatalf("credential types: %v", types)
	}
	found := false
	for _, s := range doc.Sessions {
		if s.ID == other.ID {
			found = s.Device.UserAgent != nil && *s.Device.UserAgent == "Other browser" && *s.Device.IPAddress == "198.51.100.40"
		}
	}
	if len(doc.Sessions) != 2 || !found {
		t.Fatalf("sessions: %s", res.raw)
	}
	// The known device of the browser of the registration (issue #142), without the
	// device cookie.
	if len(doc.Devices) != 1 || doc.Devices[0].ID != deviceIDOf(t, b) || doc.Devices[0].ExpiresAt == "" || doc.Devices[0].RevokedAt != nil {
		t.Fatalf("devices: %s", res.raw)
	}
	if strings.Contains(string(res.raw), deviceCookieOf(t, b)) {
		t.Fatal("the export contains the device cookie")
	}
	// The consents, also a revoked consent.
	if len(doc.Consents) != 1 || doc.Consents[0].ClientID != "cli_third" || doc.Consents[0].ClientName != "Third" ||
		doc.Consents[0].Purpose != "oauth_client_access" || doc.Consents[0].PolicyVersion != "1" ||
		len(doc.Consents[0].Scopes) != 2 || doc.Consents[0].RevokedAt == nil {
		t.Fatalf("consents: %s", res.raw)
	}
	actions := map[string]bool{}
	for _, ev := range doc.AuditEvents {
		actions[ev.Action] = true
		self := ev.Actor.Type == "identity" && ev.Actor.ID != nil && *ev.Actor.ID == identityID
		if ev.IPAddress != nil && !self {
			t.Fatalf("an audit event of a different actor has an IP address: %+v", ev)
		}
	}
	if !actions["identity.created"] || !actions["credential.added"] || !actions["session.created"] {
		t.Fatalf("audit events: %v", actions)
	}

	// No secret: no forbidden member, no TOTP secret, no stored key material and no
	// hash of a session token.
	var tree any
	_ = json.Unmarshal(res.raw, &tree)
	var bad []string
	findKeys(tree, "", &bad)
	if len(bad) > 0 {
		t.Fatalf("forbidden members: %v", bad)
	}
	raw := string(res.raw)
	if strings.Contains(raw, secret) {
		t.Fatal("the export contains the TOTP secret")
	}
	creds, err := h.s.Q().ListCredentials(context.Background(), h.ten.ID, identityID)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range creds {
		var stored map[string]any
		_ = json.Unmarshal(c.Data, &stored)
		for k, v := range stored {
			if s, ok := v.(string); ok && len(s) >= 16 && strings.Contains(raw, s) {
				t.Fatalf("the export contains the stored value %q of a %s credential", k, c.Type)
			}
		}
	}
	var hashes []string
	if err := h.s.Pool().QueryRow(context.Background(), `SELECT array_agg(encode(token_hash, 'hex')) FROM sessions WHERE identity_id = $1`, identityID).Scan(&hashes); err != nil {
		t.Fatal(err)
	}
	for _, x := range hashes {
		if strings.Contains(raw, x) {
			t.Fatal("the export contains the hash of a session token")
		}
	}

	// The export writes the audit event identity.exported with the identity as the
	// actor.
	if evs := h.auditEvents("identity.exported", identityID); len(evs) != 1 || evs[0].ActorType != "identity" || *evs[0].ActorID != identityID {
		t.Fatalf("identity.exported: %+v", evs)
	}
}

// grantConsent stores a consent of the identity for the client with the scopes
// openid and email. If revoked is true, OathID then revokes it.
func (h *harness) grantConsent(identityID, clientID string, revoked bool) {
	h.t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	if err := h.s.Q().GrantConsent(ctx, &store.Consent{
		TenantID: h.ten.ID, IdentityID: identityID, ClientID: clientID, Purpose: "oauth_client_access", PolicyVersion: "1",
		Scopes: []string{"openid", "email"}, GrantedAt: now,
	}); err != nil {
		h.t.Fatal(err)
	}
	if revoked {
		if _, err := h.s.Q().RevokeConsent(ctx, h.ten.ID, identityID, clientID, now); err != nil {
			h.t.Fatal(err)
		}
	}
}

// TestSessionExportNeedsRecentSignIn makes sure that a stale session gets 403
// reauthentication_required with max_age, and no data.
func TestSessionExportNeedsRecentSignIn(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("stale-export@example.com")
	b := h.browser()
	expectStatus(t, b.do("GET", "/v1/session/export", nil, nil), http.StatusUnauthorized, "unauthenticated")
	signInEmail(t, h, b, "stale-export@example.com")
	identityID := identityIDOf(t, b)
	makeStale(t, h, b)
	res := b.do("GET", "/v1/session/export", nil, nil)
	expectStatus(t, res, http.StatusForbidden, "reauthentication_required")
	if res.body["max_age"] != float64(900) || strings.Contains(string(res.raw), "stale-export@example.com") {
		t.Fatalf("problem: %s", res.raw)
	}
	if evs := h.auditEvents("identity.exported", identityID); len(evs) != 0 {
		t.Fatal("a refused export wrote an audit event")
	}

	// max_age is the value of the tenant.
	h2 := h.withTenant(func(ten *store.Tenant) { ten.Settings.ReauthenticationMaxAgeSeconds = 7200 })
	b2 := &browser{h: h2, c: b.c}
	if res := b2.do("GET", "/v1/session/export", nil, nil); res.status != http.StatusOK {
		t.Fatalf("a session of one hour with a maximum age of two hours: %s", res.raw)
	}
	h3 := h.withTenant(func(ten *store.Tenant) { ten.Settings.ReauthenticationMaxAgeSeconds = 120 })
	b3 := &browser{h: h3, c: b.c}
	res = b3.do("GET", "/v1/session/export", nil, nil)
	expectStatus(t, res, http.StatusForbidden, "reauthentication_required")
	if res.body["max_age"] != float64(120) {
		t.Fatalf("max_age of the tenant: %s", res.raw)
	}
}
