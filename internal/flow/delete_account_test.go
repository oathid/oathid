package flow

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

// rowsWith returns the public tables that have rows whose text form contains one of
// the values, with the number of rows.
func (h *harness) rowsWith(values ...string) map[string]int {
	h.t.Helper()
	ctx := context.Background()
	rows, err := h.s.Pool().Query(ctx, `SELECT table_name FROM information_schema.tables
		WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY table_name`)
	if err != nil {
		h.t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			h.t.Fatal(err)
		}
		tables = append(tables, n)
	}
	rows.Close()
	if len(tables) < 10 {
		h.t.Fatalf("tables: %v", tables)
	}
	out := map[string]int{}
	for _, tbl := range tables {
		for _, v := range values {
			var n int
			// The table names come from the catalog, not from a request.
			if err := h.s.Pool().QueryRow(ctx, `SELECT count(*) FROM "`+tbl+`" t WHERE t::text LIKE '%' || $1 || '%'`, v).Scan(&n); err != nil {
				h.t.Fatalf("%s: %v", tbl, err)
			}
			if n > 0 {
				out[tbl] += n
			}
		}
	}
	return out
}

// tokensOf adds a refresh token and an authorization request of the identity.
func (h *harness) tokensOf(identityID, sessionID string) {
	h.t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	if err := h.s.Q().CreateRefreshToken(ctx, &store.RefreshToken{
		TenantID: h.ten.ID, ID: id.New(id.Session), TokenHash: id.Hash(id.Secret(32)), SessionID: &sessionID, IdentityID: identityID,
		ClientID: "cli_app", Scopes: []string{"openid"}, AuthTime: now, ACR: "urn:oathid:aal1", ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		h.t.Fatal(err)
	}
	if err := h.s.Q().CreateAuthRequest(ctx, &store.AuthRequest{
		TenantID: h.ten.ID, ID: id.New(id.Flow), ClientID: "cli_app", Subject: &identityID, SessionID: &sessionID,
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		h.t.Fatal(err)
	}
}

func buttonWith(nodes []any, name, value string) map[string]any {
	for _, n := range nodes {
		if m := n.(map[string]any); m["type"] == "button" && m["name"] == name && m["value"] == value {
			return m
		}
	}
	return nil
}

// TestSettingsDeleteAccount is the acceptance test of the deletion of issue #23. No
// row with traits, identifiers or credentials of the identity stays. The audit
// events keep only the identity ID.
func TestSettingsDeleteAccount(t *testing.T) {
	h := newHarness(t)
	h.addWebhook("oathid.identity.deleted")
	auth := &softAuthenticator{rpID: "localhost", origin: "http://localhost:8000"}
	b := h.browser()
	res := b.start(map[string]any{"type": "registration", "client_id": "cli_app"})
	regID := res.body["id"].(string)
	expectStatus(t, b.submit(regID, "identifier", map[string]any{"identifier": "erase.me@example.com", "name": "Zelda Quixote", "method": "email_code"}), http.StatusOK, "")
	res = b.submit(regID, "code", map[string]any{"code": h.lastCode()})
	_, nodes := stepOf(t, res)
	expectStatus(t, b.submit(regID, "passkey_enroll", map[string]any{"passkey": auth.create(t, nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any))}), http.StatusOK, "")
	identityID := identityIDOf(t, b)
	enrollTOTP(t, h, b)
	// A change of the email address: the previous address gets a notice.
	changeID, _ := startSettings(t, b)
	expectStatus(t, b.submit(changeID, "settings", map[string]any{"action": "change_email", "email": "erase.new@example.com"}), http.StatusOK, "")
	expectSettingsMessage(t, b.submit(changeID, "code", map[string]any{"code": h.newestEmail().Code}), http.StatusOK, "success.email_changed")
	if n := h.newestEmail(); n.To != "erase.me@example.com" {
		t.Fatalf("notice: %+v", n)
	}
	// A second session with a refresh token and an authorization request.
	second, tok2 := h.newSession(identityID, "Second browser", "198.51.100.23")
	h.tokensOf(identityID, second.ID)
	h.grantConsent(identityID, "cli_third", false)
	ctx := context.Background()
	creds, err := h.s.Q().ListCredentials(ctx, h.ten.ID, identityID)
	if err != nil || len(creds) < 3 {
		t.Fatalf("credentials: %v %v", creds, err)
	}

	res = b.start(map[string]any{"type": "settings", "client_id": "cli_app", "return_to": "http://localhost:3001/bye"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	_, nodes = stepOf(t, res)
	info := nodeByName(nodes, "text", "delete_info")
	del := buttonWith(nodes, "action", "delete_account")
	if info == nil || info["group"] != "delete" || info["text"].(map[string]any)["key"] != "info.delete_account" ||
		del == nil || del["group"] != "delete" || del["label"].(map[string]any)["key"] != "button.delete_account" {
		t.Fatalf("group delete: %s", res.raw)
	}
	if last := nodes[len(nodes)-1].(map[string]any); last["value"] != "done" {
		t.Fatalf("last node: %v", last)
	}

	// The confirmation step, and cancel.
	res = b.submit(flowID, "settings", map[string]any{"action": "delete_account"})
	expectStatus(t, res, http.StatusOK, "")
	name, nodes := stepOf(t, res)
	confirm := nodeByName(nodes, "input", "confirm")
	if name != stepDeleteAccount || nodeByName(nodes, "text", "delete_warning") == nil || confirm == nil ||
		confirm["input_type"] != "checkbox" || confirm["required"] != true || confirm["label"].(map[string]any)["key"] != "field.confirm_delete" ||
		buttonWith(nodes, "action", "delete") == nil || buttonWith(nodes, "action", "cancel") == nil {
		t.Fatalf("delete_account step: %s", res.raw)
	}
	res = b.submit(flowID, "delete_account", map[string]any{"action": "cancel"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepSettings {
		t.Fatalf("cancel: %s", res.raw)
	}
	expectStatus(t, b.submit(flowID, "settings", map[string]any{"action": "delete_account"}), http.StatusOK, "")

	// Without the confirmation, nothing changes.
	for _, values := range []map[string]any{{"action": "delete"}, {"action": "delete", "confirm": false}, {"action": "delete", "confirm": "yes"}} {
		res = b.submit(flowID, "delete_account", values)
		expectStatus(t, res, http.StatusBadRequest, "")
		if _, nodes := stepOf(t, res); nodeMessageKey(nodes, "input", "confirm") != "error.confirm_required" {
			t.Fatalf("%v: %s", values, res.raw)
		}
	}
	if _, err := h.s.Q().GetIdentity(ctx, h.ten.ID, identityID); err != nil {
		t.Fatalf("the identity is gone without the confirmation: %v", err)
	}

	res = b.submit(flowID, "delete_account", map[string]any{"action": "delete", "confirm": true})
	expectStatus(t, res, http.StatusOK, "")
	result, _ := res.body["result"].(map[string]any)
	if res.body["state"] != "completed" || result["type"] != "signed_out" || result["redirect_to"] != "http://localhost:3001/bye" {
		t.Fatalf("delete: %s", res.raw)
	}
	cleared := false
	for _, c := range res.header.Values("Set-Cookie") {
		if strings.HasPrefix(c, "oathid_session=;") && strings.Contains(c, "Max-Age=0") {
			cleared = true
		}
	}
	if !cleared {
		t.Fatalf("the response does not remove the session cookie: %v", res.header.Values("Set-Cookie"))
	}
	expectStatus(t, b.do("GET", "/v1/session", nil, nil), http.StatusUnauthorized, "unauthenticated")
	expectStatus(t, h.browser().do("GET", "/v1/session", nil, cookieHdr(tok2)), http.StatusUnauthorized, "unauthenticated")
	expectStatus(t, b.start(map[string]any{"type": "settings", "client_id": "cli_app"}), http.StatusUnauthorized, "unauthenticated")

	// No row with the traits, the identifiers or the credentials stays.
	if got := h.rowsWith("erase.me@example.com", "erase.new@example.com", "Zelda Quixote", "Second browser", "198.51.100.23"); len(got) != 0 {
		t.Fatalf("rows with personal data after the deletion: %v", got)
	}
	for _, tbl := range []string{"identities", "identifiers", "credentials", "sessions", "refresh_tokens", "consents"} {
		col := "identity_id"
		if tbl == "identities" {
			col = "id"
		}
		var n int
		if err := h.s.Pool().QueryRow(ctx, `SELECT count(*) FROM `+tbl+` WHERE tenant_id = $1 AND `+col+` = $2`, h.ten.ID, identityID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatalf("%s: %d rows of the identity", tbl, n)
		}
	}
	// A credential ID stays only in the audit events and the webhook events.
	for _, c := range creds {
		for tbl := range h.rowsWith(c.ID) {
			if tbl != "audit_events" && tbl != "outbox" {
				t.Fatalf("the table %s keeps the credential %s", tbl, c.Type)
			}
		}
	}
	// The identity ID stays only in the audit events, the webhook events and the
	// completed flow.
	for tbl := range h.rowsWith(identityID) {
		if tbl != "audit_events" && tbl != "outbox" && tbl != "flows" {
			t.Fatalf("the table %s keeps the identity ID", tbl)
		}
	}
	var webhookOnly bool
	if err := h.s.Pool().QueryRow(ctx, `SELECT bool_and(kind = 'webhook') FROM outbox WHERE tenant_id = $1 AND payload::text LIKE '%' || $2 || '%'`,
		h.ten.ID, identityID).Scan(&webhookOnly); err != nil || !webhookOnly {
		t.Fatalf("outbox entries of the identity that are not webhook events: %v", err)
	}

	// The audit events keep the identity ID and no traits.
	evs, err := h.s.Q().ListIdentityAuditEvents(ctx, h.ten.ID, identityID)
	if err != nil || len(evs) == 0 {
		t.Fatalf("audit events: %v %v", evs, err)
	}
	var deleted *store.AuditEvent
	for _, ev := range evs {
		if ev.Action == "identity.deleted" {
			deleted = ev
		}
	}
	if deleted == nil || deleted.ActorType != "identity" || *deleted.ActorID != identityID || *deleted.TargetID != identityID ||
		string(deleted.Details) != "{}" {
		t.Fatalf("identity.deleted: %+v", deleted)
	}
	// The audit events of the identity keep no IP address.
	for _, ev := range evs {
		if ev.IPAddress != nil {
			t.Fatalf("the audit event %s keeps an IP address", ev.Action)
		}
	}
	if h.eventCount("oathid.identity.deleted", identityID) != 1 {
		t.Fatal("no oathid.identity.deleted event")
	}
}

// TestSettingsDeleteAccountStepUp makes sure that the deletion with a stale session
// goes through the step_up step first.
func TestSettingsDeleteAccountStepUp(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("stale@example.com")
	b := h.browser()
	signInEmail(t, h, b, "stale@example.com")
	identityID := identityIDOf(t, b)
	makeStale(t, h, b)
	flowID, _ := startSettings(t, b)

	res := b.submit(flowID, "settings", map[string]any{"action": "delete_account"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepStepUp {
		t.Fatalf("stale session: %s", res.raw)
	}
	expectStatus(t, b.submit(flowID, "step_up", map[string]any{"method": "email_code"}), http.StatusOK, "")
	res = b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusOK, "")
	// After the authentication, the person confirms.
	if name, _ := stepOf(t, res); name != stepDeleteAccount {
		t.Fatalf("after the step-up: %s", res.raw)
	}
	if _, err := h.s.Q().GetIdentity(context.Background(), h.ten.ID, identityID); err != nil {
		t.Fatalf("the step-up deleted the identity: %v", err)
	}

	// A session that gets stale at the confirmation step goes to step_up again.
	makeStale(t, h, b)
	res = b.submit(flowID, "delete_account", map[string]any{"action": "delete", "confirm": true})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepStepUp {
		t.Fatalf("stale at the confirmation: %s", res.raw)
	}
	if _, err := h.s.Q().GetIdentity(context.Background(), h.ten.ID, identityID); err != nil {
		t.Fatalf("a stale session deleted the identity: %v", err)
	}
	if _, err := h.s.Pool().Exec(context.Background(), `UPDATE flows SET data = jsonb_set(data, '{code_sent_at}',
		to_jsonb(now() - interval '1 minute')) WHERE id = $1`, flowID); err != nil {
		t.Fatal(err)
	}
	expectStatus(t, b.submit(flowID, "step_up", map[string]any{"method": "email_code"}), http.StatusOK, "")
	res = b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	if name, _ := stepOf(t, res); name != stepDeleteAccount {
		t.Fatalf("after the second step-up: %s", res.raw)
	}
	res = b.submit(flowID, "delete_account", map[string]any{"action": "delete", "confirm": "true"})
	expectStatus(t, res, http.StatusOK, "")
	if r, _ := res.body["result"].(map[string]any); r["type"] != "signed_out" || r["redirect_to"] != nil {
		t.Fatalf("delete: %s", res.raw)
	}
	if _, err := h.s.Q().GetIdentity(context.Background(), h.ten.ID, identityID); err == nil {
		t.Fatal("the identity stays")
	}
}

// TestSettingsDeleteAccountKeepsNewOwner makes sure that the deletion keeps the rows
// of a previous address of the identity when a different identity has that address
// now.
func TestSettingsDeleteAccountKeepsNewOwner(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("first@example.com")
	b := h.browser()
	signInEmail(t, h, b, "first@example.com")
	flowID, _ := startSettings(t, b)
	expectStatus(t, b.submit(flowID, "settings", map[string]any{"action": "change_email", "email": "second@example.com"}), http.StatusOK, "")
	expectSettingsMessage(t, b.submit(flowID, "code", map[string]any{"code": h.newestEmail().Code}), http.StatusOK, "success.email_changed")

	// A different person registers the previous address and gets a code.
	owner := h.createIdentity("first@example.com")
	b2 := h.browser()
	res := b2.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	expectStatus(t, b2.submit(res.body["id"].(string), "identifier", map[string]any{"identifier": "first@example.com", "method": "email_code"}), http.StatusOK, "")
	ctx := context.Background()
	count := func(sql string) int {
		var n int
		if err := h.s.Pool().QueryRow(ctx, sql, h.ten.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	signals := `SELECT count(*) FROM risk_signals WHERE tenant_id = $1 AND (key = 'first@example.com' OR value = 'first@example.com')`
	codes := `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND kind = 'email' AND payload->>'to' = 'first@example.com'
		AND payload->>'identity_id' = '` + owner.ID + `'`
	if count(signals) == 0 || count(codes) != 1 {
		t.Fatal("no risk signals or no code email of the new owner")
	}

	flowID, _ = startSettings(t, b)
	expectStatus(t, b.submit(flowID, "settings", map[string]any{"action": "delete_account"}), http.StatusOK, "")
	res = b.submit(flowID, "delete_account", map[string]any{"action": "delete", "confirm": "on"})
	if r, _ := res.body["result"].(map[string]any); r["type"] != "signed_out" {
		t.Fatalf("delete: %s", res.raw)
	}
	if count(signals) == 0 || count(codes) != 1 {
		t.Fatal("the deletion removed rows of the new owner of the previous address")
	}
	if got := h.rowsWith("second@example.com"); len(got) != 0 {
		t.Fatalf("rows with the address of the deleted identity: %v", got)
	}
	if _, err := h.s.Q().FindIdentifier(ctx, h.ten.ID, "email", "first@example.com"); err != nil {
		t.Fatalf("identifier of the new owner: %v", err)
	}
}

func TestConfirmed(t *testing.T) {
	for raw, want := range map[string]bool{`true`: true, `"true"`: true, `"on"`: true, `false`: false, `"yes"`: false, `1`: false, `""`: false, ``: false} {
		if got := confirmed(json.RawMessage(raw)); got != want {
			t.Errorf("confirmed(%s) = %v", raw, got)
		}
	}
}
