package flow

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/store"
)

// outboxEmail is the payload of an email in the outbox, with the recipient.
type outboxEmail struct {
	To      string `json:"to"`
	Subject string `json:"subject"`
	Text    string `json:"text"`
	Code    string `json:"code"`
}

// newestEmail returns the newest email in the outbox.
func (h *harness) newestEmail() outboxEmail {
	h.t.Helper()
	es, err := h.s.Q().ListOutbox(context.Background(), h.ten.ID, store.OutboxEmail, 1)
	if err != nil || len(es) == 0 {
		h.t.Fatalf("no email in the outbox: %v", err)
	}
	var m outboxEmail
	if err := json.Unmarshal(es[0].Payload, &m); err != nil {
		h.t.Fatal(err)
	}
	return m
}

// addWebhook subscribes a webhook to the event types, thus each event of these types
// gets an outbox entry.
func (h *harness) addWebhook(types ...string) {
	h.t.Helper()
	if err := h.s.Q().CreateWebhook(context.Background(), &store.Webhook{
		TenantID: h.ten.ID, ID: "whk_settings", URL: "http://127.0.0.1:1/hook", EventTypes: types, Enabled: true, SecretEnc: []byte("x"),
	}); err != nil {
		h.t.Fatal(err)
	}
}

// eventCount counts the webhook entries in the outbox with the event type and the
// subject.
func (h *harness) eventCount(typ, subject string) int {
	h.t.Helper()
	var n int
	if err := h.s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND kind = 'webhook'
		AND payload->'event'->>'type' = $2 AND payload->'event'->>'subject' = $3`, h.ten.ID, typ, subject).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

// auditEvents lists the audit events with the action and the target, the newest
// first.
func (h *harness) auditEvents(action, target string) []*store.AuditEvent {
	h.t.Helper()
	evs, _, err := h.s.Q().ListAuditEvents(context.Background(), h.ten.ID, store.AuditFilter{Action: action, Target: target}, store.Page{Limit: 100})
	if err != nil {
		h.t.Fatal(err)
	}
	return evs
}

// stepMessageKey returns the key of the first step message, or "".
func stepMessageKey(res result) string {
	st, _ := res.body["step"].(map[string]any)
	msgs, _ := st["messages"].([]any)
	if len(msgs) == 0 {
		return ""
	}
	return msgs[0].(map[string]any)["key"].(string)
}

// expectSettingsMessage makes sure that the response is the settings step with the
// step message key.
func expectSettingsMessage(t *testing.T, res result, status int, key string) []any {
	t.Helper()
	expectStatus(t, res, status, "")
	name, nodes := stepOf(t, res)
	if name != stepSettings || stepMessageKey(res) != key {
		t.Fatalf("want the settings step with %q: %s", key, res.raw)
	}
	return nodes
}

func (h *harness) traitsOf(identityID string) map[string]any {
	h.t.Helper()
	ident, err := h.s.Q().GetIdentity(context.Background(), h.ten.ID, identityID)
	if err != nil {
		h.t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(ident.Traits, &m); err != nil {
		h.t.Fatal(err)
	}
	return m
}

func TestSettingsProfileGroup(t *testing.T) {
	h := newHarness(t)
	h.addWebhook("oathid.identity.updated")
	h.createIdentity("ada@example.com")
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	identityID := identityIDOf(t, b)
	// A change of the traits does not have to have a recent authentication.
	makeStale(t, h, b)
	flowID, res := startSettings(t, b)

	_, nodes := stepOf(t, res)
	name := nodeByName(nodes, "input", "traits.name")
	if name == nil || name["group"] != "profile" || name["input_type"] != "text" || name["required"] != false ||
		name["label"].(map[string]any)["key"] != "field.name" || name["label"].(map[string]any)["text"] != "Name" {
		t.Fatalf("traits.name input: %s", res.raw)
	}
	if nodeByName(nodes, "input", "traits.email") != nil {
		t.Fatal("the profile group has an input for an identifier")
	}
	var save, change map[string]any
	for _, n := range nodes {
		m := n.(map[string]any)
		if m["name"] == "action" && m["value"] == "save_profile" {
			save = m
		}
		if m["name"] == "action" && m["value"] == "change_email" {
			change = m
		}
	}
	if save == nil || save["group"] != "profile" || save["label"].(map[string]any)["key"] != "button.save" {
		t.Fatalf("save button: %s", res.raw)
	}
	email := nodeByName(nodes, "input", "email")
	if email == nil || email["group"] != "email" || email["value"] != "ada@example.com" || email["input_type"] != "email" ||
		email["label"].(map[string]any)["key"] != "field.new_email" || change == nil || change["group"] != "email" {
		t.Fatalf("email group: %s", res.raw)
	}
	// The groups profile and email come before the credentials, and done is last.
	if first := nodes[0].(map[string]any); first["name"] != "traits.name" {
		t.Fatalf("first node: %v", first)
	}
	if last := nodes[len(nodes)-1].(map[string]any); last["value"] != "done" {
		t.Fatalf("last node: %v", last)
	}

	// A value that the schema refuses gets error.traits_invalid, and the traits stay.
	res = b.submit(flowID, "settings", map[string]any{"action": "save_profile", "traits.name": strings.Repeat("x", 201)})
	expectStatus(t, res, http.StatusBadRequest, "")
	_, nodes = stepOf(t, res)
	if nodeMessageKey(nodes, "input", "traits.name") != "error.traits_invalid" {
		t.Fatalf("too long: %s", res.raw)
	}
	res = b.submit(flowID, "settings", map[string]any{"action": "save_profile", "traits.name": 42})
	expectStatus(t, res, http.StatusBadRequest, "")
	if _, nodes = stepOf(t, res); nodeMessageKey(nodes, "input", "traits.name") != "error.traits_invalid" {
		t.Fatalf("not a string: %s", res.raw)
	}
	if _, ok := h.traitsOf(identityID)["name"]; ok || h.eventCount("oathid.identity.updated", identityID) != 0 {
		t.Fatal("a refused value changed the traits")
	}

	// A valid value: the traits change, with the audit event and the event. The
	// value traits.email does not change the identifier.
	res = b.submit(flowID, "settings", map[string]any{"action": "save_profile", "traits.name": "  Ada Lovelace ", "traits.email": "evil@example.com"})
	nodes = expectSettingsMessage(t, res, http.StatusOK, "success.profile_saved")
	if nodeByName(nodes, "input", "traits.name")["value"] != "Ada Lovelace" {
		t.Fatalf("the input does not show the new value: %s", res.raw)
	}
	traits := h.traitsOf(identityID)
	if traits["name"] != "Ada Lovelace" || traits["email"] != "ada@example.com" {
		t.Fatalf("traits: %v", traits)
	}
	evs := h.auditEvents("identity.updated", identityID)
	if len(evs) != 1 || evs[0].ActorType != "identity" || evs[0].ActorID == nil || *evs[0].ActorID != identityID {
		t.Fatalf("audit events: %+v", evs)
	}
	if strings.Contains(string(evs[0].Details), "Ada") {
		t.Fatalf("the audit event contains a trait: %s", evs[0].Details)
	}
	if h.eventCount("oathid.identity.updated", identityID) != 1 {
		t.Fatal("no oathid.identity.updated event")
	}
	if _, err := h.s.Q().FindIdentifier(context.Background(), h.ten.ID, "email", "evil@example.com"); err == nil {
		t.Fatal("save_profile changed the identifier")
	}

	// The same values again: no change and no event.
	expectSettingsMessage(t, b.submit(flowID, "settings", map[string]any{"action": "save_profile", "traits.name": "Ada Lovelace"}),
		http.StatusOK, "success.profile_saved")
	if h.eventCount("oathid.identity.updated", identityID) != 1 {
		t.Fatal("a submit without a change wrote an event")
	}

	// An empty value removes the optional trait.
	expectSettingsMessage(t, b.submit(flowID, "settings", map[string]any{"action": "save_profile", "traits.name": ""}),
		http.StatusOK, "success.profile_saved")
	if _, ok := h.traitsOf(identityID)["name"]; ok {
		t.Fatal("an empty value did not remove the trait")
	}
}

func TestSettingsEmailChange(t *testing.T) {
	h := newHarness(t)
	h.addWebhook("oathid.identity.updated")
	h.createIdentity("ada@example.com")
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	identityID := identityIDOf(t, b)
	makeStale(t, h, b)
	flowID, _ := startSettings(t, b)

	// An address that is not valid gets a message before the step_up step.
	res := b.submit(flowID, "settings", map[string]any{"action": "change_email", "email": "not an address"})
	expectStatus(t, res, http.StatusBadRequest, "")
	name, nodes := stepOf(t, res)
	if name != stepSettings || nodeMessageKey(nodes, "input", "email") != "error.identifier_invalid" {
		t.Fatalf("not valid: %s", res.raw)
	}
	// The current address is not a new address.
	res = b.submit(flowID, "settings", map[string]any{"action": "change_email", "email": "ADA@example.com"})
	expectStatus(t, res, http.StatusBadRequest, "")
	if _, nodes = stepOf(t, res); nodeMessageKey(nodes, "input", "email") != "error.email_taken" {
		t.Fatalf("same address: %s", res.raw)
	}
	expectStatus(t, b.submit(flowID, "settings", map[string]any{"action": "change_email"}), http.StatusBadRequest, "validation_failed")

	// A stale session goes to step_up first.
	res = b.submit(flowID, "settings", map[string]any{"action": "change_email", "email": "ada.lovelace@example.com"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepStepUp {
		t.Fatalf("stale session: %s", res.raw)
	}
	expectStatus(t, b.submit(flowID, "step_up", map[string]any{"method": "email_code"}), http.StatusOK, "")
	stepUpCode := h.lastCode()
	if to := h.newestEmail().To; to != "ada@example.com" {
		t.Fatalf("the step-up code went to %s", to)
	}

	// After the step-up, the code goes to the new address.
	res = b.submit(flowID, "code", map[string]any{"code": stepUpCode})
	expectStatus(t, res, http.StatusOK, "")
	name, nodes = stepOf(t, res)
	sent := nodeByName(nodes, "text", "code_sent")
	if name != stepCode || sent == nil || sent["text"].(map[string]any)["context"].(map[string]any)["address"] != "a...@example.com" {
		t.Fatalf("code step of the new address: %s", res.raw)
	}
	var cancel bool
	for _, n := range nodes {
		if m := n.(map[string]any); m["name"] == "action" && m["value"] == "cancel" {
			cancel = true
		}
	}
	if !cancel {
		t.Fatalf("no cancel button: %s", res.raw)
	}
	mail := h.newestEmail()
	if mail.To != "ada.lovelace@example.com" || len(mail.Code) != 6 {
		t.Fatalf("code email: %+v", mail)
	}
	if h.traitsOf(identityID)["email"] != "ada@example.com" {
		t.Fatal("the address changed before the code")
	}

	// The code of the step-up is not the code of the new address.
	if stepUpCode != mail.Code {
		res = b.submit(flowID, "code", map[string]any{"code": stepUpCode})
		expectStatus(t, res, http.StatusBadRequest, "")
		if _, nodes = stepOf(t, res); nodeMessageKey(nodes, "input", "code") != "error.code_invalid" {
			t.Fatalf("old code: %s", res.raw)
		}
	}
	// A resend in the interval gets error.resend_limit.
	res = b.submit(flowID, "code", map[string]any{"action": "resend"})
	expectStatus(t, res, http.StatusBadRequest, "")
	if stepMessageKey(res) != "error.resend_limit" {
		t.Fatalf("resend: %s", res.raw)
	}

	res = b.submit(flowID, "code", map[string]any{"code": mail.Code})
	nodes = expectSettingsMessage(t, res, http.StatusOK, "success.email_changed")
	if nodeByName(nodes, "input", "email")["value"] != "ada.lovelace@example.com" {
		t.Fatalf("the email input does not show the new address: %s", res.raw)
	}
	ctx := context.Background()
	if h.traitsOf(identityID)["email"] != "ada.lovelace@example.com" {
		t.Fatal("the traits keep the old address")
	}
	idf, err := h.s.Q().FindIdentifier(ctx, h.ten.ID, "email", "ada.lovelace@example.com")
	if err != nil || idf.IdentityID != identityID || !idf.Verified {
		t.Fatalf("new identifier: %+v %v", idf, err)
	}
	if _, err := h.s.Q().FindIdentifier(ctx, h.ten.ID, "email", "ada@example.com"); err == nil {
		t.Fatal("the old identifier stays")
	}
	notice := h.newestEmail()
	if notice.To != "ada@example.com" || notice.Subject != "Your email address changed" || notice.Code != "" ||
		!strings.Contains(notice.Text, "a...@example.com") || strings.Contains(notice.Text, "ada.lovelace") {
		t.Fatalf("notice: %+v", notice)
	}
	if evs := h.auditEvents("identity.updated", identityID); len(evs) != 1 || evs[0].ActorType != "identity" {
		t.Fatalf("audit events: %+v", evs)
	}
	if h.eventCount("oathid.identity.updated", identityID) != 1 {
		t.Fatal("no oathid.identity.updated event")
	}
	ses := b.do("GET", "/v1/session", nil, nil)
	if ids := ses.body["identity"].(map[string]any)["identifiers"].([]any); len(ids) != 1 ||
		ids[0].(map[string]any)["value"] != "ada.lovelace@example.com" || ids[0].(map[string]any)["verified"] != true {
		t.Fatalf("session: %s", ses.raw)
	}

	// The new address signs in to the same identity.
	b2 := h.browser()
	signInEmail(t, h, b2, "ada.lovelace@example.com")
	if identityIDOf(t, b2) != identityID {
		t.Fatal("the new address signs in to a different identity")
	}
}

func TestSettingsEmailChangeTaken(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	bob := h.createIdentity("bob@example.com")
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	identityID := identityIDOf(t, b)
	flowID, _ := startSettings(t, b)

	// The response for a taken address is the same as for a free address: the code
	// goes to the address.
	res := b.submit(flowID, "settings", map[string]any{"action": "change_email", "email": "bob@example.com"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepCode {
		t.Fatalf("taken address: %s", res.raw)
	}
	mail := h.newestEmail()
	if mail.To != "bob@example.com" {
		t.Fatalf("code email: %+v", mail)
	}
	// Only the person who controls the address learns that it is taken.
	res = b.submit(flowID, "code", map[string]any{"code": mail.Code})
	expectStatus(t, res, http.StatusBadRequest, "")
	name, nodes := stepOf(t, res)
	if name != stepSettings || nodeMessageKey(nodes, "input", "email") != "error.email_taken" {
		t.Fatalf("after the code: %s", res.raw)
	}
	if h.traitsOf(identityID)["email"] != "ada@example.com" || h.traitsOf(bob.ID)["email"] != "bob@example.com" {
		t.Fatal("the traits changed")
	}
	idf, err := h.s.Q().FindIdentifier(context.Background(), h.ten.ID, "email", "bob@example.com")
	if err != nil || idf.IdentityID != bob.ID {
		t.Fatalf("identifier of bob: %+v %v", idf, err)
	}

	// Cancel at the code step drops the change.
	expectStatus(t, b.submit(flowID, "settings", map[string]any{"action": "change_email", "email": "ada2@example.com"}), http.StatusOK, "")
	res = b.submit(flowID, "code", map[string]any{"action": "cancel"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepSettings {
		t.Fatalf("cancel: %s", res.raw)
	}
	var pending int
	if err := h.s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM flows WHERE id = $1 AND data->'email_change' ? 'email'`, flowID).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 0 || h.traitsOf(identityID)["email"] != "ada@example.com" {
		t.Fatal("cancel did not drop the change")
	}

	// The flow sends at most maxEmailChangeSends emails to new addresses.
	sent := 2
	for ; sent < maxEmailChangeSends; sent++ {
		expectStatus(t, b.submit(flowID, "settings", map[string]any{"action": "change_email", "email": "ada3@example.com"}), http.StatusOK, "")
		expectStatus(t, b.submit(flowID, "code", map[string]any{"action": "cancel"}), http.StatusOK, "")
	}
	emails := h.emailCount()
	res = b.submit(flowID, "settings", map[string]any{"action": "change_email", "email": "ada4@example.com"})
	expectStatus(t, res, http.StatusBadRequest, "")
	if name, _ := stepOf(t, res); name != stepSettings || stepMessageKey(res) != "error.resend_limit" || h.emailCount() != emails {
		t.Fatalf("email limit: %s", res.raw)
	}
}

// TestSettingsEmailChangeGuessing applies the rules of issue #14 to the code of a
// change of the email address: the code stops after 5 incorrect tries, the incorrect
// codes add a delay for the identity, and 10 incorrect codes from one source block
// the code submits of that source. No lock stops the identity or the address.
func TestSettingsEmailChangeGuessing(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	h.createIdentity("victim@example.com")
	b := h.browser()
	b.ip = "203.0.113.9"
	signInEmail(t, h, b, "ada@example.com")
	identityID := identityIDOf(t, b)
	guess := func() (string, string, result) {
		t.Helper()
		flowID, _ := startSettings(t, b)
		expectStatus(t, b.submit(flowID, "settings", map[string]any{"action": "change_email", "email": "victim@example.com"}), http.StatusOK, "")
		code := h.newestEmail().Code
		wrong := "000000"
		if code == wrong {
			wrong = "111111"
		}
		var res result
		for i := 0; i < maxCodeAttempts; i++ {
			res = b.submit(flowID, "code", map[string]any{"code": wrong})
			if i < maxCodeAttempts-1 {
				expectStatus(t, res, http.StatusBadRequest, "")
			}
		}
		return flowID, code, res
	}
	// The first code stops after 5 incorrect tries: the flow gets the state failed.
	flowID, code, res := guess()
	expectStatus(t, res, http.StatusBadRequest, "")
	if res.body["state"] != "failed" {
		t.Fatalf("flow after 5 incorrect codes: %s", res.raw)
	}
	expectStatus(t, b.submit(flowID, "code", map[string]any{"code": code}), http.StatusConflict, "flow_not_active")
	// The incorrect codes count for the identity that sends them: a delay with the
	// cause code code_guessing.
	delays := 0
	for _, ev := range h.auditEvents("risk.decision", identityID) {
		var det struct{ Action string }
		if err := json.Unmarshal(ev.Details, &det); err != nil {
			t.Fatal(err)
		}
		if det.Action == "delay" && slices.Contains(ev.CauseCodes, "code_guessing") {
			delays++
		}
	}
	if delays == 0 {
		t.Fatal("no delay decision with code_guessing for the identity")
	}
	// The 10th incorrect code from the source blocks the code submits of the source.
	flowID, code, res = guess()
	expectStatus(t, res, http.StatusTooManyRequests, "rate_limited")
	if h.traitsOf(identityID)["email"] != "ada@example.com" {
		t.Fatal("a guess changed the address")
	}
	ident, err := h.s.Q().GetIdentity(context.Background(), h.ten.ID, identityID)
	if err != nil || ident.LockedUntil != nil {
		t.Fatalf("the identity that guessed has a lock: %+v %v", ident, err)
	}
	// The guesses do not lock the address of the other person, and the identity that
	// guessed signs in from a different source.
	signInEmail(t, h, h.browser(), "victim@example.com")
	other := h.browser()
	other.ip = "198.51.100.20"
	signInEmail(t, h, other, "ada@example.com")
}

// TestSettingsEmailChangeCodeWait makes sure that the codes to a new address count
// for that address: after the free codes, a change_email request waits.
func TestSettingsEmailChangeCodeWait(t *testing.T) {
	h := newHarness(t)
	h.withDefaultRisk()
	h.createIdentity("ada@example.com")
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	for i := 0; i < 3; i++ {
		flowID, _ := startSettings(t, b)
		expectStatus(t, b.submit(flowID, "settings", map[string]any{"action": "change_email", "email": "target@example.com"}), http.StatusOK, "")
	}
	emails := h.emailCount()
	flowID, _ := startSettings(t, b)
	res := b.submit(flowID, "settings", map[string]any{"action": "change_email", "email": "target@example.com"})
	expectStatus(t, res, http.StatusBadRequest, "")
	if name, _ := stepOf(t, res); name != stepSettings {
		t.Fatalf("step %s", name)
	}
	if key, mctx := stepMessage(t, res); key != "error.code_wait" || mctx["minutes"] != float64(2) {
		t.Fatalf("message %s %v", key, mctx)
	}
	if h.emailCount() != emails {
		t.Fatal("an email during the wait")
	}
}

// TestSettingsEmailChangeVelocity makes sure that the velocity rules count a change of
// the email address for the new address, also across flows.
func TestSettingsEmailChangeVelocity(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	pol, err := h.s.Q().GetRiskPolicy(ctx, h.ten.ID)
	if err != nil {
		t.Fatal(err)
	}
	pol.Policy.IdentifierVelocity = store.VelocityRule{WindowSeconds: 900, DelayThreshold: 0, BlockThreshold: 3}
	if err := h.s.Q().PutRiskPolicy(ctx, pol, pol.Version); err != nil {
		t.Fatal(err)
	}
	h.createIdentity("ada@example.com")
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	toTarget := func() int {
		var n int
		if err := h.s.Pool().QueryRow(ctx, `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND kind = 'email'
			AND payload->>'to' = 'target@example.com'`, h.ten.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// Each new flow starts a new email limit, but the velocity rule counts the
	// submits for the target address.
	for i := 0; i < 2; i++ {
		flowID, _ := startSettings(t, b)
		expectStatus(t, b.submit(flowID, "settings", map[string]any{"action": "change_email", "email": "Target@example.com"}), http.StatusOK, "")
	}
	flowID, _ := startSettings(t, b)
	expectStatus(t, b.submit(flowID, "settings", map[string]any{"action": "change_email", "email": "target@example.com"}), http.StatusTooManyRequests, "rate_limited")
	if n := toTarget(); n != 2 {
		t.Fatalf("emails to the target: %d", n)
	}
}

// TestSettingsEndToEnd is the acceptance test of issue #18: it changes a trait, adds
// a second passkey and removes it. Each change writes its audit event and its event.
func TestSettingsEndToEnd(t *testing.T) {
	h := newHarness(t)
	h.addWebhook("oathid.identity.updated", "oathid.credential.added", "oathid.credential.removed")
	first := &softAuthenticator{rpID: "localhost", origin: "http://localhost:8000"}
	second := &softAuthenticator{rpID: "localhost", origin: "http://localhost:8000"}

	// Registration with the first passkey.
	b := h.browser()
	res := b.start(map[string]any{"type": "registration", "client_id": "cli_app"})
	regID := res.body["id"].(string)
	expectStatus(t, b.submit(regID, "identifier", map[string]any{"identifier": "grace@example.com", "name": "Grace", "method": "email_code"}), http.StatusOK, "")
	res = b.submit(regID, "code", map[string]any{"code": h.lastCode()})
	_, nodes := stepOf(t, res)
	expectStatus(t, b.submit(regID, "passkey_enroll", map[string]any{"passkey": first.create(t, nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any))}), http.StatusOK, "")
	identityID := identityIDOf(t, b)

	flowID, res := startSettings(t, b)
	_, nodes = stepOf(t, res)
	if nodeByName(nodes, "input", "traits.name")["value"] != "Grace" {
		t.Fatalf("profile: %s", res.raw)
	}

	// Change a trait.
	res = b.submit(flowID, "settings", map[string]any{"action": "save_profile", "traits.name": "Grace Hopper"})
	nodes = expectSettingsMessage(t, res, http.StatusOK, "success.profile_saved")
	if h.traitsOf(identityID)["name"] != "Grace Hopper" {
		t.Fatal("the trait did not change")
	}

	// Add a second passkey.
	res = b.submit(flowID, "settings", map[string]any{"passkey": second.create(t, nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any))})
	nodes = expectSettingsMessage(t, res, http.StatusOK, "success.credential_added")
	creds, err := h.s.Q().ListCredentials(context.Background(), h.ten.ID, identityID)
	if err != nil || len(creds) != 2 {
		t.Fatalf("credentials: %v %v", creds, err)
	}
	secondID := creds[1].ID
	if nodeByName(nodes, "text", "credential."+secondID) == nil {
		t.Fatalf("no node of the second passkey: %s", res.raw)
	}

	// Remove it.
	res = b.submit(flowID, "settings", map[string]any{"remove_credential": secondID})
	nodes = expectSettingsMessage(t, res, http.StatusOK, "success.credential_removed")
	if nodeByName(nodes, "text", "credential."+secondID) != nil || nodeByName(nodes, "text", "credential."+creds[0].ID) == nil {
		t.Fatalf("after the removal: %s", res.raw)
	}
	if creds, _ = h.s.Q().ListCredentials(context.Background(), h.ten.ID, identityID); len(creds) != 1 {
		t.Fatalf("credentials after the removal: %v", creds)
	}

	// Each change wrote its audit event and its event.
	if evs := h.auditEvents("identity.updated", identityID); len(evs) != 1 || *evs[0].ActorID != identityID {
		t.Fatalf("identity.updated: %+v", evs)
	}
	if evs := h.auditEvents("credential.added", secondID); len(evs) != 1 || *evs[0].ActorID != identityID {
		t.Fatalf("credential.added: %+v", evs)
	}
	if evs := h.auditEvents("credential.removed", secondID); len(evs) != 1 || *evs[0].ActorID != identityID {
		t.Fatalf("credential.removed: %+v", evs)
	}
	if n := h.eventCount("oathid.identity.updated", identityID); n != 1 {
		t.Fatalf("oathid.identity.updated: %d events", n)
	}
	for _, typ := range []string{"oathid.credential.added", "oathid.credential.removed"} {
		var n int
		if err := h.s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND kind = 'webhook'
			AND payload->'event'->>'type' = $2 AND payload->'event'->'data'->>'credential_id' = $3`, h.ten.ID, typ, secondID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("%s of the second passkey: %d events", typ, n)
		}
	}
	res = b.submit(flowID, "settings", map[string]any{"action": "done"})
	if res.body["state"] != "completed" {
		t.Fatalf("done: %s", res.raw)
	}
}

// TestSettingsStepMetric makes sure that oathid_flow_steps_total counts the steps of
// the settings flow with the flow type settings and the step names.
func TestSettingsStepMetric(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("metric-settings@example.com")
	b := h.browser()
	signInEmail(t, h, b, "metric-settings@example.com")
	settingsOK := stepCount(t, "settings", "settings", "ok")
	settingsInvalid := stepCount(t, "settings", "settings", "invalid")
	codeOK := stepCount(t, "settings", "code", "ok")
	flowID, _ := startSettings(t, b)
	expectStatus(t, b.submit(flowID, "settings", map[string]any{"action": "save_profile", "traits.name": "M"}), http.StatusOK, "")
	expectStatus(t, b.submit(flowID, "settings", map[string]any{"action": "change_email", "email": "nope"}), http.StatusBadRequest, "")
	expectStatus(t, b.submit(flowID, "settings", map[string]any{"action": "change_email", "email": "metric-new@example.com"}), http.StatusOK, "")
	expectStatus(t, b.submit(flowID, "code", map[string]any{"code": h.newestEmail().Code}), http.StatusOK, "")
	if got := stepCount(t, "settings", "settings", "ok") - settingsOK; got != 2 {
		t.Fatalf("settings ok: %v", got)
	}
	if got := stepCount(t, "settings", "settings", "invalid") - settingsInvalid; got != 1 {
		t.Fatalf("settings invalid: %v", got)
	}
	if got := stepCount(t, "settings", "code", "ok") - codeOK; got != 1 {
		t.Fatalf("code ok: %v", got)
	}
}
