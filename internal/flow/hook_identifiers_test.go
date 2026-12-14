package flow

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/password"
	"github.com/oathid/oathid/internal/store"
)

// hookIdentifiers is a tenant with a before_registration hook and a schema with a
// second email identifier, backup_email. The sign_in flow uses the schema.
type hookIdentifiers struct {
	h     *harness
	reply atomic.Value
}

func newHookIdentifiers(t *testing.T) *hookIdentifiers {
	t.Helper()
	h := newHarness(t)
	ctx := context.Background()
	if err := h.s.Q().CreateSchema(ctx, &store.IdentitySchema{TenantID: h.ten.ID, ID: "sch_more", Name: "More", Schema: json.RawMessage(`{
		"type": "object",
		"properties": {
			"email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email", "verifiable": true}},
			"backup_email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email", "verifiable": true}},
			"name": {"type": "string", "maxLength": 200}
		},
		"required": ["email"],
		"additionalProperties": false
	}`)}); err != nil {
		t.Fatal(err)
	}
	def, err := h.s.Q().GetFlowDefinition(ctx, h.ten.ID, typeSignIn)
	if err != nil {
		t.Fatal(err)
	}
	def.Definition.SchemaID = "sch_more"
	if err := h.s.Q().PutFlowDefinition(ctx, def, def.Version); err != nil {
		t.Fatal(err)
	}
	hi := &hookIdentifiers{h: h}
	hi.reply.Store(`{"action":"allow"}`)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(hi.reply.Load().(string)))
	}))
	t.Cleanup(hook.Close)
	h.ten.Settings.Hooks.BeforeRegistration = &store.HookConfig{URL: hook.URL, TimeoutMS: 2000}
	return hi
}

// attack registers mallory@example.com in the browser b. The hook adds the address
// of the victim as backup_email. attack returns the identity ID of the attacker.
func (hi *hookIdentifiers) attack(t *testing.T, b *browser) string {
	t.Helper()
	hi.reply.Store(`{"action":"allow","traits":{"email":"mallory@example.com","backup_email":"Victim@Example.com"}}`)
	defer hi.reply.Store(`{"action":"allow"}`)
	signInEmail(t, hi.h, b, "mallory@example.com")
	attacker := identityIDOf(t, b)
	idf, err := hi.h.s.Q().FindIdentifier(context.Background(), hi.h.ten.ID, "email", "victim@example.com")
	if err != nil || idf.IdentityID != attacker || idf.Verified {
		t.Fatalf("the hook identifier: %+v %v", idf, err)
	}
	return attacker
}

// setRegistration enables or disables the registration in the sign_in flow.
func (hi *hookIdentifiers) setRegistration(t *testing.T, enabled bool) {
	t.Helper()
	ctx := context.Background()
	def, err := hi.h.s.Q().GetFlowDefinition(ctx, hi.h.ten.ID, typeSignIn)
	if err != nil {
		t.Fatal(err)
	}
	def.Definition.RegistrationEnabled = enabled
	if err := hi.h.s.Q().PutFlowDefinition(ctx, def, def.Version); err != nil {
		t.Fatal(err)
	}
}

// expectNoCodeTo starts a flow of the type, submits the address and makes sure that
// no code goes to the address. A code submit then gets no session.
func (hi *hookIdentifiers) expectNoCodeTo(t *testing.T, flowType, address string) {
	t.Helper()
	b := hi.h.browser()
	before := hi.h.emailCount()
	res := b.start(map[string]any{"type": flowType, "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": address, "method": "email_code"}), http.StatusOK, "")
	if hi.h.emailCount() != before {
		t.Fatalf("%s: a code went to %s (to %s)", flowType, address, hi.h.newestEmail().To)
	}
	expectStatus(t, b.submit(flowID, "code", map[string]any{"code": "000000"}), http.StatusBadRequest, "")
	if res := b.do("GET", "/v1/session", nil, nil); res.status == http.StatusOK {
		t.Fatalf("%s: the code submit gave a session: %s", flowType, res.raw)
	}
}

// The attack: a before_registration hook adds the address of a different person to
// a new identity. The refusal: a code sign-in to that address does not reach the
// identity of the attacker. A save of the profile of the attacker does not change
// this.
func TestHookIdentifierGivesNoSignIn(t *testing.T) {
	hi := newHookIdentifiers(t)
	b := hi.h.browser()
	hi.attack(t, b)
	hi.setRegistration(t, false)
	hi.expectNoCodeTo(t, typeSignIn, "victim@example.com")
	hi.expectNoCodeTo(t, typeVerification, "victim@example.com")
	hi.expectNoCodeTo(t, typeRecovery, "victim@example.com")

	// The attacker saves the profile: the identifier keeps its source.
	flowID, _ := startSettings(t, b)
	expectSettingsMessage(t, b.submit(flowID, "settings", map[string]any{"action": "save_profile", "traits.name": "Mallory"}),
		http.StatusOK, "success.profile_saved")
	hi.expectNoCodeTo(t, typeSignIn, "victim@example.com")
}

// The victim registers with the address: the code proves the address. The identity
// of the attacker loses the identifier and the trait, with an audit event and an
// oathid.identity.updated event. The victim gets a new identity.
func TestHookIdentifierRegistrationTakesAddress(t *testing.T) {
	hi := newHookIdentifiers(t)
	h := hi.h
	h.addWebhook("oathid.identity.updated")
	attacker := hi.attack(t, h.browser())

	v := h.browser()
	res := v.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	flowID := res.body["id"].(string)
	expectStatus(t, v.submit(flowID, "identifier", map[string]any{"identifier": "victim@example.com", "method": "email_code"}), http.StatusOK, "")
	if to := h.newestEmail().To; to != "victim@example.com" {
		t.Fatalf("the code went to %s", to)
	}
	expectStatus(t, v.submit(flowID, "code", map[string]any{"code": h.lastCode()}), http.StatusOK, "")
	victim := identityIDOf(t, v)
	if victim == attacker {
		t.Fatal("the code sign-in of the victim reached the identity of the attacker")
	}
	ctx := context.Background()
	idf, err := h.s.Q().FindIdentifier(ctx, h.ten.ID, "email", "victim@example.com")
	if err != nil || idf.IdentityID != victim || !idf.Verified {
		t.Fatalf("the identifier of the victim: %+v %v", idf, err)
	}
	ident, err := h.s.Q().GetIdentity(ctx, h.ten.ID, attacker)
	if err != nil {
		t.Fatal(err)
	}
	if len(ident.Identifiers) != 1 || ident.Identifiers[0].Value != "mallory@example.com" {
		t.Fatalf("the identifiers of the attacker: %+v", ident.Identifiers)
	}
	if _, ok := h.traitsOf(attacker)["backup_email"]; ok {
		t.Fatalf("the traits of the attacker keep the address: %v", h.traitsOf(attacker))
	}
	evs := h.auditEvents("identifier.removed", attacker)
	if len(evs) != 1 {
		t.Fatalf("audit events: %+v", evs)
	}
	var details map[string]any
	if err := json.Unmarshal(evs[0].Details, &details); err != nil {
		t.Fatal(err)
	}
	if details["identifier_type"] != "email" || details["source"] != "hook" || details["flow_id"] != flowID {
		t.Fatalf("audit details: %s", evs[0].Details)
	}
	if strings.Contains(string(evs[0].Details), "victim") {
		t.Fatalf("the audit event contains the address: %s", evs[0].Details)
	}
	if h.eventCount("oathid.identity.updated", attacker) != 1 {
		t.Fatal("no oathid.identity.updated event for the identity of the attacker")
	}
}

// A person proves the address with the code of an email change: the address moves
// from the identity of the attacker to the identity of the person.
func TestHookIdentifierEmailChangeTakesAddress(t *testing.T) {
	hi := newHookIdentifiers(t)
	h := hi.h
	attacker := hi.attack(t, h.browser())

	h.createIdentity("vic@example.com")
	v := h.browser()
	signInEmail(t, h, v, "vic@example.com")
	victim := identityIDOf(t, v)
	flowID, _ := startSettings(t, v)
	expectStatus(t, v.submit(flowID, "settings", map[string]any{"action": "change_email", "email": "victim@example.com"}), http.StatusOK, "")
	mail := h.newestEmail()
	if mail.To != "victim@example.com" {
		t.Fatalf("code email: %+v", mail)
	}
	expectSettingsMessage(t, v.submit(flowID, "code", map[string]any{"code": mail.Code}), http.StatusOK, "success.email_changed")
	idf, err := h.s.Q().FindIdentifier(context.Background(), h.ten.ID, "email", "victim@example.com")
	if err != nil || idf.IdentityID != victim || !idf.Verified {
		t.Fatalf("the identifier: %+v %v", idf, err)
	}
	if _, ok := h.traitsOf(attacker)["backup_email"]; ok {
		t.Fatal("the traits of the attacker keep the address")
	}
	if len(h.auditEvents("identifier.removed", attacker)) != 1 {
		t.Fatal("no audit event")
	}
}

// An unverified identifier from a different source gives a sign-in, as before: an
// identifier that an operator made (source admin) and an identifier of unknown
// source (a row from before migration 0009). The code makes it verified.
func TestUnverifiedIdentifierOfOtherSourceSignsIn(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	unknown := h.createUnverified("old@example.com")
	admin := h.createUnverified("op@example.com")
	if _, err := h.s.Pool().Exec(ctx, `UPDATE identifiers SET source = 'admin' WHERE tenant_id = $1 AND value = 'op@example.com'`,
		h.ten.ID); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		email string
		ident *store.Identity
	}{{"old@example.com", unknown}, {"op@example.com", admin}} {
		b := h.browser()
		signInEmail(t, h, b, c.email)
		if got := identityIDOf(t, b); got != c.ident.ID {
			t.Fatalf("%s: identity %s, want %s", c.email, got, c.ident.ID)
		}
		idf, err := h.s.Q().FindIdentifier(ctx, h.ten.ID, "email", c.email)
		if err != nil || !idf.Verified {
			t.Fatalf("%s: %+v %v", c.email, idf, err)
		}
	}
}

// A registration that fails after the code does not remove the identifier from the
// other identity: the removal and the new identity are one unit.
func TestHookIdentifierFailedRegistrationKeepsIdentifier(t *testing.T) {
	hi := newHookIdentifiers(t)
	h := hi.h
	attacker := hi.attack(t, h.browser())
	h.createIdentity("taken@example.com")
	for name, reply := range map[string]string{
		"invalid traits":   `{"action":"allow","traits":{"email":"victim@example.com","name":5}}`,
		"taken identifier": `{"action":"allow","traits":{"email":"victim@example.com","backup_email":"taken@example.com"}}`,
	} {
		hi.reply.Store(reply)
		v := h.browser()
		res := v.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
		flowID := res.body["id"].(string)
		expectStatus(t, v.submit(flowID, "identifier", map[string]any{"identifier": "victim@example.com", "method": "email_code"}), http.StatusOK, "")
		res = v.submit(flowID, "code", map[string]any{"code": h.lastCode()})
		expectStatus(t, res, http.StatusBadRequest, "")
		if stepMessageKey(res) != "error.registration_failed" {
			t.Fatalf("%s: %s", name, res.raw)
		}
		idf, err := h.s.Q().FindIdentifier(context.Background(), h.ten.ID, "email", "victim@example.com")
		if err != nil || idf.IdentityID != attacker {
			t.Fatalf("%s: the identifier: %+v %v", name, idf, err)
		}
		if h.traitsOf(attacker)["backup_email"] != "victim@example.com" || len(h.auditEvents("identifier.removed", attacker)) != 0 {
			t.Fatalf("%s: the failed registration changed the other identity", name)
		}
	}
}

// An address from a hook is not the email address of the identity: the settings
// flow, the step-up code and the notice of an email change use the verified address.
func TestHookIdentifierIsNotTheEmailOfTheIdentity(t *testing.T) {
	hi := newHookIdentifiers(t)
	h := hi.h
	// The address from the hook comes first in the order of the identifiers.
	hi.reply.Store(`{"action":"allow","traits":{"email":"zed@example.com","backup_email":"aaa@example.com"}}`)
	b := h.browser()
	signInEmail(t, h, b, "zed@example.com")
	hi.reply.Store(`{"action":"allow"}`)
	makeStale(t, h, b)
	flowID, res := startSettings(t, b)
	if _, nodes := stepOf(t, res); nodeByName(nodes, "input", "email")["value"] != "zed@example.com" {
		t.Fatalf("the settings show a different address: %s", res.raw)
	}
	expectStatus(t, b.submit(flowID, "settings", map[string]any{"action": "change_email", "email": "zed2@example.com"}), http.StatusOK, "")
	expectStatus(t, b.submit(flowID, "step_up", map[string]any{"method": "email_code"}), http.StatusOK, "")
	if to := h.newestEmail().To; to != "zed@example.com" {
		t.Fatalf("the step-up code went to %s", to)
	}
	expectStatus(t, b.submit(flowID, "code", map[string]any{"code": h.lastCode()}), http.StatusOK, "")
	expectSettingsMessage(t, b.submit(flowID, "code", map[string]any{"code": h.newestEmail().Code}), http.StatusOK, "success.email_changed")
	if to := h.newestEmail().To; to != "zed@example.com" {
		t.Fatalf("the notice of the email change went to %s", to)
	}
}

// A code does not complete a sign-in or a verification if the address left the
// identity after the identifier step: the code is not a proof for that identity.
func TestCodeAfterTheAddressLeft(t *testing.T) {
	h := newHarness(t)
	for _, flowType := range []string{typeSignIn, typeVerification} {
		address := flowType + "@example.com"
		h.createUnverified(address)
		b := h.browser()
		res := b.start(map[string]any{"type": flowType, "client_id": "cli_app"})
		expectStatus(t, res, http.StatusCreated, "")
		flowID := res.body["id"].(string)
		expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": address, "method": "email_code"}), http.StatusOK, "")
		code := h.lastCode()
		if _, err := h.s.Pool().Exec(context.Background(), `DELETE FROM identifiers WHERE tenant_id = $1 AND value = $2`,
			h.ten.ID, address); err != nil {
			t.Fatal(err)
		}
		res = b.submit(flowID, "code", map[string]any{"code": code})
		expectStatus(t, res, http.StatusBadRequest, "")
		if res.body["state"] == "completed" {
			t.Fatalf("%s: the flow completed: %s", flowType, res.raw)
		}
		if res := b.do("GET", "/v1/session", nil, nil); res.status == http.StatusOK {
			t.Fatalf("%s: the code gave a session: %s", flowType, res.raw)
		}
	}
}

// A password sign-in to the address from the hook does not reach the identity of
// the attacker, also with the password of the attacker.
func TestHookIdentifierGivesNoPasswordSignIn(t *testing.T) {
	hi := newHookIdentifiers(t)
	h := hi.h
	attacker := hi.attack(t, h.browser())
	hash, err := password.Hash(context.Background(), "the password of the attacker")
	if err != nil {
		t.Fatal(err)
	}
	h.addPasswordHash(attacker, hash)
	h.enablePasswords(false)
	b := h.browser()
	_, res := signInPassword(t, b, "victim@example.com", "the password of the attacker")
	expectStatus(t, res, http.StatusBadRequest, "")
	if res := b.do("GET", "/v1/session", nil, nil); res.status == http.StatusOK {
		t.Fatalf("the password sign-in reached the identity of the attacker: %s", res.raw)
	}
	// The address of the attacker and the password give a session, as before.
	_, res = signInPassword(t, h.browser(), "mallory@example.com", "the password of the attacker")
	expectStatus(t, res, http.StatusOK, "")
}

// The attacker erases the own identity. The address from the hook is not an address
// of that identity: the flows, the risk signals and the emails of the address stay.
func TestHookIdentifierErasureKeepsTheDataOfTheAddress(t *testing.T) {
	hi := newHookIdentifiers(t)
	h := hi.h
	attacker := hi.attack(t, h.browser())

	// The victim starts a registration, and sends an incorrect code one time.
	v := h.browser()
	res := v.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	flowID := res.body["id"].(string)
	expectStatus(t, v.submit(flowID, "identifier", map[string]any{"identifier": "victim@example.com", "method": "email_code"}), http.StatusOK, "")
	code := h.lastCode()
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	expectStatus(t, v.submit(flowID, "code", map[string]any{"code": wrong}), http.StatusBadRequest, "")
	before := h.rowsWith("victim@example.com")
	if before["flows"] == 0 || before["risk_signals"] == 0 || before["outbox"] == 0 {
		t.Fatalf("the test data of the address: %v", before)
	}

	ctx := context.Background()
	if err := h.s.Tx(ctx, func(q *store.Q) error { return identity.Delete(ctx, q, h.ten.ID, attacker) }); err != nil {
		t.Fatal(err)
	}
	after := h.rowsWith("victim@example.com")
	for _, tbl := range []string{"flows", "risk_signals", "outbox"} {
		if after[tbl] != before[tbl] {
			t.Errorf("%s: %d rows before the erasure, %d after", tbl, before[tbl], after[tbl])
		}
	}
	if after["identifiers"] != 0 || after["identities"] != 0 {
		t.Errorf("the identity of the attacker stays: %v", after)
	}
	// The registration of the victim continues.
	expectStatus(t, v.submit(flowID, "code", map[string]any{"code": code}), http.StatusOK, "")
}
