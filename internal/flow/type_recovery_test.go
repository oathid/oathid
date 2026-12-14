package flow

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

// The subjects of the emails of the recovery flow in English.
const (
	subjectRecoveryCode = "Recover your OathID account"
	subjectRecovered    = "Your OathID account was recovered"
)

func TestRecoveryFlowRegistry(t *testing.T) {
	// The recovery flow replaces three shared steps. The other flow types keep them.
	for _, name := range []string{stepIdentifier, stepRecoveryCode, stepPasskeyEnroll} {
		def, ok := lookupStep(typeRecovery, name)
		if !ok || def.handle == nil || def.build == nil {
			t.Fatalf("step %q of the recovery flow", name)
		}
	}
	s := &step{}
	def, _ := lookupStep(typeRecovery, stepIdentifier)
	def.build(&store.Flow{Type: typeRecovery}, &flowData{Def: store.DefaultFlowDefinition(typeRecovery)}, s)
	if len(s.Nodes) != 3 || s.Nodes[2].Value != methodRecoveryCode {
		t.Fatalf("recovery identifier nodes: %+v", s.Nodes)
	}
	s = &step{}
	def, _ = lookupStep(typeSignIn, stepIdentifier)
	def.build(&store.Flow{Type: typeSignIn}, &flowData{Def: store.DefaultFlowDefinition(typeRecovery)}, s)
	for _, n := range s.Nodes {
		if n.Value == methodRecoveryCode {
			t.Fatal("the sign_in flow has the recovery identifier step")
		}
	}
	if _, ok := lookupStep(typeSignIn, "nope"); ok {
		t.Fatal("lookupStep found an unknown step")
	}
	expectPanic(t, "step without a handler", func() {
		registerFlowKind("test_kind", flowKind{steps: map[string]stepDef{stepCode: {build: buildCode}}})
	})
	if _, found := flowKinds["test_kind"]; found {
		t.Fatal("a flow type with a step without a handler is registered")
	}
}

// createUnverified makes an identity with an email address that is not verified.
func (h *harness) createUnverified(email string) *store.Identity {
	h.t.Helper()
	ctx := context.Background()
	var ident *store.Identity
	err := h.s.Tx(ctx, func(q *store.Q) error {
		var err error
		ident, err = identity.Create(ctx, q, h.ten.ID, identity.CreateParams{Traits: json.RawMessage(`{"email":"` + email + `"}`)})
		return err
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return ident
}

// startRecovery starts a recovery flow with the extra values of the start request.
func startRecovery(t *testing.T, b *browser, extra map[string]any) (string, result) {
	t.Helper()
	req := map[string]any{"type": "recovery", "client_id": "cli_app"}
	for k, v := range extra {
		req[k] = v
	}
	res := b.start(req)
	expectStatus(t, res, http.StatusCreated, "")
	if name, _ := stepOf(t, res); name != stepIdentifier {
		t.Fatalf("first step: %s", res.raw)
	}
	return res.body["id"].(string), res
}

// buttonKey returns the label key of the button with the name and the value, or "".
func buttonKey(nodes []any, name, value string) string {
	for _, n := range nodes {
		m := n.(map[string]any)
		if m["type"] == "button" && m["name"] == name && m["value"] == value {
			return m["label"].(map[string]any)["key"].(string)
		}
	}
	return ""
}

// expectPasskeyEnroll makes sure that the response is the passkey_enroll step of the
// recovery flow, and returns the creation options.
func expectPasskeyEnroll(t *testing.T, res result) map[string]any {
	t.Helper()
	expectStatus(t, res, http.StatusOK, "")
	name, nodes := stepOf(t, res)
	offer := nodeByName(nodes, "text", "passkey_offer")
	pk := nodeByName(nodes, "passkey", "passkey")
	if name != stepPasskeyEnroll || offer == nil || pk == nil || pk["ceremony"] != "create" || buttonKey(nodes, "action", "skip") != "button.skip" {
		t.Fatalf("passkey_enroll: %s", res.raw)
	}
	txt := offer["text"].(map[string]any)
	if txt["key"] != "info.recovery_passkey_offer" || txt["text"] != "Your account is recovered. Add a passkey to sign in next time." {
		t.Fatalf("passkey_offer: %v", txt)
	}
	if !strings.Contains(res.header.Get("Set-Cookie"), "oathid_session=") {
		t.Fatalf("no session cookie: %q", res.header.Get("Set-Cookie"))
	}
	return pk["options"].(map[string]any)
}

// expectNotice makes sure that the newest email is the notice of the recovery to
// the address.
func expectNotice(t *testing.T, h *harness, to, subject string) {
	t.Helper()
	m := h.newestEmail()
	if m.To != to || m.Subject != subject || m.Code != "" || !strings.HasPrefix(m.Text, subject+".") {
		t.Fatalf("notice: %+v", m)
	}
}

// recoveryEvents counts the oathid.flow.completed events of the recovery flow for the
// identity.
func (h *harness) recoveryEvents(identityID string) int {
	h.t.Helper()
	var n int
	if err := h.s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND kind = 'webhook'
		AND payload->'event'->>'type' = 'oathid.flow.completed' AND payload->'event'->>'subject' = $2
		AND payload->'event'->'data'->>'flow_type' = 'recovery'`, h.ten.ID, identityID).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

// TestRecoveryFlowEmailCodeAndPasskey is the acceptance test "a person without a
// credential recovers with an email code, adds a passkey and signs in with it".
func TestRecoveryFlowEmailCodeAndPasskey(t *testing.T) {
	h := newHarness(t)
	h.addWebhook("oathid.flow.completed")
	ident := h.createIdentity("ada@example.com")
	b := h.browser()
	flowID, res := startRecovery(t, b, map[string]any{"return_to": "http://localhost:3001/home"})
	_, nodes := stepOf(t, res)
	in := nodeByName(nodes, "input", "identifier")
	if in == nil || in["input_type"] != "email" || in["attributes"].(map[string]any)["autocomplete"] != "email" ||
		in["label"].(map[string]any)["key"] != "field.identifier" {
		t.Fatalf("identifier node: %s", res.raw)
	}
	if buttonKey(nodes, "method", "email_code") != "button.email_code" || buttonKey(nodes, "method", "recovery_code") != "button.use_recovery_code" ||
		nodeByName(nodes, "passkey", "passkey") != nil || len(nodes) != 3 {
		t.Fatalf("identifier nodes: %s", res.raw)
	}

	res = b.submit(flowID, "identifier", map[string]any{"identifier": " Ada@Example.com ", "method": "email_code"})
	expectStatus(t, res, http.StatusOK, "")
	if name, nodes := stepOf(t, res); name != stepCode || nodeByName(nodes, "text", "code_sent") == nil {
		t.Fatalf("code step: %s", res.raw)
	}
	m := h.newestEmail()
	if m.To != "ada@example.com" || m.Subject != subjectRecoveryCode || !strings.HasPrefix(m.Text, "Your code is "+m.Code+".") {
		t.Fatalf("code email: %+v", m)
	}
	res = b.submit(flowID, "code", map[string]any{"code": m.Code})
	copts := expectPasskeyEnroll(t, res)
	expectNotice(t, h, "ada@example.com", subjectRecovered)

	// The session has the email code only.
	amr, acr := amrSet(t, b)
	if len(amr) != 1 || !amr["otp"] || acr != session.AAL1 {
		t.Fatalf("amr %v acr %s", amr, acr)
	}
	evs := h.auditEvents("identity.recovered", ident.ID)
	if len(evs) != 1 || strings.Contains(string(evs[0].Details), "example.com") {
		t.Fatalf("audit: %v", evs)
	}

	key := &softAuthenticator{rpID: "localhost", origin: "http://localhost:8000"}
	res = b.submit(flowID, "passkey_enroll", map[string]any{"passkey": key.create(t, copts)})
	expectStatus(t, res, http.StatusOK, "")
	r, _ := res.body["result"].(map[string]any)
	if res.body["state"] != "completed" || r["type"] != "session" || r["redirect_to"] != "http://localhost:3001/home" {
		t.Fatalf("result: %s", res.raw)
	}
	if string(key.userHandle) != ident.ID {
		t.Fatalf("user handle %q, identity %q", key.userHandle, ident.ID)
	}
	if n := h.recoveryEvents(ident.ID); n != 1 {
		t.Fatalf("%d oathid.flow.completed events of the recovery", n)
	}

	// The person signs in with the new passkey.
	b2 := h.browser()
	res = b2.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	_, nodes = stepOf(t, res)
	gopts := nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any)
	res = b2.submit(res.body["id"].(string), "identifier", map[string]any{"passkey": key.get(t, gopts)})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" || identityIDOf(t, b2) != ident.ID {
		t.Fatalf("sign-in with the passkey: %s", res.raw)
	}
	amr, acr = amrSet(t, b2)
	if !amr["hwk"] || acr != session.AAL2 {
		t.Fatalf("passkey session: amr %v acr %s", amr, acr)
	}
}

// codeStepShape returns the status, the step and the nodes of a response without the
// values that depend on the address.
func codeStepShape(t *testing.T, res result) string {
	t.Helper()
	name, nodes := stepOf(t, res)
	out := strconv.Itoa(res.status) + " " + name
	for _, n := range nodes {
		m := n.(map[string]any)
		out += " " + m["type"].(string) + ":" + m["name"].(string)
		if v, ok := m["value"].(string); ok {
			out += "=" + v
		}
	}
	return out
}

// TestRecoveryFlowEmailCodeOnlyToVerifiedAddress makes sure that the code goes only
// to a verified address of an active identity. The responses for a known, an
// unknown, an unverified and a disabled address are the same.
func TestRecoveryFlowEmailCodeOnlyToVerifiedAddress(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("known@example.com")
	unverified := h.createUnverified("unverified@example.com")
	disabled := h.createIdentity("disabled@example.com")
	if _, err := h.s.Pool().Exec(context.Background(), `UPDATE identities SET state = 'disabled' WHERE id = $1`, disabled.ID); err != nil {
		t.Fatal(err)
	}
	try := func(email string) (string, int, *browser, string) {
		t.Helper()
		b := h.browser()
		flowID, _ := startRecovery(t, b, nil)
		before := h.emailCount()
		res := b.submit(flowID, "identifier", map[string]any{"identifier": email, "method": "email_code"})
		return codeStepShape(t, res), h.emailCount() - before, b, flowID
	}
	want, sent, _, _ := try("known@example.com")
	if sent != 1 || h.newestEmail().To != "known@example.com" {
		t.Fatalf("known address: %d emails", sent)
	}
	for _, email := range []string{"nobody@example.com", "unverified@example.com", "disabled@example.com"} {
		got, sent, b, flowID := try(email)
		if got != want || sent != 0 {
			t.Fatalf("%s: %q and %d emails, want %q and 0 emails", email, got, sent, want)
		}
		// No code is correct, and an unknown address does not register.
		res := b.submit(flowID, "code", map[string]any{"code": "123456"})
		expectStatus(t, res, http.StatusBadRequest, "")
		if _, nodes := stepOf(t, res); nodeMessageKey(nodes, "input", "code") != "error.code_invalid" {
			t.Fatalf("%s: %s", email, res.raw)
		}
	}
	if _, err := h.s.Q().FindIdentifier(context.Background(), h.ten.ID, "email", "nobody@example.com"); err == nil {
		t.Fatal("the unknown address registered")
	}
	got, err := h.s.Q().GetIdentity(context.Background(), h.ten.ID, unverified.ID)
	if err != nil || got.Identifiers[0].Verified {
		t.Fatalf("unverified identity: %+v %v", got, err)
	}
}

// TestRecoveryFlowWithRecoveryCode is the acceptance test "a person recovers with a
// recovery code". The code works one time. A recovery code alone is sufficient: it
// is the backup of the second factor, thus no second_factor step follows.
func TestRecoveryFlowWithRecoveryCode(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	identityID := identityIDOf(t, b)
	_, codes := enrollTOTPCodes(t, h, b)

	toCodeStep := func(bb *browser, flowID string) {
		t.Helper()
		res := bb.submit(flowID, "identifier", map[string]any{"identifier": "ada@example.com", "method": "recovery_code"})
		expectStatus(t, res, http.StatusOK, "")
		name, nodes := stepOf(t, res)
		in := nodeByName(nodes, "input", "recovery_code")
		if name != stepRecoveryCode || in == nil || in["label"].(map[string]any)["key"] != "field.recovery_code" ||
			buttonKey(nodes, "action", "submit") != "button.continue" || buttonKey(nodes, "action", "back") != "button.use_other_method" {
			t.Fatalf("recovery_code step: %s", res.raw)
		}
	}

	b2 := h.browser()
	flowID, _ := startRecovery(t, b2, nil)
	toCodeStep(b2, flowID)
	// Back returns to the identifier step.
	res := b2.submit(flowID, "recovery_code", map[string]any{"action": "back"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepIdentifier {
		t.Fatalf("back: %s", res.raw)
	}
	toCodeStep(b2, flowID)
	res = b2.submit(flowID, "recovery_code", map[string]any{"action": "submit", "recovery_code": codes[0]})
	expectPasskeyEnroll(t, res)
	expectNotice(t, h, "ada@example.com", subjectRecovered)
	amr, acr := amrSet(t, b2)
	if len(amr) != 1 || !amr["otp"] || acr != session.AAL1 {
		t.Fatalf("amr %v acr %s", amr, acr)
	}
	res = b2.submit(flowID, "passkey_enroll", map[string]any{"action": "skip"})
	expectStatus(t, res, http.StatusOK, "")
	r, _ := res.body["result"].(map[string]any)
	if res.body["state"] != "completed" || r["type"] != "session" || r["redirect_to"] != nil || identityIDOf(t, b2) != identityID {
		t.Fatalf("result: %s", res.raw)
	}

	// The code does not work a second time.
	b3 := h.browser()
	flowID, _ = startRecovery(t, b3, nil)
	toCodeStep(b3, flowID)
	res = b3.submit(flowID, "recovery_code", map[string]any{"recovery_code": codes[0]})
	expectStatus(t, res, http.StatusBadRequest, "")
	if _, nodes := stepOf(t, res); nodeMessageKey(nodes, "input", "recovery_code") != "error.code_invalid" || res.body["state"] != "active" {
		t.Fatalf("second use: %s", res.raw)
	}

	// Native mode gives an authorization code.
	b4 := h.browser()
	flowID, _ = startRecovery(t, b4, map[string]any{"mode": "native", "code_challenge": strings.Repeat("r", 43), "state": "st"})
	toCodeStep(b4, flowID)
	res = b4.submit(flowID, "recovery_code", map[string]any{"recovery_code": codes[1]})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepPasskeyEnroll || strings.Contains(res.header.Get("Set-Cookie"), "oathid_session") {
		t.Fatalf("native: %s %v", res.raw, res.header)
	}
	res = b4.submit(flowID, "passkey_enroll", map[string]any{"action": "skip"})
	expectStatus(t, res, http.StatusOK, "")
	r, _ = res.body["result"].(map[string]any)
	if r["type"] != "authorization_code" || !strings.HasPrefix(r["code"].(string), "code_for_ses_") || r["state"] != "st" {
		t.Fatalf("native result: %s", res.raw)
	}
	if h.issuer.last.CodeChallenge != strings.Repeat("r", 43) {
		t.Fatalf("native auth: %+v", h.issuer.last)
	}
	// A third-party client cannot start a native recovery flow.
	expectStatus(t, b4.start(map[string]any{"type": "recovery", "mode": "native", "client_id": "cli_third",
		"code_challenge": strings.Repeat("r", 43)}), http.StatusForbidden, "first_party_required")
	expectStatus(t, b4.start(map[string]any{"type": "recovery", "mode": "native", "client_id": "cli_app"}), http.StatusBadRequest, "pkce_required")
}

// TestRecoveryFlowEmailCodeAndSecondFactor makes sure that after the email code, a
// person with a second factor must use it or a recovery code.
func TestRecoveryFlowEmailCodeAndSecondFactor(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	secret := enrollTOTP(t, h, b)

	b2 := h.browser()
	flowID, _ := startRecovery(t, b2, nil)
	expectStatus(t, b2.submit(flowID, "identifier", map[string]any{"identifier": "ada@example.com", "method": "email_code"}), http.StatusOK, "")
	res := b2.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusOK, "")
	name, nodes := stepOf(t, res)
	if name != stepSecondFactor || nodeByName(nodes, "input", "totp_code") == nil || buttonKey(nodes, "method", "recovery_code") == "" ||
		buttonKey(nodes, "method", "email_code") != "" {
		t.Fatalf("second_factor: %s", res.raw)
	}
	if b2.do("GET", "/v1/session", nil, nil).status != http.StatusUnauthorized {
		t.Fatal("a session exists before the second factor")
	}
	if h.newestEmail().Subject == subjectRecovered {
		t.Fatal("the notice was sent before the second factor")
	}
	// The recovery code of the second factor returns to second_factor.
	expectStatus(t, b2.submit(flowID, "second_factor", map[string]any{"method": "recovery_code"}), http.StatusOK, "")
	res = b2.submit(flowID, "recovery_code", map[string]any{"action": "back"})
	if name, _ := stepOf(t, res); name != stepSecondFactor {
		t.Fatalf("back: %s", res.raw)
	}
	res = b2.submit(flowID, "second_factor", map[string]any{"method": "totp", "totp_code": totpCode(t, secret, time.Now().Add(totpPeriod*time.Second))})
	expectPasskeyEnroll(t, res)
	expectNotice(t, h, "ada@example.com", subjectRecovered)
	amr, acr := amrSet(t, b2)
	if !amr["otp"] || !amr["mfa"] || acr != session.AAL2 {
		t.Fatalf("amr %v acr %s", amr, acr)
	}
}

// TestRecoveryFlowNoPasskeyOffer makes sure that the flow completes without the
// passkey_enroll step if the sign_in flow has no passkey method. A new passkey
// cannot sign in in that case.
func TestRecoveryFlowNoPasskeyOffer(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	ctx := context.Background()
	def, err := h.s.Q().GetFlowDefinition(ctx, h.ten.ID, typeSignIn)
	if err != nil {
		t.Fatal(err)
	}
	def.Definition.Methods = []string{"email_code"}
	if err := h.s.Q().PutFlowDefinition(ctx, def, def.Version); err != nil {
		t.Fatal(err)
	}
	b := h.browser()
	flowID, _ := startRecovery(t, b, map[string]any{"locale": "fr"})
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "ada@example.com", "method": "email_code"}), http.StatusOK, "")
	m := h.newestEmail()
	if m.Subject != "Récupérez votre compte OathID" || !strings.HasPrefix(m.Text, "Votre code est "+m.Code+".") {
		t.Fatalf("code email in fr: %+v", m)
	}
	res := b.submit(flowID, "code", map[string]any{"code": m.Code})
	expectStatus(t, res, http.StatusOK, "")
	r, _ := res.body["result"].(map[string]any)
	if res.body["state"] != "completed" || r["type"] != "session" {
		t.Fatalf("result: %s", res.raw)
	}
	expectNotice(t, h, "ada@example.com", "Votre compte OathID a été récupéré")
}

// guessRecoveryCodes sends incorrect recovery codes for the email address from the
// browser, in one recovery flow, until the response is not 400 or until max. It
// returns the statuses and the flow.
func guessRecoveryCodes(t *testing.T, b *browser, email string, max int) ([]int, string, result) {
	t.Helper()
	flowID, _ := startRecovery(t, b, nil)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": email, "method": "recovery_code"}), http.StatusOK, "")
	var statuses []int
	var res result
	for len(statuses) < max {
		res = b.submit(flowID, "recovery_code", map[string]any{"recovery_code": "aaaa-aaaa-aaaa-aaaa"})
		statuses = append(statuses, res.status)
		if res.status != http.StatusBadRequest {
			break
		}
	}
	return statuses, flowID, res
}

// TestRecoveryFlowCodeGuessing is the attack "guesses of recovery codes before a
// first factor". The rule of the email codes applies (record 0027):
//   - The 10th incorrect code from one source blocks the source: 429 rate_limited
//     with the cause code recovery_code_guessing.
//   - The incorrect codes give a delay for the identifier.
//   - The responses are the same for a known and an unknown identifier.
//   - The identifier gets no block: the owner recovers from a different source.
func TestRecoveryFlowCodeGuessing(t *testing.T) {
	run := func(known bool) ([]int, *harness, []string) {
		h := newHarness(t)
		var codes []string
		if known {
			h.createIdentity("ada@example.com")
			b := h.browser()
			signInEmail(t, h, b, "ada@example.com")
			_, codes = enrollTOTPCodes(t, h, b)
		}
		attacker := h.browser()
		attacker.ip = "203.0.113.9"
		statuses, flowID, res := guessRecoveryCodes(t, attacker, "ada@example.com", 20)
		expectStatus(t, res, http.StatusTooManyRequests, "rate_limited")
		if ra, _ := strconv.Atoi(res.header.Get("Retry-After")); ra < 890 || ra > 901 {
			t.Fatalf("Retry-After %q", res.header.Get("Retry-After"))
		}
		if strings.Contains(string(res.raw), "recovery_code_guessing") {
			t.Fatal("the problem shows the cause code")
		}
		ds := h.riskDecisions(attacker.ip)
		if !hasDecision(ds, "block", "recovery_code_guessing") || !hasDecision(ds, "delay", "recovery_code_guessing") {
			t.Fatalf("decisions %v", ds)
		}
		if known {
			// A correct code from the blocked source does not help.
			expectStatus(t, attacker.submit(flowID, "recovery_code", map[string]any{"recovery_code": codes[0]}), http.StatusTooManyRequests, "rate_limited")
		}
		return statuses, h, codes
	}
	unknown, _, _ := run(false)
	known, h, codes := run(true)
	if !slices.Equal(known, unknown) || len(known) != 10 {
		t.Fatalf("known %v, unknown %v, want 9 x 400 and 429", known, unknown)
	}
	// The owner recovers from a different source with a recovery code.
	owner := h.browser()
	owner.ip = "198.51.100.7"
	flowID, _ := startRecovery(t, owner, nil)
	expectStatus(t, owner.submit(flowID, "identifier", map[string]any{"identifier": "ada@example.com", "method": "recovery_code"}), http.StatusOK, "")
	expectPasskeyEnroll(t, owner.submit(flowID, "recovery_code", map[string]any{"recovery_code": codes[1]}))
}

// TestRecoveryFlowEmailCodeGuessing makes sure that the email codes of the recovery
// flow get the rule of the sign-in (record 0027). The 10th incorrect code from one
// source blocks the source with the cause code code_guessing.
func TestRecoveryFlowEmailCodeGuessing(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	attacker := h.browser()
	attacker.ip = "203.0.113.9"
	var res result
	guesses := 0
	for guesses < 20 && res.status != http.StatusTooManyRequests {
		flowID, _ := startRecovery(t, attacker, nil)
		expectStatus(t, attacker.submit(flowID, "identifier", map[string]any{"identifier": "ada@example.com", "method": "email_code"}), http.StatusOK, "")
		wrong := "000000"
		if h.lastCode() == wrong {
			wrong = "111111"
		}
		for i := 0; i < maxCodeAttempts; i++ {
			res = attacker.submit(flowID, "code", map[string]any{"code": wrong})
			guesses++
			if res.status != http.StatusBadRequest {
				break
			}
		}
	}
	expectStatus(t, res, http.StatusTooManyRequests, "rate_limited")
	if guesses != h.maxCodeFailures() {
		t.Fatalf("block after %d guesses", guesses)
	}
	ds := h.riskDecisions(attacker.ip)
	if !hasDecision(ds, "block", "code_guessing") || !hasDecision(ds, "delay", "code_guessing") {
		t.Fatalf("decisions %v", ds)
	}
}

// TestRecoveryFlowStepMetric makes sure that the metric oathid_flow_steps_total
// counts the steps of the recovery flow with the label type=recovery.
func TestRecoveryFlowStepMetric(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	secret := enrollTOTP(t, h, b)
	type key struct{ step, result string }
	want := map[key]float64{
		{"identifier", "ok"}: 2, {"code", "ok"}: 1, {"second_factor", "ok"}: 1, {"passkey_enroll", "ok"}: 1,
		{"recovery_code", "invalid"}: 1, {"recovery_code", "ok"}: 1,
	}
	before := map[key]float64{}
	for k := range want {
		before[k] = stepCount(t, "recovery", k.step, k.result)
	}
	b2 := h.browser()
	flowID, _ := startRecovery(t, b2, nil)
	expectStatus(t, b2.submit(flowID, "identifier", map[string]any{"identifier": "ada@example.com", "method": "recovery_code"}), http.StatusOK, "")
	expectStatus(t, b2.submit(flowID, "recovery_code", map[string]any{"recovery_code": "aaaa-aaaa-aaaa-aaaa"}), http.StatusBadRequest, "")
	expectStatus(t, b2.submit(flowID, "recovery_code", map[string]any{"action": "back"}), http.StatusOK, "")
	expectStatus(t, b2.submit(flowID, "identifier", map[string]any{"identifier": "ada@example.com", "method": "email_code"}), http.StatusOK, "")
	expectStatus(t, b2.submit(flowID, "code", map[string]any{"code": h.lastCode()}), http.StatusOK, "")
	expectStatus(t, b2.submit(flowID, "second_factor", map[string]any{"method": "totp",
		"totp_code": totpCode(t, secret, time.Now().Add(totpPeriod*time.Second))}), http.StatusOK, "")
	expectStatus(t, b2.submit(flowID, "passkey_enroll", map[string]any{"action": "skip"}), http.StatusOK, "")
	for k, n := range want {
		if got := stepCount(t, "recovery", k.step, k.result) - before[k]; got != n {
			t.Errorf("%s %s: %v, want %v", k.step, k.result, got, n)
		}
	}
}

// TestRecoveryFlowSatisfied makes sure that a recovery code alone does not satisfy a
// higher target ACR value.
func TestRecoveryFlowSatisfied(t *testing.T) {
	o := &op{d: &flowData{}}
	m := &identityMethods{}
	if recoverySatisfied(o, m) {
		t.Fatal("no factor satisfies the rule")
	}
	o.d.Auth.add(factor{Method: methodRecoveryCode, AMR: []string{"otp"}})
	if !recoverySatisfied(o, m) {
		t.Fatal("a recovery code does not satisfy the rule")
	}
	o.d.Auth.TargetACR = session.AAL2
	if recoverySatisfied(o, m) {
		t.Fatal("a recovery code satisfies the target AAL2")
	}
}
