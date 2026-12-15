package flow

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/password"
	"github.com/oathid/oathid/internal/store"
)

// The phone numbers of the SMS tests. They are valid numbers of the phone metadata.
const (
	phoneGB = "+442079460000"
	phoneFR = "+33612345678"
	phoneUS = "+12015550123"
	phoneCA = "+16135550123"
)

// phoneSchema is an identity schema with an email address, a phone number and a name.
// The two identifiers are optional.
const phoneSchema = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "properties": {
    "email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email", "verifiable": true}},
    "mobile": {"type": "string", "x-oathid": {"identifier": "phone", "verifiable": true}},
    "name": {"type": "string", "maxLength": 200}
  },
  "additionalProperties": false
}`

// enableSMS sets the SMS regions of the tenant and the methods of the sign_in, the
// registration and the verification flows. The flows use a schema with a phone
// trait. registration is the value of registration_enabled of the sign_in flow.
func (h *harness) enableSMS(regions []string, registration bool, methods ...string) {
	h.t.Helper()
	ctx := context.Background()
	h.ten.Settings.SMSCountries = regions
	if err := h.s.Q().CreateSchema(ctx, &store.IdentitySchema{TenantID: h.ten.ID, ID: "sch_phone", Name: "Phone", Schema: []byte(phoneSchema)}); err != nil &&
		!errors.Is(err, store.ErrDuplicate) {
		h.t.Fatal(err)
	}
	for _, typ := range []string{typeSignIn, typeRegistration, typeVerification} {
		def, err := h.s.Q().GetFlowDefinition(ctx, h.ten.ID, typ)
		if err != nil {
			h.t.Fatal(err)
		}
		def.Definition.Methods, def.Definition.SchemaID = methods, "sch_phone"
		if typ == typeVerification {
			def.Definition.Methods = slices.DeleteFunc(slices.Clone(methods), func(m string) bool { return m != methodEmailCode && m != methodSMSCode })
		}
		if typ == typeSignIn {
			def.Definition.RegistrationEnabled = registration
		}
		if err := h.s.Q().PutFlowDefinition(ctx, def, def.Version); err != nil {
			h.t.Fatal(err)
		}
	}
}

// createPhoneIdentity makes an identity of the phone schema with the traits.
func (h *harness) createPhoneIdentity(traits map[string]any, verified bool) *store.Identity {
	h.t.Helper()
	raw, err := json.Marshal(traits)
	if err != nil {
		h.t.Fatal(err)
	}
	ctx := context.Background()
	var ident *store.Identity
	err = h.s.Tx(ctx, func(q *store.Q) error {
		// verified gives the state verified to each identifier of the traits.
		var refs []identity.IdentifierRef
		if verified {
			if refs, err = identity.TraitIdentifiers(ctx, q, h.ten.ID, "sch_phone", raw); err != nil {
				return err
			}
		}
		ident, err = identity.Create(ctx, q, h.ten.ID, identity.CreateParams{SchemaID: "sch_phone", Traits: raw, Verified: refs})
		return err
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return ident
}

// outboxSMS is the payload of an SMS in the outbox.
type outboxSMS struct {
	To         string `json:"to"`
	Text       string `json:"text"`
	Code       string `json:"code"`
	Kind       string `json:"kind"`
	IdentityID string `json:"identity_id"`
}

// smsMessages returns the SMS entries of the outbox, the newest first.
func (h *harness) smsMessages() []outboxSMS {
	h.t.Helper()
	es, err := h.s.Q().ListOutbox(context.Background(), h.ten.ID, store.OutboxSMS, 100)
	if err != nil {
		h.t.Fatal(err)
	}
	out := make([]outboxSMS, 0, len(es))
	for _, e := range es {
		var m outboxSMS
		if err := json.Unmarshal(e.Payload, &m); err != nil {
			h.t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

// lastSMSCode returns the code of the newest SMS. The SMS must go to the phone
// number, and its text must contain the code.
func (h *harness) lastSMSCode(phone string) string {
	h.t.Helper()
	ms := h.smsMessages()
	if len(ms) == 0 {
		h.t.Fatal("no SMS in the outbox")
	}
	m := ms[0]
	if m.To != phone || m.Kind != "code" || len(m.Code) != 6 || !strings.Contains(m.Text, m.Code) {
		h.t.Fatalf("SMS %+v", m)
	}
	return m.Code
}

// startSMS starts a flow of the type and submits the phone number with the method
// sms_code.
func startSMS(t *testing.T, b *browser, typ, phone string) (string, result) {
	t.Helper()
	res := b.start(map[string]any{"type": typ, "client_id": "cli_app", "return_to": "http://localhost:3001/home"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	return flowID, b.submit(flowID, "identifier", map[string]any{"identifier": phone, "method": "sms_code"})
}

// TestSMSSignIn signs in with an SMS code (issue #33): the code goes in an SMS to the
// phone number of the identity, the code step shows the masked number, and the
// session has the AMR value sms. The code proves the phone number.
func TestSMSSignIn(t *testing.T) {
	h := newHarness(t)
	h.enableSMS([]string{"GB"}, false, methodSMSCode)
	ident := h.createPhoneIdentity(map[string]any{"mobile": "+44 20 7946 0000", "name": "Ada"}, false)
	if len(ident.Identifiers) != 1 || ident.Identifiers[0].Type != "phone" || ident.Identifiers[0].Value != phoneGB {
		t.Fatalf("identifiers %+v", ident.Identifiers)
	}
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	_, nodes := stepOf(t, res)
	in := nodeByName(nodes, "input", "identifier")
	btn := buttonWith(nodes, "method", "sms_code")
	if in == nil || in["input_type"] != "tel" || in["label"].(map[string]any)["key"] != "field.identifier_phone" ||
		in["attributes"].(map[string]any)["autocomplete"] != "username webauthn" ||
		in["hint"].(map[string]any)["key"] != "hint.identifier_phone" || btn == nil ||
		btn["label"].(map[string]any)["key"] != "button.sms_code" || btn["label"].(map[string]any)["text"] != "Text me a code" ||
		buttonWith(nodes, "method", "email_code") != nil {
		t.Fatalf("identifier step: %s", res.raw)
	}

	res = b.submit(flowID, "identifier", map[string]any{"identifier": "+44 (20) 7946-0000", "method": "sms_code"})
	expectStatus(t, res, http.StatusOK, "")
	name, nodes := stepOf(t, res)
	sent := nodeByName(nodes, "text", "code_sent")
	if name != stepCode || sent == nil {
		t.Fatalf("code step: %s", res.raw)
	}
	if txt := sent["text"].(map[string]any); txt["key"] != "info.code_sent" || txt["context"].(map[string]any)["address"] != "+44 •••••••• 00" {
		t.Fatalf("code_sent: %v", txt)
	}
	if strings.Contains(string(res.raw), phoneGB) {
		t.Fatalf("the response shows the phone number: %s", res.raw)
	}
	if h.emailCount() != 0 {
		t.Fatal("the SMS sign-in sent an email")
	}
	code := h.lastSMSCode(phoneGB)
	if m := h.smsMessages()[0]; m.IdentityID != ident.ID || m.Text != "Your OathID code is "+code+". It expires in 10 minutes." {
		t.Fatalf("SMS %+v", m)
	}

	res = b.submit(flowID, "code", map[string]any{"code": code})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" || res.body["result"].(map[string]any)["type"] != "session" {
		t.Fatalf("code: %s", res.raw)
	}
	if amr, acr := amrSet(t, b); len(amr) != 1 || !amr["sms"] || acr != "urn:oathid:aal1" {
		t.Fatalf("amr %v acr %s", amr, acr)
	}
	ses := b.do("GET", "/v1/session", nil, nil)
	if s, err := h.s.Q().GetSession(context.Background(), h.ten.ID, ses.body["id"].(string)); err != nil ||
		len(s.Methods) != 1 || s.Methods[0] != "sms_code" {
		t.Fatalf("session methods: %+v %v", s, err)
	}
	idf, err := h.s.Q().FindIdentifier(context.Background(), h.ten.ID, "phone", phoneGB)
	if err != nil || !idf.Verified || idf.IdentityID != ident.ID {
		t.Fatalf("the code did not prove the phone number: %+v %v", idf, err)
	}
}

// TestSMSIdentifierInput makes sure that the methods of the flow give the input
// identifier (record 0032, item 3), and that each identifier that is not correct
// gets the node message that agrees with the input.
func TestSMSIdentifierInput(t *testing.T) {
	h := newHarness(t)
	input := func(typ string) (map[string]any, []any) {
		t.Helper()
		res := h.browser().start(map[string]any{"type": typ, "client_id": "cli_app"})
		expectStatus(t, res, http.StatusCreated, "")
		_, nodes := stepOf(t, res)
		return nodeByName(nodes, "input", "identifier"), nodes
	}
	rows := []struct {
		methods                  []string
		inputType, key, signIn   string
		registration             string
		hint, smsButton, emailBt bool
	}{
		{[]string{methodPasskey, methodEmailCode}, "email", "field.identifier", "username webauthn", "email", false, false, true},
		{[]string{methodSMSCode}, "tel", "field.identifier_phone", "username webauthn", "tel", true, true, false},
		{[]string{methodPasskey, methodEmailCode, methodSMSCode}, "text", "field.identifier_any", "username webauthn", "username", true, true, true},
		{[]string{methodPassword, methodSMSCode}, "text", "field.identifier_any", "username webauthn", "username", true, true, false},
	}
	for _, r := range rows {
		h.enableSMS([]string{"GB"}, true, r.methods...)
		for typ, ac := range map[string]string{typeSignIn: r.signIn, typeRegistration: r.registration} {
			in, nodes := input(typ)
			_, hasHint := in["hint"]
			if in["input_type"] != r.inputType || in["label"].(map[string]any)["key"] != r.key ||
				in["attributes"].(map[string]any)["autocomplete"] != ac || hasHint != r.hint ||
				(buttonWith(nodes, "method", "sms_code") != nil) != r.smsButton ||
				(buttonWith(nodes, "method", "email_code") != nil) != r.emailBt {
				t.Fatalf("%v %s: %v", r.methods, typ, nodes)
			}
			if r.hint && in["hint"].(map[string]any)["text"] != "Use the international format, for example +44 20 7946 0000." {
				t.Fatalf("hint %v", in["hint"])
			}
		}
	}

	// The node messages.
	h.enableSMS([]string{"GB", "CA"}, true, methodEmailCode, methodSMSCode)
	cases := []struct {
		methods    []string
		identifier string
		method     string
		want       string
	}{
		{[]string{methodEmailCode, methodSMSCode}, "not valid", "sms_code", "error.identifier_any_invalid"},
		{[]string{methodEmailCode, methodSMSCode}, "not valid", "email_code", "error.identifier_any_invalid"},
		{[]string{methodPassword, methodSMSCode}, "ada@example.com", "sms_code", "error.phone_invalid"},
		{[]string{methodSMSCode}, "ada@example.com", "sms_code", "error.phone_invalid"},
		// A national format, a missing plus sign, too few digits, letters.
		{[]string{methodSMSCode}, "020 7946 0000", "sms_code", "error.phone_invalid"},
		{[]string{methodSMSCode}, "442079460000", "sms_code", "error.phone_invalid"},
		{[]string{methodSMSCode}, "+44 (0) 20 7946 0000", "sms_code", "error.phone_invalid"},
		{[]string{methodSMSCode}, "+123456", "sms_code", "error.phone_invalid"},
		{[]string{methodSMSCode}, "+44 20 CALL ADA", "sms_code", "error.phone_invalid"},
		// A region that is not in sms_countries. +1 has more than one region: the
		// full number gives the region.
		{[]string{methodSMSCode}, phoneFR, "sms_code", "error.phone_country"},
		{[]string{methodSMSCode}, phoneUS, "sms_code", "error.phone_country"},
		{[]string{methodSMSCode}, "+800 1234 5678", "sms_code", "error.phone_country"},
		{[]string{methodPassword, methodSMSCode}, phoneFR, "password", "error.phone_country"},
	}
	for _, c := range cases {
		h.enableSMS([]string{"GB", "CA"}, true, c.methods...)
		b := h.browser()
		res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
		res = b.submit(res.body["id"].(string), "identifier", map[string]any{"identifier": c.identifier, "method": c.method})
		expectStatus(t, res, http.StatusBadRequest, "")
		name, nodes := stepOf(t, res)
		if name != stepIdentifier || nodeMessageKey(nodes, "input", "identifier") != c.want {
			t.Fatalf("%q %s: %s", c.identifier, c.method, res.raw)
		}
		if c.want == "error.phone_country" {
			if m := nodeByName(nodes, "input", "identifier")["messages"].([]any)[0].(map[string]any); m["text"] != "You cannot use a phone number from this country." {
				t.Fatalf("message %v", m)
			}
		}
	}
	if len(h.smsMessages()) != 0 || h.emailCount() != 0 {
		t.Fatal("an identifier that is not correct sent a message")
	}
	// A number of Canada with the same calling code as the United States gets the
	// SMS.
	h.enableSMS([]string{"GB", "CA"}, true, methodSMSCode)
	_, res := startSMS(t, h.browser(), typeSignIn, phoneCA)
	expectStatus(t, res, http.StatusOK, "")
	h.lastSMSCode(phoneCA)
	// The method sms_code needs the method in the flow definition.
	h.enableSMS([]string{"GB"}, true, methodEmailCode)
	b := h.browser()
	res = b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	expectStatus(t, b.submit(res.body["id"].(string), "identifier", map[string]any{"identifier": phoneGB, "method": "sms_code"}),
		http.StatusBadRequest, "validation_failed")
}

// TestSMSRegistration registers a new identity with an SMS code: the sign_in flow with
// registration and the registration flow. The phone number goes into the phone trait
// of the schema as a verified identifier.
func TestSMSRegistration(t *testing.T) {
	h := newHarness(t)
	h.enableSMS([]string{"GB", "FR"}, true, methodEmailCode, methodSMSCode)
	for typ, phone := range map[string]string{typeSignIn: phoneGB, typeRegistration: phoneFR} {
		b := h.browser()
		flowID, res := startSMS(t, b, typ, phone)
		expectStatus(t, res, http.StatusOK, "")
		res = b.submit(flowID, "code", map[string]any{"code": h.lastSMSCode(phone)})
		expectStatus(t, res, http.StatusOK, "")
		if amr, _ := amrSet(t, b); len(amr) != 1 || !amr["sms"] {
			t.Fatalf("%s: amr %v", typ, amr)
		}
		identityID := identityIDOf(t, b)
		ident, err := h.s.Q().GetIdentity(context.Background(), h.ten.ID, identityID)
		if err != nil {
			t.Fatal(err)
		}
		if traits := h.traitsOf(identityID); traits["mobile"] != phone || len(traits) != 1 {
			t.Fatalf("%s: traits %v", typ, traits)
		}
		if len(ident.Identifiers) != 1 || ident.Identifiers[0].Type != "phone" || ident.Identifiers[0].Value != phone || !ident.Identifiers[0].Verified {
			t.Fatalf("%s: identifiers %+v", typ, ident.Identifiers)
		}
	}
	// A schema without a phone trait: the registration fails. The Admin API refuses
	// such a flow definition. The test writes it to the store.
	ctx := context.Background()
	def, err := h.s.Q().GetFlowDefinition(ctx, h.ten.ID, typeSignIn)
	if err != nil {
		t.Fatal(err)
	}
	def.Definition.SchemaID = store.DefaultSchemaID
	if err := h.s.Q().PutFlowDefinition(ctx, def, def.Version); err != nil {
		t.Fatal(err)
	}
	b := h.browser()
	flowID, res := startSMS(t, b, typeSignIn, "+447911123456")
	expectStatus(t, res, http.StatusBadRequest, "")
	// +44 7911 is Guernsey (GG), not GB: the region comes from the full number.
	if _, nodes := stepOf(t, res); nodeMessageKey(nodes, "input", "identifier") != "error.phone_country" {
		t.Fatalf("Guernsey: %s", res.raw)
	}
	h.ten.Settings.SMSCountries = []string{"GB", "GG"}
	res = b.submit(flowID, "identifier", map[string]any{"identifier": "+447911123456", "method": "sms_code"})
	expectStatus(t, res, http.StatusOK, "")
	res = b.submit(flowID, "code", map[string]any{"code": h.lastSMSCode("+447911123456")})
	expectStatus(t, res, http.StatusBadRequest, "")
	if key, _ := stepMessage(t, res); key != "error.registration_failed" {
		t.Fatalf("registration without a phone trait: %s", res.raw)
	}
}

// TestSMSVerification proves a phone number with the verification flow.
func TestSMSVerification(t *testing.T) {
	h := newHarness(t)
	h.enableSMS([]string{"GB"}, false, methodEmailCode, methodSMSCode)
	ident := h.createPhoneIdentity(map[string]any{"email": "ada@example.com", "mobile": phoneGB}, false)
	b := h.browser()
	flowID, res := startSMS(t, b, typeVerification, phoneGB)
	expectStatus(t, res, http.StatusOK, "")
	res = b.submit(flowID, "code", map[string]any{"code": h.lastSMSCode(phoneGB)})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" || res.body["result"].(map[string]any)["type"] != "redirect" {
		t.Fatalf("verification: %s", res.raw)
	}
	got, err := h.s.Q().GetIdentity(context.Background(), h.ten.ID, ident.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, idf := range got.Identifiers {
		if idf.Verified != (idf.Type == "phone") {
			t.Fatalf("identifiers %+v", got.Identifiers)
		}
	}
	// An unknown number gets the same code step, but no SMS.
	before := len(h.smsMessages())
	_, res = startSMS(t, h.browser(), typeVerification, "+442079460001")
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepCode || len(h.smsMessages()) != before {
		t.Fatalf("unknown number: %s", res.raw)
	}
}

// TestSMSCodeGuessing is the attack "guesses of an SMS code" (acceptance criterion
// of issue #33). The rule of the email codes applies (record 0027): each code stops
// after 5 incorrect tries, the 3rd incorrect code for the number gives a delay, and
// the 10th incorrect code from one source blocks the source. The decisions have the
// cause code sms_code_guessing. The identity gets no lock.
func TestSMSCodeGuessing(t *testing.T) {
	h := newHarness(t)
	h.withDefaultRisk()
	free := 1000
	pol, err := h.s.Q().GetRiskPolicy(context.Background(), h.ten.ID)
	if err != nil {
		t.Fatal(err)
	}
	pol.Policy.CodeGuessing.FreeCodes = &free
	if err := h.s.Q().PutRiskPolicy(context.Background(), pol, pol.Version); err != nil {
		t.Fatal(err)
	}
	h.enableSMS([]string{"GB"}, false, methodSMSCode)
	ident := h.createPhoneIdentity(map[string]any{"mobile": phoneGB}, true)
	attacker := h.browser()
	attacker.ip = "203.0.113.9"
	guesses, attempts := 0, 0
	var flowID, correct string
	var res result
	for guesses < 20 {
		if flowID == "" || attempts == maxCodeAttempts {
			flowID, res = startSMS(t, attacker, typeSignIn, phoneGB)
			expectStatus(t, res, http.StatusOK, "")
			correct, attempts = h.lastSMSCode(phoneGB), 0
		}
		wrong := "000000"
		if correct == wrong {
			wrong = "111111"
		}
		res = attacker.submit(flowID, "code", map[string]any{"code": wrong})
		guesses++
		attempts++
		if res.status != http.StatusBadRequest {
			break
		}
		if failed := res.body["state"] == "failed"; failed != (attempts == maxCodeAttempts) {
			t.Fatalf("guess %d: %s", guesses, res.raw)
		}
	}
	expectStatus(t, res, http.StatusTooManyRequests, "rate_limited")
	if guesses != 10 {
		t.Fatalf("block after %d guesses, want 10", guesses)
	}
	if ra, _ := strconv.Atoi(res.header.Get("Retry-After")); ra < 890 || ra > 901 {
		t.Fatalf("Retry-After %q", res.header.Get("Retry-After"))
	}
	ds := h.riskDecisions(attacker.ip)
	if !hasDecision(ds, "block", "sms_code_guessing") || !hasDecision(ds, "delay", "sms_code_guessing") {
		t.Fatalf("decisions %v", ds)
	}
	if hasDecision(ds, "block", "code_guessing") || hasDecision(ds, "delay", "code_guessing") {
		t.Fatalf("an SMS guess has the cause code of an email code: %v", ds)
	}
	// The flow of the last guess failed: the code stopped after 5 incorrect tries.
	expectStatus(t, attacker.submit(flowID, "code", map[string]any{"code": correct}), http.StatusConflict, "flow_not_active")
	// The block applies to the code submits and the resends of the source. The
	// identifier step stays possible.
	flowID, res = startSMS(t, attacker, typeSignIn, phoneGB)
	expectStatus(t, res, http.StatusOK, "")
	expectStatus(t, attacker.submit(flowID, "code", map[string]any{"code": h.lastSMSCode(phoneGB)}), http.StatusTooManyRequests, "rate_limited")
	expectStatus(t, attacker.submit(flowID, "code", map[string]any{"action": "resend"}), http.StatusTooManyRequests, "rate_limited")
	// The owner signs in from a different source with a delay, not a block.
	owner := h.browser()
	owner.ip = "198.51.100.20"
	flowID, res = startSMS(t, owner, typeSignIn, phoneGB)
	expectStatus(t, res, http.StatusOK, "")
	res = owner.submit(flowID, "code", map[string]any{"code": h.lastSMSCode(phoneGB)})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" {
		t.Fatalf("owner: %s", res.raw)
	}
	if ds := h.riskDecisions(owner.ip); !hasDecision(ds, "delay", "sms_code_guessing") {
		t.Fatalf("owner decisions %v", ds)
	}
	got, err := h.s.Q().GetIdentity(context.Background(), h.ten.ID, ident.ID)
	if err != nil || got.LockedUntil != nil {
		t.Fatalf("identity lock %+v %v", got, err)
	}
}

// TestSMSCodeSendWait makes sure that the code-send wait of record 0027 applies to
// each phone number: the first 3 codes in 24 hours are free, then the number waits.
// The wait applies to a known and an unknown number alike, and to the resends.
func TestSMSCodeSendWait(t *testing.T) {
	h := newHarness(t)
	h.withDefaultRisk()
	h.enableSMS([]string{"GB"}, true, methodSMSCode)
	h.createPhoneIdentity(map[string]any{"mobile": phoneGB}, true)
	for _, phone := range []string{phoneGB, "+442079460001"} {
		for i := 0; i < 3; i++ {
			b := h.browser()
			b.ip = "198.51.100." + strconv.Itoa(30+i)
			_, res := startSMS(t, b, typeSignIn, phone)
			expectStatus(t, res, http.StatusOK, "")
		}
		before := len(h.smsMessages())
		b := h.browser()
		b.ip = "198.51.100.40"
		_, res := startSMS(t, b, typeSignIn, phone)
		expectStatus(t, res, http.StatusBadRequest, "")
		key, ctx := stepMessage(t, res)
		if key != "error.code_wait" || ctx["minutes"] != float64(2) || len(h.smsMessages()) != before {
			t.Fatalf("%s: 4th code: %s", phone, res.raw)
		}
	}
	if ds := h.riskDecisions("198.51.100.40"); !hasDecision(ds, "delay", "code_send_velocity") {
		t.Fatalf("decisions %v", ds)
	}
}

// TestSMSResend sends a new SMS with a new code.
func TestSMSResend(t *testing.T) {
	h := newHarness(t)
	h.enableSMS([]string{"GB"}, false, methodSMSCode)
	h.createPhoneIdentity(map[string]any{"mobile": phoneGB}, true)
	b := h.browser()
	flowID, res := startSMS(t, b, typeSignIn, phoneGB)
	expectStatus(t, res, http.StatusOK, "")
	first := h.lastSMSCode(phoneGB)
	h.ageCode(flowID, resendInterval)
	res = b.submit(flowID, "code", map[string]any{"action": "resend"})
	expectStatus(t, res, http.StatusOK, "")
	if len(h.smsMessages()) != 2 {
		t.Fatalf("SMS count %d", len(h.smsMessages()))
	}
	second := h.lastSMSCode(phoneGB)
	if first != second {
		expectStatus(t, b.submit(flowID, "code", map[string]any{"code": first}), http.StatusBadRequest, "")
	}
	res = b.submit(flowID, "code", map[string]any{"code": second})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" {
		t.Fatalf("resend: %s", res.raw)
	}
}

// TestSMSSecondFactor makes sure that an identity with a second factor uses that
// factor after an SMS code: an email code is not a second factor after an SMS code.
func TestSMSSecondFactor(t *testing.T) {
	h := newHarness(t)
	h.enableSMS([]string{"GB"}, false, methodEmailCode, methodSMSCode)
	h.createPhoneIdentity(map[string]any{"email": "ada@example.com", "mobile": phoneGB}, true)
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	enrollTOTP(t, h, b)

	b2 := h.browser()
	flowID, res := startSMS(t, b2, typeSignIn, phoneGB)
	expectStatus(t, res, http.StatusOK, "")
	res = b2.submit(flowID, "code", map[string]any{"code": h.lastSMSCode(phoneGB)})
	expectStatus(t, res, http.StatusOK, "")
	name, nodes := stepOf(t, res)
	if name != stepSecondFactor || nodeByName(nodes, "input", "totp_code") == nil {
		t.Fatalf("second factor: %s", res.raw)
	}
	if buttonWith(nodes, "method", "email_code") != nil {
		t.Fatalf("the email code is a second factor after an SMS code: %s", res.raw)
	}
	expectStatus(t, b2.submit(flowID, "second_factor", map[string]any{"method": "email_code"}), http.StatusBadRequest, "validation_failed")
}

// TestSMSEmailFactorAfterPhone makes sure that the email code of the choice step after
// an SMS code goes to the email address of the identity, not to the phone number. An
// SMS code and an email code together are one factor level (AAL1): the flow for AAL2
// still needs the passkey after them.
func TestSMSEmailFactorAfterPhone(t *testing.T) {
	h := newHarness(t)
	h.enableSMS([]string{"GB"}, false, methodPasskey, methodEmailCode, methodSMSCode)
	h.createPhoneIdentity(map[string]any{"email": "ada@example.com", "mobile": phoneGB}, true)
	first := h.browser()
	signInEmail(t, h, first, "ada@example.com")
	addPasskey(t, first, &softAuthenticator{rpID: "localhost", origin: "http://localhost:8000"})

	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app", "acr_values": "urn:oathid:aal2"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": phoneGB, "method": "sms_code"}), http.StatusOK, "")
	res = b.submit(flowID, "code", map[string]any{"code": h.lastSMSCode(phoneGB)})
	expectStatus(t, res, http.StatusOK, "")
	name, nodes := stepOf(t, res)
	if name != stepSecondFactor || buttonWith(nodes, "method", "email_code") == nil {
		t.Fatalf("second factor: %s", res.raw)
	}
	smsBefore := len(h.smsMessages())
	res = b.submit(flowID, "second_factor", map[string]any{"method": "email_code"})
	expectStatus(t, res, http.StatusOK, "")
	_, nodes = stepOf(t, res)
	if addr := nodeByName(nodes, "text", "code_sent")["text"].(map[string]any)["context"].(map[string]any)["address"]; addr != "a...@example.com" {
		t.Fatalf("address %v", addr)
	}
	if len(h.smsMessages()) != smsBefore || h.newestEmail().To != "ada@example.com" {
		t.Fatal("the email code did not go to the email address")
	}
	res = b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusOK, "")
	name, nodes = stepOf(t, res)
	if name != stepSecondFactor || nodeByName(nodes, "passkey", "passkey") == nil || buttonWith(nodes, "method", "email_code") != nil {
		t.Fatalf("an SMS code and an email code gave AAL2: %s", res.raw)
	}
}

// TestSMSErasure makes sure that the erasure of an identity removes each row with its
// phone number: the pending SMS in the outbox, the flows and the risk signals.
func TestSMSErasure(t *testing.T) {
	h := newHarness(t)
	h.enableSMS([]string{"GB"}, false, methodSMSCode)
	ident := h.createPhoneIdentity(map[string]any{"mobile": phoneGB}, true)
	b := h.browser()
	flowID, res := startSMS(t, b, typeSignIn, phoneGB)
	expectStatus(t, res, http.StatusOK, "")
	expectStatus(t, b.submit(flowID, "code", map[string]any{"code": h.lastSMSCode(phoneGB)}), http.StatusOK, "")
	// A second SMS that waits for the worker.
	_, res = startSMS(t, h.browser(), typeSignIn, phoneGB)
	expectStatus(t, res, http.StatusOK, "")
	if got := h.rowsWith(phoneGB); got["outbox"] != 2 {
		t.Fatalf("rows before the erasure: %v", got)
	}
	ctx := context.Background()
	if err := h.s.Tx(ctx, func(q *store.Q) error { return identity.Delete(ctx, q, h.ten.ID, ident.ID) }); err != nil {
		t.Fatal(err)
	}
	if got := h.rowsWith(phoneGB); len(got) != 0 {
		t.Fatalf("rows with the phone number after the erasure: %v", got)
	}
}

// TestSMSFactorLevels gives the acr value and the AMR values of the factors with an
// SMS code (record 0032, item 16). Email is not an out-of-band authenticator (NIST SP
// 800-63B-4): an SMS code and an email code are one factor level.
func TestSMSFactorLevels(t *testing.T) {
	sms := factor{Method: methodSMSCode, AMR: []string{"sms"}}
	email := factor{Method: methodEmailCode, AMR: []string{"otp"}}
	pwd := factor{Method: methodPassword, AMR: []string{"pwd"}}
	totp := factor{Method: methodTOTP, AMR: []string{"otp"}}
	for _, c := range []struct {
		factors []factor
		acr     string
		amr     []string
	}{
		{[]factor{sms}, "urn:oathid:aal1", []string{"sms"}},
		{[]factor{sms, email}, "urn:oathid:aal1", []string{"sms", "otp"}},
		{[]factor{pwd, email}, "urn:oathid:aal1", []string{"pwd", "otp"}},
		{[]factor{pwd, sms}, "urn:oathid:aal2", []string{"pwd", "sms", "mfa"}},
		{[]factor{sms, email, pwd}, "urn:oathid:aal2", []string{"sms", "otp", "pwd", "mfa"}},
		{[]factor{sms, totp}, "urn:oathid:aal2", []string{"sms", "otp", "mfa"}},
	} {
		a := authState{Factors: c.factors}
		if a.acr() != c.acr || !slices.Equal(a.amr(), c.amr) {
			t.Errorf("%v: acr %s amr %v, want %s %v", a.methods(), a.acr(), a.amr(), c.acr, c.amr)
		}
	}
}

// TestSMSMethodFromIdentifier makes sure that in a flow with the two code methods, the
// type of the identifier selects the code method: without the value method, and with
// the value of the other code button (a UI sends the first button for the Enter key).
func TestSMSMethodFromIdentifier(t *testing.T) {
	h := newHarness(t)
	h.enableSMS([]string{"GB"}, false, methodEmailCode, methodSMSCode)
	h.createPhoneIdentity(map[string]any{"email": "ada@example.com", "mobile": phoneGB}, true)
	for _, values := range []map[string]any{
		{"identifier": phoneGB}, {"identifier": "ada@example.com"},
		{"identifier": phoneGB, "method": "email_code"}, {"identifier": "ada@example.com", "method": "sms_code"},
	} {
		b := h.browser()
		res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
		res = b.submit(res.body["id"].(string), "identifier", values)
		expectStatus(t, res, http.StatusOK, "")
	}
	if len(h.smsMessages()) != 2 || h.emailCount() != 2 {
		t.Fatalf("SMS %d, emails %d", len(h.smsMessages()), h.emailCount())
	}
}

// TestSMSPasswordRegion makes sure that the regions of the SMS do not stop the
// password sign-in of a known phone number: a password step sends no SMS.
func TestSMSPasswordRegion(t *testing.T) {
	h := newHarness(t)
	h.enableSMS([]string{"GB"}, false, methodPassword, methodSMSCode)
	ident := h.createPhoneIdentity(map[string]any{"mobile": phoneFR}, true)
	hash, err := password.Hash(context.Background(), "Qz7-Vellum-Orchid-Lantern-91")
	if err != nil {
		t.Fatal(err)
	}
	h.addPasswordHash(ident.ID, hash)
	b := h.browser()
	flowID, _ := startPassword(t, b, "+33 6 12 34 56 78")
	res := b.submit(flowID, "password", map[string]any{"password": "Qz7-Vellum-Orchid-Lantern-91"})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" {
		t.Fatalf("password sign-in: %s", res.raw)
	}
	if amr, _ := amrSet(t, b); len(amr) != 1 || !amr["pwd"] {
		t.Fatalf("amr %v", amr)
	}
	// The registration of an unknown number of that region sends an SMS: the region
	// check applies.
	h.enableSMS([]string{"GB"}, true, methodPassword, methodSMSCode)
	b = h.browser()
	res = b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	res = b.submit(res.body["id"].(string), "identifier", map[string]any{"identifier": "+33612345679", "method": "password"})
	expectStatus(t, res, http.StatusBadRequest, "")
	if _, nodes := stepOf(t, res); nodeMessageKey(nodes, "input", "identifier") != "error.phone_country" {
		t.Fatalf("registration: %s", res.raw)
	}
}

// TestSMSUniform makes sure that the sign-in form uniform writes a decoy entry, not an
// SMS, for a phone number that gets no code: an unknown number in the sign_in flow,
// and a known number in the registration flow. A phone number gets no SMS
// account_exists.
func TestSMSUniform(t *testing.T) {
	h := newHarness(t)
	h.useUniform()
	h.enableSMS([]string{"GB"}, true, methodSMSCode)
	h.createPhoneIdentity(map[string]any{"mobile": phoneGB}, true)
	decoys := func() int {
		t.Helper()
		es, err := h.s.Q().ListOutbox(context.Background(), h.ten.ID, store.OutboxDecoy, 100)
		if err != nil {
			t.Fatal(err)
		}
		return len(es)
	}
	_, res := startSMS(t, h.browser(), typeSignIn, "+442079460001")
	expectStatus(t, res, http.StatusOK, "")
	_, res = startSMS(t, h.browser(), typeRegistration, phoneGB)
	expectStatus(t, res, http.StatusOK, "")
	if len(h.smsMessages()) != 0 || h.emailCount() != 0 || decoys() != 2 {
		t.Fatalf("SMS %d, emails %d, decoys %d", len(h.smsMessages()), h.emailCount(), decoys())
	}
	_, res = startSMS(t, h.browser(), typeSignIn, phoneGB)
	expectStatus(t, res, http.StatusOK, "")
	h.lastSMSCode(phoneGB)
}

// TestSMSLastSignInMethod makes sure that an SMS code counts as a sign-in method in
// the settings flow: an identity with a phone number can remove its passkey.
func TestSMSLastSignInMethod(t *testing.T) {
	h := newHarness(t)
	h.enableSMS([]string{"GB"}, false, methodPasskey, methodSMSCode)
	h.createPhoneIdentity(map[string]any{"mobile": phoneGB}, true)
	b := h.browser()
	flowID, res := startSMS(t, b, typeSignIn, phoneGB)
	expectStatus(t, res, http.StatusOK, "")
	expectStatus(t, b.submit(flowID, "code", map[string]any{"code": h.lastSMSCode(phoneGB)}), http.StatusOK, "")
	// The passkey of an identity without an email address has the phone number as
	// the user name.
	_, res = startSettings(t, b)
	_, nodes := stepOf(t, res)
	if user := nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any)["user"].(map[string]any); user["name"] != phoneGB {
		t.Fatalf("passkey user %v", user)
	}
	addPasskey(t, b, &softAuthenticator{rpID: "localhost", origin: "http://localhost:8000"})
	creds, err := h.s.Q().ListCredentials(context.Background(), h.ten.ID, identityIDOf(t, b))
	if err != nil || len(creds) != 1 {
		t.Fatalf("credentials %v %v", creds, err)
	}
	remove := func() result {
		t.Helper()
		flowID, _ := startSettings(t, b)
		return b.submit(flowID, "settings", map[string]any{"remove_credential": creds[0].ID})
	}
	// A region that is not in sms_countries: the SMS code is not a sign-in method.
	h.ten.Settings.SMSCountries = []string{"FR"}
	res = remove()
	expectStatus(t, res, http.StatusBadRequest, "")
	if key, _ := stepMessage(t, res); key != "error.last_method" {
		t.Fatalf("last method: %s", res.raw)
	}
	h.ten.Settings.SMSCountries = []string{"GB"}
	res = remove()
	expectStatus(t, res, http.StatusOK, "")
	if key, _ := stepMessage(t, res); key != "success.credential_removed" {
		t.Fatalf("remove: %s", res.raw)
	}
}
