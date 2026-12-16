package flow

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/password"
	"github.com/oathid/oathid/internal/store"
)

// profileSchemaV2 is the default schema with two more necessary traits: a company and
// a customer number.
const profileSchemaV2 = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "properties": {
    "email": {"type": "string", "format": "email", "maxLength": 320, "x-oathid": {"identifier": "email", "verifiable": true}},
    "name": {"type": "string", "maxLength": 200},
    "company": {"type": "string", "title": "Company", "minLength": 2, "maxLength": 50},
    "customer_number": {"type": "integer", "title": "Customer number", "minimum": 1}
  },
  "required": ["email", "company", "customer_number"],
  "additionalProperties": false
}`

// useSchema adds the identity schema and sets it on the flow definitions of the
// types, with the value of profile_step. An empty profileStep keeps the default.
func (h *harness) useSchema(id, schema, profileStep string, types ...string) {
	h.t.Helper()
	ctx := context.Background()
	if err := h.s.Q().CreateSchema(ctx, &store.IdentitySchema{TenantID: h.ten.ID, ID: id, Name: id, Schema: json.RawMessage(schema)}); err != nil &&
		!errors.Is(err, store.ErrDuplicate) {
		h.t.Fatal(err)
	}
	for _, typ := range types {
		def, err := h.s.Q().GetFlowDefinition(ctx, h.ten.ID, typ)
		if err != nil {
			h.t.Fatal(err)
		}
		def.Definition.SchemaID = id
		if profileStep != "" {
			def.Definition.ProfileStep = profileStep
		}
		if err := h.s.Q().PutFlowDefinition(ctx, def, def.Version); err != nil {
			h.t.Fatal(err)
		}
	}
}

// expectCompleted makes sure that the flow of the response is completed.
func expectCompleted(t *testing.T, res result) {
	t.Helper()
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != stateCompleted || res.body["step"] != nil {
		t.Fatalf("the flow did not complete: %s", res.raw)
	}
}

// expectProfileStep makes sure that the response shows the profile step with an
// input for each of the traits, and returns the nodes.
func expectProfileStep(t *testing.T, res result, traits ...string) []any {
	t.Helper()
	name, nodes := stepOf(t, res)
	if name != stepProfile || len(nodes) != len(traits)+2 {
		t.Fatalf("no profile step with %d inputs: %s", len(traits), res.raw)
	}
	intro := nodeByName(nodes, "text", "profile_intro")
	if intro == nil || !reflect.DeepEqual(intro["text"], map[string]any{"key": "info.profile", "text": "Complete your profile to continue.", "type": "info"}) {
		t.Fatalf("text node: %v", intro)
	}
	for i, tr := range traits {
		if n := nodes[i+1].(map[string]any); n["type"] != "input" || n["name"] != "traits."+tr {
			t.Fatalf("node %d: %v, want the input traits.%s: %s", i+1, n, tr, res.raw)
		}
	}
	if b := nodes[len(nodes)-1].(map[string]any); b["name"] != "action" || b["value"] != "submit" ||
		!reflect.DeepEqual(b["label"], map[string]any{"key": "button.continue", "text": "Continue"}) {
		t.Fatalf("button: %v", b)
	}
	return nodes
}

// identityOf reads the identity with the email address.
func (h *harness) identityOf(email string) *store.Identity {
	h.t.Helper()
	ctx := context.Background()
	idf, err := h.s.Q().FindIdentifier(ctx, h.ten.ID, "email", email)
	if err != nil {
		h.t.Fatalf("%s: %v", email, err)
	}
	ident, err := h.s.Q().GetIdentity(ctx, h.ten.ID, idf.IdentityID)
	if err != nil {
		h.t.Fatal(err)
	}
	return ident
}

// TestProfileStepAfterNewNecessaryTrait makes sure that a sign-in shows the profile
// step after the tenant adds a necessary trait: a new schema version on the flow
// definition. The identity schema validates the values. The identity gets the
// values and the new schema, and the next sign-in has no profile step.
func TestProfileStepAfterNewNecessaryTrait(t *testing.T) {
	h := newHarness(t)
	ident := h.createIdentity("ada@example.com")
	_, res := signInEmail(t, h, h.browser(), "ada@example.com")
	expectCompleted(t, res)

	h.useSchema("sch_v2", profileSchemaV2, "", typeSignIn)
	b := h.browser()
	flowID, res := signInEmail(t, h, b, "ada@example.com")
	nodes := expectProfileStep(t, res, "company", "customer_number")
	company := nodeByName(nodes, "input", "traits.company")
	if company["input_type"] != "text" || company["required"] != true || company["attributes"] != nil ||
		!reflect.DeepEqual(company["label"], map[string]any{"key": "field.company", "text": "Company"}) {
		t.Fatalf("traits.company: %v", company)
	}
	number := nodeByName(nodes, "input", "traits.customer_number")
	if number["input_type"] != "text" || number["required"] != true ||
		!reflect.DeepEqual(number["attributes"], map[string]any{"inputmode": "numeric"}) ||
		!reflect.DeepEqual(number["label"], map[string]any{"key": "field.customer_number", "text": "Customer number"}) {
		t.Fatalf("traits.customer_number: %v", number)
	}
	// A read of the flow shows the same step.
	got := b.do("GET", "/v1/flows/"+flowID, nil, nil)
	expectStatus(t, got, http.StatusOK, "")
	expectProfileStep(t, got, "company", "customer_number")

	// The identity schema refuses the two values.
	res = b.submit(flowID, stepProfile, map[string]any{"traits.company": "A", "traits.customer_number": "0", "action": "submit"})
	expectStatus(t, res, http.StatusBadRequest, "")
	_, nodes = stepOf(t, res)
	for _, n := range []string{"traits.company", "traits.customer_number"} {
		if nodeMessageKey(nodes, "input", n) != "error.traits_invalid" {
			t.Fatalf("%s: %s", n, res.raw)
		}
	}
	// A value that is not a number, and a missing value: only these inputs get the
	// message.
	for _, values := range []map[string]any{
		{"traits.company": "Acme", "traits.customer_number": "12a"},
		{"traits.company": "Acme", "traits.customer_number": "  "},
		{"traits.company": "Acme"},
	} {
		res = b.submit(flowID, stepProfile, values)
		expectStatus(t, res, http.StatusBadRequest, "")
		_, nodes = stepOf(t, res)
		if nodeMessageKey(nodes, "input", "traits.company") != "" || nodeMessageKey(nodes, "input", "traits.customer_number") != "error.traits_invalid" {
			t.Fatalf("%v: %s", values, res.raw)
		}
	}
	if _, ok := h.traitsOf(ident.ID)["company"]; ok {
		t.Fatal("a refused submit changed the traits")
	}
	expectStatus(t, b.submit(flowID, stepProfile, map[string]any{"action": "skip"}), http.StatusBadRequest, "validation_failed")

	// The step changes only the traits that it shows.
	res = b.submit(flowID, stepProfile, map[string]any{"traits.company": " Acme Ltd ", "traits.customer_number": "42",
		"traits.email": "other@example.com", "traits.name": "Other", "action": "submit"})
	expectCompleted(t, res)
	if r := res.body["result"].(map[string]any); r["type"] != "session" {
		t.Fatalf("result: %s", res.raw)
	}
	want := map[string]any{"email": "ada@example.com", "company": "Acme Ltd", "customer_number": float64(42)}
	if got := h.traitsOf(ident.ID); !reflect.DeepEqual(got, want) {
		t.Fatalf("traits %v, want %v", got, want)
	}
	after, err := h.s.Q().GetIdentity(context.Background(), h.ten.ID, ident.ID)
	if err != nil || after.SchemaID != "sch_v2" || len(after.Identifiers) != 1 || !after.Identifiers[0].Verified {
		t.Fatalf("identity: %+v %v", after, err)
	}
	if len(h.auditEvents("identity.updated", ident.ID)) != 1 {
		t.Fatal("no audit event identity.updated")
	}

	// The next sign-in has no profile step.
	_, res = signInEmail(t, h, h.browser(), "ada@example.com")
	expectCompleted(t, res)
}

// TestProfileStepRegistrationValue makes sure that profile_step = registration
// shows the step after a registration only. A registration without a necessary
// trait gets the step before OathID makes the identity.
func TestProfileStepRegistrationValue(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	h.useSchema("sch_v2", profileSchemaV2, store.ProfileStepRegistration, typeSignIn)

	// A sign-in of an identity without the traits gets no step.
	_, res := signInEmail(t, h, h.browser(), "ada@example.com")
	expectCompleted(t, res)

	// A registration without the traits gets the step before the identity.
	b := h.browser()
	flowID, res := signInEmail(t, h, b, "new@example.com")
	expectProfileStep(t, res, "company", "customer_number")
	if _, err := h.s.Q().FindIdentifier(context.Background(), h.ten.ID, "email", "new@example.com"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an identity before the step: %v", err)
	}
	expectStatus(t, b.do("GET", "/v1/session", nil, nil), http.StatusUnauthorized, "unauthenticated")
	// The code is used: a code submit does not go to the code step again.
	expectStatus(t, b.submit(flowID, stepCode, map[string]any{"code": "123456"}), http.StatusConflict, "step_mismatch")

	// A value that the schema refuses makes no identity.
	res = b.submit(flowID, stepProfile, map[string]any{"traits.company": "Zephyr", "traits.customer_number": -3})
	expectStatus(t, res, http.StatusBadRequest, "")
	if _, nodes := stepOf(t, res); nodeMessageKey(nodes, "input", "traits.customer_number") != "error.traits_invalid" {
		t.Fatalf("message: %s", res.raw)
	}
	if _, err := h.s.Q().FindIdentifier(context.Background(), h.ten.ID, "email", "new@example.com"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an identity after a refused submit: %v", err)
	}
	res = b.submit(flowID, stepProfile, map[string]any{"traits.company": "Zephyr", "traits.customer_number": 7})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepPasskeyEnroll {
		t.Fatalf("step %s: %s", name, res.raw)
	}
	ident := h.identityOf("new@example.com")
	want := map[string]any{"email": "new@example.com", "company": "Zephyr", "customer_number": float64(7)}
	if got := h.traitsOf(ident.ID); !reflect.DeepEqual(got, want) || ident.SchemaID != "sch_v2" || !ident.Identifiers[0].Verified {
		t.Fatalf("identity %+v, traits %v", ident, got)
	}
	expectCompleted(t, b.submit(flowID, stepPasskeyEnroll, map[string]any{"action": "skip"}))

	// The flow data keeps no traits.
	f, err := h.s.Q().GetFlow(context.Background(), h.ten.ID, flowID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(f.Data), "Zephyr") {
		t.Fatalf("the flow data keeps the traits: %s", f.Data)
	}
}

// TestProfileStepRegistrationWithPassword makes sure that a registration with a
// password gets the profile step after the code and before the new password.
func TestProfileStepRegistrationWithPassword(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(true)
	h.useSchema("sch_v2", profileSchemaV2, "", typeSignIn, typeRegistration)
	b := h.browser()
	res := b.start(map[string]any{"type": "registration", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "new@example.com", "method": "password", "name": "New"}),
		http.StatusOK, "")
	res = b.submit(flowID, stepCode, map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusOK, "")
	expectProfileStep(t, res, "company", "customer_number")
	res = b.submit(flowID, stepProfile, map[string]any{"traits.company": "Acme", "traits.customer_number": "9"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepPasswordCreate {
		t.Fatalf("step %s: %s", name, res.raw)
	}
	res = b.submit(flowID, stepPasswordCreate, map[string]any{"password": "a long password for the test"})
	expectStatus(t, res, http.StatusOK, "")
	ident := h.identityOf("new@example.com")
	want := map[string]any{"email": "new@example.com", "name": "New", "company": "Acme", "customer_number": float64(9)}
	if got := h.traitsOf(ident.ID); !reflect.DeepEqual(got, want) {
		t.Fatalf("traits %v, want %v", got, want)
	}
	if _, hashes := h.passwordCreds(ident.ID); len(hashes) != 1 {
		t.Fatalf("password credentials: %v", hashes)
	}
}

// TestProfileStepNative makes sure that the profile step of a native sign-in gives
// the authorization code after the values.
func TestProfileStepNative(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("app@example.com")
	h.useSchema("sch_v2", profileSchemaV2, "", typeSignIn)
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "mode": "native", "client_id": "cli_app", "code_challenge": strings.Repeat("b", 43)})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "app@example.com", "method": "email_code"}), http.StatusOK, "")
	res = b.submit(flowID, stepCode, map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusOK, "")
	expectProfileStep(t, res, "company", "customer_number")
	res = b.submit(flowID, stepProfile, map[string]any{"traits.company": "Acme", "traits.customer_number": "5"})
	expectCompleted(t, res)
	if r := res.body["result"].(map[string]any); r["type"] != "authorization_code" {
		t.Fatalf("result: %s", res.raw)
	}
}

// TestProfileStepBeforeSession: the attack is a person who skips the profile step
// and uses the session. The refusal: the browser gets the session only after the
// step.
func TestProfileStepBeforeSession(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	h.useSchema("sch_v2", profileSchemaV2, "", typeSignIn)
	b := h.browser()
	flowID, res := signInEmail(t, h, b, "ada@example.com")
	expectProfileStep(t, res, "company", "customer_number")
	if strings.Contains(res.header.Get("Set-Cookie"), "oathid_session=") {
		t.Fatalf("a session cookie before the profile step: %q", res.header.Get("Set-Cookie"))
	}
	expectStatus(t, b.do("GET", "/v1/session", nil, nil), http.StatusUnauthorized, "unauthenticated")
	res = b.submit(flowID, stepProfile, map[string]any{"traits.company": "Acme", "traits.customer_number": "5"})
	expectCompleted(t, res)
	if !strings.Contains(res.header.Get("Set-Cookie"), "oathid_session=") {
		t.Fatalf("no session cookie after the profile step: %q", res.header.Get("Set-Cookie"))
	}
	ses := b.do("GET", "/v1/session", nil, nil)
	expectStatus(t, ses, http.StatusOK, "")
	if r := res.body["result"].(map[string]any); r["session_id"] != ses.body["id"] {
		t.Fatalf("result %v, session %s", r, ses.raw)
	}
	if amr := ses.body["amr"].([]any); len(amr) != 1 || amr[0] != "otp" {
		t.Fatalf("amr: %v", amr)
	}
}

// TestProfileStepIdentityDisabled makes sure that the flow fails if an administrator
// disables the identity during the profile step.
func TestProfileStepIdentityDisabled(t *testing.T) {
	h := newHarness(t)
	ident := h.createIdentity("ada@example.com")
	h.useSchema("sch_v2", profileSchemaV2, "", typeSignIn)
	b := h.browser()
	flowID, res := signInEmail(t, h, b, "ada@example.com")
	expectProfileStep(t, res, "company", "customer_number")
	ctx := context.Background()
	ident.State = "disabled"
	if err := h.s.Q().UpdateIdentity(ctx, ident, 0); err != nil {
		t.Fatal(err)
	}
	res = b.submit(flowID, stepProfile, map[string]any{"traits.company": "Acme", "traits.customer_number": "5"})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != stateFailed {
		t.Fatalf("the flow did not fail: %s", res.raw)
	}
	if _, ok := h.traitsOf(ident.ID)["company"]; ok {
		t.Fatal("the submit changed the traits")
	}
	expectStatus(t, b.do("GET", "/v1/session", nil, nil), http.StatusUnauthorized, "unauthenticated")
}

// TestProfileStepTypes makes sure that the schema of each trait gives the input type
// and the conversion of the value: a boolean gives a checkbox (no value is false), a
// number gives a text with inputmode decimal, a phone identifier gives tel, and an
// email format gives email.
func TestProfileStepTypes(t *testing.T) {
	h := newHarness(t)
	ident := h.createIdentity("ada@example.com")
	h.useSchema("sch_types", `{
		"type": "object",
		"properties": {
			"email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email"}},
			"newsletter": {"type": "boolean", "title": "Newsletter"},
			"height": {"type": "number", "exclusiveMinimum": 0},
			"mobile": {"type": "string", "x-oathid": {"identifier": "phone"}},
			"work_email": {"type": "string", "format": "email"},
			"age": {"type": ["integer", "null"]},
			"hobby": {"type": "object"}
		},
		"required": ["email", "newsletter", "height", "mobile", "work_email", "age"]
	}`, "", typeSignIn)
	b := h.browser()
	flowID, res := signInEmail(t, h, b, "ada@example.com")
	// The inputs have the sequence of the properties in the stored schema.
	nodes := expectProfileStep(t, res, "age", "height", "mobile", "newsletter", "work_email")
	for name, want := range map[string]map[string]any{
		"traits.age":        {"input_type": "text", "required": true, "attributes": map[string]any{"inputmode": "numeric"}},
		"traits.newsletter": {"input_type": "checkbox", "required": false},
		"traits.height":     {"input_type": "text", "required": true, "attributes": map[string]any{"inputmode": "decimal"}},
		"traits.mobile":     {"input_type": "tel", "required": true},
		"traits.work_email": {"input_type": "email", "required": true},
	} {
		n := nodeByName(nodes, "input", name)
		for k, v := range want {
			if !reflect.DeepEqual(n[k], v) {
				t.Fatalf("%s: %s = %v, want %v", name, k, n[k], v)
			}
		}
	}
	// A decimal comma, an email address that the format refuses, and a phone number
	// that is not valid get the message. An unchecked checkbox is no error.
	for _, c := range []struct {
		values map[string]any
		bad    []string
	}{
		{map[string]any{"traits.age": "36", "traits.height": "1,75", "traits.mobile": "+442079460000", "traits.work_email": "no address"},
			[]string{"traits.height", "traits.work_email"}},
		{map[string]any{"traits.age": "36", "traits.height": "1.75", "traits.mobile": "12", "traits.work_email": "ada@work.example"},
			[]string{"traits.mobile"}},
	} {
		res = b.submit(flowID, stepProfile, c.values)
		expectStatus(t, res, http.StatusBadRequest, "")
		_, nodes = stepOf(t, res)
		for _, n := range []string{"traits.age", "traits.newsletter", "traits.height", "traits.mobile", "traits.work_email"} {
			want := ""
			if slices.Contains(c.bad, n) {
				want = "error.traits_invalid"
			}
			if got := nodeMessageKey(nodes, "input", n); got != want {
				t.Fatalf("%v: %s has %q, want %q: %s", c.values, n, got, want, res.raw)
			}
		}
	}
	res = b.submit(flowID, stepProfile, map[string]any{"traits.age": "36", "traits.height": "1.75", "traits.mobile": "+44 20 7946 0000",
		"traits.work_email": "Ada@Work.example"})
	expectCompleted(t, res)
	want := map[string]any{"email": "ada@example.com", "newsletter": false, "height": 1.75, "mobile": "+442079460000",
		"work_email": "Ada@Work.example", "age": float64(36)}
	if got := h.traitsOf(ident.ID); !reflect.DeepEqual(got, want) {
		t.Fatalf("traits %v, want %v", got, want)
	}
	// The phone number is a new identifier: unverified, with the source person.
	idf, err := h.s.Q().FindIdentifier(context.Background(), h.ten.ID, identity.TypePhone, "+442079460000")
	if err != nil || idf.IdentityID != ident.ID || idf.Verified {
		t.Fatalf("phone identifier: %+v %v", idf, err)
	}
}

// TestProfileStepIdentifierStaysUnverified: the attack is a trait of the profile step
// that is the address of a different person. The refusal: the identifier stays
// unverified and gives no sign-in, as an identifier from a hook (record 0032, items
// 28 and 76). An email code, a sign-in link and a password (also the password of the
// attacker) with the address do not give a sign-in to the identity. A registration
// that proves the address takes it from the identity.
func TestProfileStepIdentifierStaysUnverified(t *testing.T) {
	h := newHarness(t)
	h.addWebhook("oathid.identity.updated")
	mallory := h.createIdentity("mallory@example.com")
	h.useSchema("sch_backup", `{
		"type": "object",
		"properties": {
			"email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email", "verifiable": true}},
			"backup_email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email", "verifiable": true}}
		},
		"required": ["email", "backup_email"],
		"additionalProperties": false
	}`, "", typeSignIn)
	b := h.browser()
	flowID, res := signInEmail(t, h, b, "mallory@example.com")
	nodes := expectProfileStep(t, res, "backup_email")
	if n := nodeByName(nodes, "input", "traits.backup_email"); n["input_type"] != "email" {
		t.Fatalf("backup_email: %v", n)
	}
	expectCompleted(t, b.submit(flowID, stepProfile, map[string]any{"traits.backup_email": "Victim@Example.com"}))
	ctx := context.Background()
	idf, err := h.s.Q().FindIdentifier(ctx, h.ten.ID, "email", "victim@example.com")
	if err != nil || idf.IdentityID != mallory.ID || idf.Verified {
		t.Fatalf("the identifier: %+v %v", idf, err)
	}
	if _, err := h.s.Q().FindSignInIdentifier(ctx, h.ten.ID, "email", "victim@example.com"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the identifier gives a sign-in: %v", err)
	}
	// The sign_in flow has no registration, and it has the three methods.
	h.enablePasswords(false, methodPasskey, methodEmailCode, methodMagicLink, methodPassword)
	hi := &hookIdentifiers{h: h}
	hi.expectNoCodeTo(t, typeSignIn, "victim@example.com")
	hi.expectNoCodeTo(t, typeVerification, "victim@example.com")
	hi.expectNoCodeTo(t, typeRecovery, "victim@example.com")

	// A sign-in link: no email goes to the address, and the flow does not get the
	// identity of the attacker.
	lb := h.browser()
	before := h.emailCount()
	linkFlow, _ := startLink(t, lb, "victim@example.com")
	if h.emailCount() != before {
		t.Fatalf("a sign-in link went to %s", h.newestEmail().To)
	}
	if _, d := h.readFlow(linkFlow); d.IdentityID != "" {
		t.Fatal("the flow of the sign-in link has the identity of the attacker")
	}
	expectStatus(t, lb.submit(linkFlow, stepCode, map[string]any{"code": "000000"}), http.StatusBadRequest, "")
	expectStatus(t, lb.do("GET", "/v1/session", nil, nil), http.StatusUnauthorized, "unauthenticated")

	// A password: the password of the attacker with the address gives no session.
	// With the address of the attacker, the same password gives a session.
	hash, err := password.Hash(ctx, "the password of the attacker")
	if err != nil {
		t.Fatal(err)
	}
	h.addPasswordHash(mallory.ID, hash)
	pb := h.browser()
	_, res = signInPassword(t, pb, "victim@example.com", "the password of the attacker")
	expectStatus(t, res, http.StatusBadRequest, "")
	if keys := stepMessageKeys(t, res); !slices.Equal(keys, []string{"error.password_invalid"}) {
		t.Fatalf("messages %v: %s", keys, res.raw)
	}
	expectStatus(t, pb.do("GET", "/v1/session", nil, nil), http.StatusUnauthorized, "unauthenticated")
	_, res = signInPassword(t, h.browser(), "mallory@example.com", "the password of the attacker")
	expectCompleted(t, res)

	// The victim registers with the address. The code proves the address, and the
	// address moves to the identity of the victim.
	v := h.browser()
	res = v.start(map[string]any{"type": "registration", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	regID := res.body["id"].(string)
	expectStatus(t, v.submit(regID, "identifier", map[string]any{"identifier": "victim@example.com", "method": "email_code"}), http.StatusOK, "")
	if to := h.newestEmail().To; to != "victim@example.com" {
		t.Fatalf("the code went to %s", to)
	}
	expectStatus(t, v.submit(regID, stepCode, map[string]any{"code": h.lastCode()}), http.StatusOK, "")
	victim := identityIDOf(t, v)
	if victim == mallory.ID {
		t.Fatal("the registration of the victim reached the identity of the attacker")
	}
	idf, err = h.s.Q().FindIdentifier(ctx, h.ten.ID, "email", "victim@example.com")
	if err != nil || idf.IdentityID != victim || !idf.Verified {
		t.Fatalf("the identifier of the victim: %+v %v", idf, err)
	}
	if _, ok := h.traitsOf(mallory.ID)["backup_email"]; ok {
		t.Fatalf("the traits of the attacker keep the address: %v", h.traitsOf(mallory.ID))
	}
	evs := h.auditEvents("identifier.removed", mallory.ID)
	if len(evs) != 1 {
		t.Fatalf("audit events: %+v", evs)
	}
	var details map[string]any
	if err := json.Unmarshal(evs[0].Details, &details); err != nil || details["source"] != store.IdentifierSourcePerson {
		t.Fatalf("audit details: %s %v", evs[0].Details, err)
	}
	if h.eventCount("oathid.identity.updated", mallory.ID) != 2 {
		t.Fatal("no oathid.identity.updated event for the removal")
	}
}

// TestProfileStepNotPossible makes sure that the profile step does not occur if no
// value can make the traits valid, or if the schema changes the identifiers of the
// identity. The sign-in continues.
func TestProfileStepNotPossible(t *testing.T) {
	for _, c := range []struct {
		name   string
		person string
		schema string
	}{
		{"a trait that the schema refuses", "Ada", `{
			"type": "object",
			"properties": {
				"email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email"}},
				"company": {"type": "string"}
			},
			"required": ["email", "company"],
			"additionalProperties": false
		}`},
		{"no identifier", "Ada", `{
			"type": "object",
			"properties": {
				"email": {"type": "string"},
				"name": {"type": "string"},
				"company": {"type": "string"}
			},
			"required": ["email", "company"]
		}`},
		// The name becomes an identifier. A different identity can have the address.
		{"a new identifier", "ada.lovelace@example.com", `{
			"type": "object",
			"properties": {
				"email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email"}},
				"name": {"type": "string", "x-oathid": {"identifier": "email"}},
				"company": {"type": "string"}
			},
			"required": ["email", "company"]
		}`},
		{"a necessary object", "Ada", `{
			"type": "object",
			"properties": {
				"email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email"}},
				"name": {"type": "string"},
				"address": {"type": ["object", "null"]}
			},
			"required": ["email", "address"]
		}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			ident := h.createIdentity("ada@example.com")
			ctx := context.Background()
			ident.Traits = json.RawMessage(`{"email": "ada@example.com", "name": "` + c.person + `"}`)
			if err := h.s.Tx(ctx, func(q *store.Q) error {
				return identity.Update(ctx, q, ident, ident.Version, store.IdentifierSourceAdmin)
			}); err != nil {
				t.Fatal(err)
			}
			h.useSchema("sch_other", c.schema, "", typeSignIn)
			_, res := signInEmail(t, h, h.browser(), "ada@example.com")
			expectCompleted(t, res)
		})
	}
}

// TestProfileStepHookGivesTrait makes sure that the before_registration hook can
// give a necessary trait: the profile step shows only the other traits. The hook
// gets one call for each registration, and it does not see the values of the step.
func TestProfileStepHookGivesTrait(t *testing.T) {
	h := newHarness(t)
	h.useSchema("sch_v2", profileSchemaV2, "", typeSignIn)
	var calls atomic.Int32
	var reply atomic.Value
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(reply.Load().(string)))
	}))
	t.Cleanup(hook.Close)
	h.ten.Settings.Hooks.BeforeRegistration = &store.HookConfig{URL: hook.URL, TimeoutMS: 2000}

	// The hook gives the two traits: no profile step.
	reply.Store(`{"action":"allow","traits":{"email":"one@example.com","company":"Hook Ltd","customer_number":11}}`)
	b := h.browser()
	_, res := signInEmail(t, h, b, "one@example.com")
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepPasskeyEnroll || calls.Load() != 1 {
		t.Fatalf("step %s, %d hook calls: %s", name, calls.Load(), res.raw)
	}
	if got := h.traitsOf(h.identityOf("one@example.com").ID)["company"]; got != "Hook Ltd" {
		t.Fatalf("company %v", got)
	}

	// The hook gives the company: the step asks for the customer number only.
	reply.Store(`{"action":"allow","traits":{"email":"two@example.com","company":"Hook Ltd"}}`)
	b = h.browser()
	flowID, res := signInEmail(t, h, b, "two@example.com")
	expectProfileStep(t, res, "customer_number")
	res = b.submit(flowID, stepProfile, map[string]any{"traits.customer_number": "12"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepPasskeyEnroll || calls.Load() != 2 {
		t.Fatalf("step %s, %d hook calls: %s", name, calls.Load(), res.raw)
	}
	ident := h.identityOf("two@example.com")
	want := map[string]any{"email": "two@example.com", "company": "Hook Ltd", "customer_number": float64(12)}
	if got := h.traitsOf(ident.ID); !reflect.DeepEqual(got, want) {
		t.Fatalf("traits %v, want %v", got, want)
	}

	// A refusal of the hook comes before the profile step.
	reply.Store(`{"action":"deny","message":{"key":"error.custom","text":"No."}}`)
	b = h.browser()
	res = b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID = res.body["id"].(string)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "three@example.com", "method": "email_code"}), http.StatusOK, "")
	res = b.submit(flowID, stepCode, map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusBadRequest, "")
	if name, _ := stepOf(t, res); name != stepCode || stepMessageKey(res) != "error.custom" {
		t.Fatalf("step %s: %s", name, res.raw)
	}
}

// TestProfileStepMagicLinkRegistration makes sure that a registration through a
// sign-in link uses the path of a registration with a code. The hook runs one time,
// after the link. Then the profile step comes before the identity, in the browser
// that opened the link. The identity and the session come after the step, and the
// factor has the method magic_link.
func TestProfileStepMagicLinkRegistration(t *testing.T) {
	h := newHarness(t)
	h.enableLinks(true)
	h.useSchema("sch_v2", profileSchemaV2, "", typeSignIn)
	var calls atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"action":"allow","traits":{"email":"new@example.com","company":"Hook Ltd"}}`))
	}))
	t.Cleanup(hook.Close)
	h.ten.Settings.Hooks.BeforeRegistration = &store.HookConfig{URL: hook.URL, TimeoutMS: 2000}

	first := h.browser()
	flowID, _ := startLink(t, first, "new@example.com")
	token, _ := h.lastLink()
	if calls.Load() != 0 {
		t.Fatal("the hook ran before the proof")
	}
	second := h.browser()
	res := second.confirm(token)
	expectStatus(t, res, http.StatusOK, "")
	if res.body["flow_id"] != flowID || calls.Load() != 1 {
		t.Fatalf("confirm, %d hook calls: %s", calls.Load(), res.raw)
	}
	if strings.Contains(strings.Join(res.header.Values("Set-Cookie"), "\n"), "oathid_session=") {
		t.Fatalf("a session cookie before the profile step: %v", res.header)
	}
	if _, err := h.s.Q().FindIdentifier(context.Background(), h.ten.ID, "email", "new@example.com"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an identity before the step: %v", err)
	}
	got := second.do("GET", "/v1/flows/"+flowID, nil, nil)
	expectStatus(t, got, http.StatusOK, "")
	expectProfileStep(t, got, "customer_number")
	expectGone(t, second.confirm(token), true)
	expectStatus(t, first.do("GET", "/v1/flows/"+flowID, nil, nil), http.StatusForbidden, "forbidden")

	second.csrf = got.body["csrf_token"].(string)
	res = second.submit(flowID, stepProfile, map[string]any{"traits.customer_number": "12"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepPasskeyEnroll || calls.Load() != 1 {
		t.Fatalf("step %s, %d hook calls: %s", name, calls.Load(), res.raw)
	}
	if !strings.Contains(strings.Join(res.header.Values("Set-Cookie"), "\n"), "oathid_session=") {
		t.Fatalf("no session cookie after the profile step: %v", res.header)
	}
	ident := h.identityOf("new@example.com")
	want := map[string]any{"email": "new@example.com", "company": "Hook Ltd", "customer_number": float64(12)}
	if got := h.traitsOf(ident.ID); !reflect.DeepEqual(got, want) || ident.SchemaID != "sch_v2" || len(ident.Identifiers) != 1 ||
		!ident.Identifiers[0].Verified {
		t.Fatalf("identity %+v, traits %v", ident, got)
	}
	if _, d := h.readFlow(flowID); !d.Registered || !slices.Equal(d.Auth.methods(), []string{methodMagicLink}) {
		t.Fatalf("flow data: registered %v methods %v", d.Registered, d.Auth.methods())
	}
	res = second.submit(flowID, stepPasskeyEnroll, map[string]any{"action": "skip"})
	expectCompleted(t, res)
	s, err := h.s.Q().GetSession(context.Background(), h.ten.ID, res.body["result"].(map[string]any)["session_id"].(string))
	if err != nil || s.IdentityID != ident.ID || !slices.Equal(s.Methods, []string{methodMagicLink}) || !slices.Equal(s.AMR, []string{"otp"}) {
		t.Fatalf("session %+v: %v", s, err)
	}
}

// TestProfileStepMagicLinkSignIn makes sure that a sign-in through a sign-in link
// gets the profile step before the session, as a sign-in with a code. The confirm of
// the link gives no session. The browser that opened the link gets the session after
// the step.
func TestProfileStepMagicLinkSignIn(t *testing.T) {
	h := newHarness(t)
	h.enableLinks(false)
	ident := h.createIdentity("ada@example.com")
	h.useSchema("sch_v2", profileSchemaV2, "", typeSignIn)
	first := h.browser()
	flowID, _ := startLink(t, first, "ada@example.com")
	token, _ := h.lastLink()

	second := h.browser()
	res := second.confirm(token)
	expectStatus(t, res, http.StatusOK, "")
	if res.body["flow_id"] != flowID {
		t.Fatalf("confirm: %s", res.raw)
	}
	cookies := strings.Join(res.header.Values("Set-Cookie"), "\n")
	if !strings.Contains(cookies, "oathid_flow=") || strings.Contains(cookies, "oathid_session=") {
		t.Fatalf("confirm cookies: %s", cookies)
	}
	expectStatus(t, second.do("GET", "/v1/session", nil, nil), http.StatusUnauthorized, "unauthenticated")
	got := second.do("GET", "/v1/flows/"+flowID, nil, nil)
	expectStatus(t, got, http.StatusOK, "")
	expectProfileStep(t, got, "company", "customer_number")
	expectGone(t, second.confirm(token), true)

	second.csrf = got.body["csrf_token"].(string)
	res = second.submit(flowID, stepProfile, map[string]any{"traits.company": "Acme", "traits.customer_number": "5"})
	expectCompleted(t, res)
	if !strings.Contains(strings.Join(res.header.Values("Set-Cookie"), "\n"), "oathid_session=") {
		t.Fatalf("no session cookie after the profile step: %v", res.header)
	}
	ses := second.do("GET", "/v1/session", nil, nil)
	expectStatus(t, ses, http.StatusOK, "")
	s, err := h.s.Q().GetSession(context.Background(), h.ten.ID, res.body["result"].(map[string]any)["session_id"].(string))
	if err != nil || s.ID != ses.body["id"] || s.IdentityID != ident.ID || !slices.Equal(s.Methods, []string{methodMagicLink}) ||
		!slices.Equal(s.AMR, []string{"otp"}) {
		t.Fatalf("session %+v: %v", s, err)
	}
	want := map[string]any{"email": "ada@example.com", "company": "Acme", "customer_number": float64(5)}
	if got := h.traitsOf(ident.ID); !reflect.DeepEqual(got, want) {
		t.Fatalf("traits %v, want %v", got, want)
	}
	if res := first.do("GET", "/v1/session", nil, nil); res.status == http.StatusOK {
		t.Fatal("the first browser has a session")
	}
}

// TestProfileStepMigratedIdentity makes sure that an identity from the
// migrate_credential hook gets the profile step at a sign-in, as each identity does.
// The tenant adds a necessary trait after the migration. The next sign-in with the
// password shows the step before the session, and the hook gets no call. The
// identifier keeps its source import.
func TestProfileStepMigratedIdentity(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(true)
	lh := h.useMigrateHook("fail_closed", map[string]string{"legacy@example.com": legacyPassword})
	_, res := signInPassword(t, h.browser(), "legacy@example.com", legacyPassword)
	expectCompleted(t, res)
	ident := h.identityOf("legacy@example.com")

	h.useSchema("sch_v2", profileSchemaV2, "", typeSignIn)
	b := h.browser()
	flowID, res := signInPassword(t, b, "legacy@example.com", legacyPassword)
	expectStatus(t, res, http.StatusOK, "")
	expectProfileStep(t, res, "company", "customer_number")
	if strings.Contains(strings.Join(res.header.Values("Set-Cookie"), "\n"), "oathid_session=") || lh.calls.Load() != 1 {
		t.Fatalf("a session cookie before the profile step, or %d hook calls: %v", lh.calls.Load(), res.header)
	}
	expectStatus(t, b.do("GET", "/v1/session", nil, nil), http.StatusUnauthorized, "unauthenticated")
	res = b.submit(flowID, stepProfile, map[string]any{"traits.company": "Legacy Ltd", "traits.customer_number": "3"})
	expectCompleted(t, res)
	if r := res.body["result"].(map[string]any); r["type"] != "session" {
		t.Fatalf("result: %s", res.raw)
	}
	expectStatus(t, b.do("GET", "/v1/session", nil, nil), http.StatusOK, "")
	want := map[string]any{"email": "legacy@example.com", "name": "Legacy Person", "company": "Legacy Ltd", "customer_number": float64(3)}
	if got := h.traitsOf(ident.ID); !reflect.DeepEqual(got, want) {
		t.Fatalf("traits %v, want %v", got, want)
	}
	if got := h.identifierState("email", "legacy@example.com"); !reflect.DeepEqual(got, map[string]string{"legacy@example.com": "verified import"}) {
		t.Fatalf("identifiers %v", got)
	}
	if after := h.identityOf("legacy@example.com"); after.ID != ident.ID || after.SchemaID != "sch_v2" || lh.calls.Load() != 1 {
		t.Fatalf("identity %+v, %d hook calls", after, lh.calls.Load())
	}
}

// TestProfileStepMigrateNotFound makes sure that the registration after the result
// not_found of the migrate_credential hook uses the path of each registration. The
// before_registration hook runs one time, after the code. The profile step comes
// before the password_create step and before the identity.
func TestProfileStepMigrateNotFound(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(true)
	lh := h.useMigrateHook("fail_closed", map[string]string{})
	h.useSchema("sch_v2", profileSchemaV2, "", typeSignIn)
	var calls atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"action":"allow","traits":{"email":"new@example.com","company":"Hook Ltd"}}`))
	}))
	t.Cleanup(hook.Close)
	h.ten.Settings.Hooks.BeforeRegistration = &store.HookConfig{URL: hook.URL, TimeoutMS: 2000}

	b := h.browser()
	flowID, _ := startPassword(t, b, "new@example.com")
	res := b.submit(flowID, stepPassword, map[string]any{"password": legacyPassword})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepCode || lh.calls.Load() != 1 || calls.Load() != 0 {
		t.Fatalf("step %s, %d migrate calls, %d before_registration calls: %s", name, lh.calls.Load(), calls.Load(), res.raw)
	}
	res = b.submit(flowID, stepCode, map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusOK, "")
	expectProfileStep(t, res, "customer_number")
	if calls.Load() != 1 || h.identityCount() != 0 {
		t.Fatalf("%d before_registration calls, %d identities", calls.Load(), h.identityCount())
	}
	res = b.submit(flowID, stepProfile, map[string]any{"traits.customer_number": "21"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepPasswordCreate || h.identityCount() != 0 {
		t.Fatalf("step %s, %d identities: %s", name, h.identityCount(), res.raw)
	}
	res = b.submit(flowID, stepPasswordCreate, map[string]any{"password": "a new password of the person"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepPasskeyEnroll || calls.Load() != 1 || lh.calls.Load() != 1 {
		t.Fatalf("step %s, %d migrate calls, %d before_registration calls: %s", name, lh.calls.Load(), calls.Load(), res.raw)
	}
	ident := h.identityOf("new@example.com")
	want := map[string]any{"email": "new@example.com", "company": "Hook Ltd", "customer_number": float64(21)}
	if got := h.traitsOf(ident.ID); !reflect.DeepEqual(got, want) || ident.SchemaID != "sch_v2" || len(ident.Identifiers) != 1 ||
		!ident.Identifiers[0].Verified {
		t.Fatalf("identity %+v, traits %v", ident, got)
	}
	// The identity has the new password, not the password of the password step.
	_, hashes := h.passwordCreds(ident.ID)
	if len(hashes) != 1 {
		t.Fatalf("password credentials: %v", hashes)
	}
	for pw, want := range map[string]bool{"a new password of the person": true, legacyPassword: false} {
		if ok, err := password.Verify(context.Background(), pw, hashes[0]); err != nil || ok != want {
			t.Fatalf("password %q: %v %v", pw, ok, err)
		}
	}
	if n := h.passwordFailures(flowID); n != 0 {
		t.Fatalf("%d password failures", n)
	}
}

// TestProfileStepEmptyTrait makes sure that an empty string and null are no value of
// a necessary trait.
func TestProfileStepEmptyTrait(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	var ident *store.Identity
	if err := h.s.Tx(ctx, func(q *store.Q) error {
		var err error
		ident, err = identity.Create(ctx, q, h.ten.ID, identity.CreateParams{SchemaID: store.DefaultSchemaID,
			Traits: json.RawMessage(`{"email": "ada@example.com", "name": ""}`), Verified: []identity.IdentifierRef{{Type: "email", Value: "ada@example.com"}}})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	h.useSchema("sch_name", `{
		"type": "object",
		"properties": {
			"email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email"}},
			"name": {"type": ["string", "null"], "title": "Full name"}
		},
		"required": ["email", "name"]
	}`, "", typeSignIn)
	b := h.browser()
	flowID, res := signInEmail(t, h, b, "ada@example.com")
	nodes := expectProfileStep(t, res, "name")
	if n := nodeByName(nodes, "input", "traits.name"); n["input_type"] != "text" ||
		!reflect.DeepEqual(n["label"], map[string]any{"key": "field.name", "text": "Full name"}) {
		t.Fatalf("traits.name: %v", n)
	}
	expectCompleted(t, b.submit(flowID, stepProfile, map[string]any{"traits.name": "Ada"}))
	if got := h.traitsOf(ident.ID)["name"]; got != "Ada" {
		t.Fatalf("name %v", got)
	}
}

// TestProfileValue makes sure that the text of a number or an integer trait becomes a
// number only in the form of record 0032, item 68: an optional minus sign, digits
// and an optional decimal point with digits, and an integer in the safe range.
func TestProfileValue(t *testing.T) {
	num := identity.Property{Name: "n", Type: "number"}
	integer := identity.Property{Name: "i", Type: "integer"}
	boolean := identity.Property{Name: "b", Type: "boolean"}
	text := identity.Property{Name: "s", Type: "string"}
	for _, c := range []struct {
		p     identity.Property
		raw   string
		found bool
		want  any
		ok    bool
	}{
		{num, `"1.75"`, true, 1.75, true},
		{num, `"-12"`, true, float64(-12), true},
		{num, `" 007.50 "`, true, 7.5, true},
		{num, `1.25`, true, 1.25, true},
		{num, `"1,75"`, true, nil, false},
		{num, `"1e3"`, true, nil, false},
		{num, `1e3`, true, nil, false},
		{num, `".5"`, true, nil, false},
		{num, `"5."`, true, nil, false},
		{num, `"+5"`, true, nil, false},
		{num, `"0x10"`, true, nil, false},
		{num, `"1 000"`, true, nil, false},
		{num, `"` + strings.Repeat("9", 400) + `"`, true, nil, false},
		{num, `""`, true, nil, true},
		{num, `null`, true, nil, true},
		{num, `true`, true, nil, false},
		{num, ``, false, nil, true},
		{integer, `"42"`, true, int64(42), true},
		{integer, `42`, true, int64(42), true},
		{integer, `"-9007199254740991"`, true, int64(-9007199254740991), true},
		{integer, `"9007199254740991"`, true, int64(9007199254740991), true},
		{integer, `"9007199254740992"`, true, nil, false},
		{integer, `"-9007199254740992"`, true, nil, false},
		{integer, `"99999999999999999999"`, true, nil, false},
		{integer, `"1.0"`, true, nil, false},
		{integer, `1.5`, true, nil, false},
		{integer, `"12a"`, true, nil, false},
		{boolean, ``, false, false, true},
		{boolean, `true`, true, true, true},
		{boolean, `false`, true, false, true},
		{boolean, `"on"`, true, true, true},
		{boolean, `"true"`, true, true, true},
		{boolean, `"false"`, true, false, true},
		{boolean, `"yes"`, true, nil, false},
		{boolean, `1`, true, nil, false},
		{text, `" Ada "`, true, "Ada", true},
		{text, `""`, true, nil, true},
		{text, `5`, true, nil, false},
		{text, `{}`, true, nil, false},
	} {
		got, ok := profileValue(c.p, json.RawMessage(c.raw), c.found)
		if ok != c.ok || got != c.want {
			t.Errorf("%s %s (found %v): %v %v, want %v %v", c.p.Type, c.raw, c.found, got, ok, c.want, c.ok)
		}
	}
}
