package flow

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/store"
)

// phoneEmailSchema is phoneSchema with a necessary email address and phone number.
// An identity with only a phone number gets the profile step for the email address.
const phoneEmailSchema = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "properties": {
    "email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email", "verifiable": true}},
    "mobile": {"type": "string", "x-oathid": {"identifier": "phone", "verifiable": true}},
    "name": {"type": "string", "maxLength": 200}
  },
  "required": ["email", "mobile"],
  "additionalProperties": false
}`

// The email address of the address tests.
const addressEmail = "other@example.com"

// emailsTo returns the number of emails in the outbox to the address.
func (h *harness) emailsTo(address string) int {
	h.t.Helper()
	es, err := h.s.Q().ListOutbox(context.Background(), h.ten.ID, store.OutboxEmail, 1000)
	if err != nil {
		h.t.Fatal(err)
	}
	n := 0
	for _, e := range es {
		var m outboxEmail
		if err := json.Unmarshal(e.Payload, &m); err != nil {
			h.t.Fatal(err)
		}
		if m.To == address {
			n++
		}
	}
	return n
}

// expectEmailIdentifier makes sure that the identity of the browser has the email
// identifier addressEmail with the verified state and the source.
func expectEmailIdentifier(t *testing.T, h *harness, b *browser, verified bool, source string) {
	t.Helper()
	ident, err := h.s.Q().GetIdentity(context.Background(), h.ten.ID, identityIDOf(t, b))
	if err != nil {
		t.Fatal(err)
	}
	for _, idf := range ident.Identifiers {
		if idf.Type == "email" && idf.Value == addressEmail && idf.Verified == verified && idf.Source == source {
			return
		}
	}
	t.Fatalf("the identifiers: %+v", ident.Identifiers)
}

// smsSignIn signs in with an SMS code to phoneGB in the browser b, and returns the
// response of the code.
func smsSignIn(t *testing.T, h *harness, b *browser) (string, result) {
	t.Helper()
	flowID, res := startSMS(t, b, typeSignIn, phoneGB)
	expectStatus(t, res, http.StatusOK, "")
	return flowID, b.submit(flowID, "code", map[string]any{"code": h.lastSMSCode(phoneGB)})
}

// TestAddressOfTheIdentity makes sure that the notices of an identity go only to an
// owned email address (store.Identifier.Owned). Its email codes go only to a
// verified email address (proof.go). The identity has a verified phone number and
// the email address addressEmail:
//   - An unverified address from the profile step (source person) or from the
//     before_registration hook (source hook) gets no code and no notice. The steps
//     second_factor (after an SMS code) and step_up (in the flow settings) do not
//     offer the email code. A change of the email address sends no notice to that
//     address.
//   - An unverified address from an operator (source admin) gets the notice, but
//     no code: a code to an unverified address is not a factor.
//   - A verified address gets the codes and the notice, as before.
func TestAddressOfTheIdentity(t *testing.T) {
	for _, c := range []struct {
		name string
		// setup makes the identity and returns a browser with its session.
		setup func(t *testing.T, h *harness) *browser
		// gets tells that addressEmail gets the codes, and notices that it gets the
		// notices.
		gets, notices bool
	}{
		{"profile step", func(t *testing.T, h *harness) *browser {
			h.enableSMS([]string{"GB"}, false, methodPasskey, methodEmailCode, methodSMSCode)
			h.createPhoneIdentity(map[string]any{"mobile": phoneGB}, true)
			h.useSchema("sch_phone_email", phoneEmailSchema, "", typeSignIn)
			b := h.browser()
			flowID, res := smsSignIn(t, h, b)
			expectProfileStep(t, res, "email")
			expectCompleted(t, b.submit(flowID, stepProfile, map[string]any{"traits.email": addressEmail}))
			expectEmailIdentifier(t, h, b, false, store.IdentifierSourcePerson)
			return b
		}, false, false},
		{"hook", func(t *testing.T, h *harness) *browser {
			h.enableSMS([]string{"GB"}, true, methodPasskey, methodEmailCode, methodSMSCode)
			hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"action":"allow","traits":{"mobile":"` + phoneGB + `","email":"` + addressEmail + `"}}`))
			}))
			t.Cleanup(hook.Close)
			h.ten.Settings.Hooks.BeforeRegistration = &store.HookConfig{URL: hook.URL, TimeoutMS: 2000}
			b := h.browser()
			flowID, res := smsSignIn(t, h, b)
			expectStatus(t, res, http.StatusOK, "")
			if name, _ := stepOf(t, res); name == stepPasskeyEnroll {
				res = b.submit(flowID, stepPasskeyEnroll, map[string]any{"action": "skip"})
			}
			expectCompleted(t, res)
			h.ten.Settings.Hooks.BeforeRegistration = nil
			expectEmailIdentifier(t, h, b, false, store.IdentifierSourceHook)
			return b
		}, false, false},
		{"verified", func(t *testing.T, h *harness) *browser {
			h.enableSMS([]string{"GB"}, false, methodPasskey, methodEmailCode, methodSMSCode)
			h.createPhoneIdentity(map[string]any{"mobile": phoneGB, "email": addressEmail}, true)
			b := h.browser()
			_, res := smsSignIn(t, h, b)
			expectCompleted(t, res)
			expectEmailIdentifier(t, h, b, true, "")
			return b
		}, true, true},
		{"operator", func(t *testing.T, h *harness) *browser {
			h.enableSMS([]string{"GB"}, false, methodPasskey, methodEmailCode, methodSMSCode)
			h.createPhoneIdentity(map[string]any{"mobile": phoneGB, "email": addressEmail}, false)
			if _, err := h.s.Pool().Exec(context.Background(), `UPDATE identifiers SET source = 'admin' WHERE tenant_id = $1
				AND value = $2`, h.ten.ID, addressEmail); err != nil {
				t.Fatal(err)
			}
			// The identity has no credential and no verified identifier: the SMS code
			// alone signs in, and proves the phone number (proof.go).
			b := h.browser()
			_, res := smsSignIn(t, h, b)
			expectCompleted(t, res)
			expectEmailIdentifier(t, h, b, false, store.IdentifierSourceAdmin)
			return b
		}, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			auth := &softAuthenticator{rpID: "localhost", origin: "http://localhost:8000"}
			b := c.setup(t, h)
			addPasskey(t, b, auth)

			// The choice step after an SMS code, for AAL2.
			b2 := h.browser()
			res := b2.start(map[string]any{"type": "sign_in", "client_id": "cli_app", "acr_values": "urn:oathid:aal2"})
			expectStatus(t, res, http.StatusCreated, "")
			flowID := res.body["id"].(string)
			expectStatus(t, b2.submit(flowID, "identifier", map[string]any{"identifier": phoneGB, "method": "sms_code"}), http.StatusOK, "")
			res = b2.submit(flowID, "code", map[string]any{"code": h.lastSMSCode(phoneGB)})
			expectStatus(t, res, http.StatusOK, "")
			name, nodes := stepOf(t, res)
			if name != stepSecondFactor || nodeByName(nodes, "passkey", "passkey") == nil {
				t.Fatalf("second factor: %s", res.raw)
			}
			if got := buttonWith(nodes, "method", "email_code") != nil; got != c.gets {
				t.Fatalf("the choice step offers the email code: %v, want %v: %s", got, c.gets, res.raw)
			}
			res = b2.submit(flowID, "second_factor", map[string]any{"method": "email_code"})
			if c.gets {
				expectStatus(t, res, http.StatusOK, "")
				if to := h.newestEmail().To; to != addressEmail {
					t.Fatalf("the email code went to %s", to)
				}
			} else {
				expectStatus(t, res, http.StatusBadRequest, "validation_failed")
			}

			// The flow settings: a change of the email address after the step step_up.
			if !c.notices {
				// The address of the identity is taken, also without the codes.
				flowID, _ := startSettings(t, b)
				res := b.submit(flowID, "settings", map[string]any{"action": "change_email", "email": addressEmail})
				expectStatus(t, res, http.StatusBadRequest, "")
				if _, nodes := stepOf(t, res); nodeMessageKey(nodes, "input", "email") != "error.email_taken" {
					t.Fatalf("a change to the address of the identity: %s", res.raw)
				}
			}
			makeStale(t, h, b)
			flowID, _ = startSettings(t, b)
			res = b.submit(flowID, "settings", map[string]any{"action": "change_email", "email": "new@example.com"})
			expectStatus(t, res, http.StatusOK, "")
			name, nodes = stepOf(t, res)
			if name != stepStepUp {
				t.Fatalf("no step_up step: %s", res.raw)
			}
			if got := buttonWith(nodes, "method", "email_code") != nil; got != c.gets {
				t.Fatalf("the step_up step offers the email code: %v, want %v: %s", got, c.gets, res.raw)
			}
			if c.gets {
				expectStatus(t, b.submit(flowID, stepStepUp, map[string]any{"method": "email_code"}), http.StatusOK, "")
				if to := h.newestEmail().To; to != addressEmail {
					t.Fatalf("the step-up code went to %s", to)
				}
				expectStatus(t, b.submit(flowID, stepCode, map[string]any{"code": h.lastCode()}), http.StatusOK, "")
			} else {
				expectStatus(t, b.submit(flowID, stepStepUp, map[string]any{"method": "email_code"}), http.StatusBadRequest, "validation_failed")
				opts := nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any)
				expectStatus(t, b.submit(flowID, stepStepUp, map[string]any{"passkey": auth.get(t, opts)}), http.StatusOK, "")
			}
			mail := h.newestEmail()
			if mail.To != "new@example.com" {
				t.Fatalf("the code of the new address went to %s", mail.To)
			}
			expectSettingsMessage(t, b.submit(flowID, stepCode, map[string]any{"code": mail.Code}), http.StatusOK, "success.email_changed")
			if c.notices {
				if to := h.newestEmail().To; to != addressEmail {
					t.Fatalf("the notice of the email change went to %s", to)
				}
			} else if n := h.emailsTo(addressEmail); n != 0 {
				t.Fatalf("emails to %s: %d", addressEmail, n)
			}
		})
	}
}

// TestUnprovedPhoneIsNoSignInMethod makes sure that an unverified phone number from
// the profile step (source person) is not a sign-in method in the flow settings.
// The identity has a passkey, and the sign_in flow has the methods passkey and
// sms_code. The removal of the passkey is the removal of the last sign-in method,
// thus the flow refuses it. After the proof of the phone number, the flow removes
// the passkey.
func TestUnprovedPhoneIsNoSignInMethod(t *testing.T) {
	h := newHarness(t)
	h.enableSMS([]string{"GB"}, false, methodPasskey, methodEmailCode, methodSMSCode)
	h.createPhoneIdentity(map[string]any{"email": "ada@example.com"}, true)
	h.useSchema("sch_phone_email", phoneEmailSchema, "", typeSignIn)
	b := h.browser()
	flowID, res := signInEmail(t, h, b, "ada@example.com")
	expectProfileStep(t, res, "mobile")
	expectCompleted(t, b.submit(flowID, stepProfile, map[string]any{"traits.mobile": phoneGB}))
	ctx := context.Background()
	identityID := identityIDOf(t, b)
	ident, err := h.s.Q().GetIdentity(ctx, h.ten.ID, identityID)
	if err != nil {
		t.Fatal(err)
	}
	var phone *store.Identifier
	for i := range ident.Identifiers {
		if ident.Identifiers[i].Type == "phone" && ident.Identifiers[i].Value == phoneGB {
			phone = &ident.Identifiers[i]
			break
		}
	}
	if phone == nil || phone.Verified || phone.Source != store.IdentifierSourcePerson {
		t.Fatalf("the identifiers: %+v", ident.Identifiers)
	}
	addPasskey(t, b, &softAuthenticator{rpID: "localhost", origin: "http://localhost:8000"})
	creds, err := h.s.Q().ListCredentials(ctx, h.ten.ID, identityID)
	if err != nil || len(creds) != 1 {
		t.Fatalf("credentials %v %v", creds, err)
	}
	// The email code is not a sign-in method. The other values of the flow
	// definition stay.
	def, err := h.s.Q().GetFlowDefinition(ctx, h.ten.ID, typeSignIn)
	if err != nil {
		t.Fatal(err)
	}
	def.Definition.Methods = []string{methodPasskey, methodSMSCode}
	if err := h.s.Q().PutFlowDefinition(ctx, def, def.Version); err != nil {
		t.Fatal(err)
	}
	remove := func() result {
		t.Helper()
		flowID, _ := startSettings(t, b)
		return b.submit(flowID, "settings", map[string]any{"remove_credential": creds[0].ID})
	}
	res = remove()
	expectStatus(t, res, http.StatusBadRequest, "")
	if key, _ := stepMessage(t, res); key != "error.last_method" {
		t.Fatalf("the removal of the last method: %s", res.raw)
	}
	if got, err := h.s.Q().ListCredentials(ctx, h.ten.ID, identityID); err != nil || len(got) != 1 {
		t.Fatalf("credentials after the refusal %v %v", got, err)
	}
	if err := h.s.Q().SetIdentifierVerified(ctx, h.ten.ID, identityID, "phone", phoneGB, time.Now()); err != nil {
		t.Fatal(err)
	}
	res = remove()
	expectStatus(t, res, http.StatusOK, "")
	if key, _ := stepMessage(t, res); key != "success.credential_removed" {
		t.Fatalf("the removal after the proof: %s", res.raw)
	}
}
