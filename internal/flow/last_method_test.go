package flow

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/password"
	"github.com/oathid/oathid/internal/store"
)

// The tests of the last sign-in method in the flow type `settings` (issue #218). The
// flow refuses the removal of a passkey or a password that can sign in, if no other
// method can sign in (error.last_method). The flow removes a passkey or a password
// that cannot sign in (record 0032, item 79).

// createHookEmailIdentity makes an identity of the phone schema with the password
// "the correct password". It has the verified phone number phoneGB and the
// unverified email address addressEmail from a hook.
func createHookEmailIdentity(t *testing.T, h *harness) *store.Identity {
	t.Helper()
	ctx := context.Background()
	raw, err := json.Marshal(map[string]any{"mobile": phoneGB, "email": addressEmail})
	if err != nil {
		t.Fatal(err)
	}
	var ident *store.Identity
	if err := h.s.Tx(ctx, func(q *store.Q) error {
		ident, err = identity.Create(ctx, q, h.ten.ID, identity.CreateParams{SchemaID: "sch_phone", Traits: raw,
			Verified: []identity.IdentifierRef{{Type: identity.TypePhone, Value: phoneGB}},
			Sources:  map[identity.IdentifierRef]string{{Type: identity.TypeEmail, Value: addressEmail}: store.IdentifierSourceHook}})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	hash, err := password.Hash(ctx, "the correct password")
	if err != nil {
		t.Fatal(err)
	}
	h.addPasswordHash(ident.ID, hash)
	return ident
}

// lastMethodSession signs in a new browser with the identifier: an SMS code to a
// phone number, else an email code. Then it adds a passkey. It returns the browser
// and the ID of the passkey.
func lastMethodSession(t *testing.T, h *harness, identifier string) (*browser, string) {
	t.Helper()
	b := h.browser()
	if strings.HasPrefix(identifier, "+") {
		flowID, res := startSMS(t, b, typeSignIn, identifier)
		expectStatus(t, res, http.StatusOK, "")
		expectCompleted(t, b.submit(flowID, stepCode, map[string]any{"code": h.lastSMSCode(identifier)}))
	} else {
		_, res := signInEmail(t, h, b, identifier)
		expectCompleted(t, res)
	}
	addPasskey(t, b, &softAuthenticator{rpID: "localhost", origin: "http://localhost:8000"})
	creds, err := h.s.Q().ListCredentials(context.Background(), h.ten.ID, identityIDOf(t, b))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range creds {
		if c.Type == store.CredentialPasskey {
			return b, c.ID
		}
	}
	t.Fatalf("no passkey: %+v", creds)
	return nil, ""
}

// setTraits sets the traits of the identity, as an update through the Admin API or
// a hook. A new identifier gets the source.
func (h *harness) setTraits(identityID string, traits map[string]any, source string) {
	h.t.Helper()
	raw, err := json.Marshal(traits)
	if err != nil {
		h.t.Fatal(err)
	}
	ctx := context.Background()
	if err := h.s.Tx(ctx, func(q *store.Q) error {
		ident, err := q.GetIdentityForUpdate(ctx, h.ten.ID, identityID)
		if err != nil {
			return err
		}
		ident.Traits = raw
		return identity.Update(ctx, q, ident, ident.Version, source)
	}); err != nil {
		h.t.Fatal(err)
	}
}

// verifyIdentifier gives the identifier of the identity the verified state.
func (h *harness) verifyIdentifier(identityID, typ, value string) {
	h.t.Helper()
	if err := h.s.Q().SetIdentifierVerified(context.Background(), h.ten.ID, identityID, typ, value, time.Now()); err != nil {
		h.t.Fatal(err)
	}
}

// expectRemoval submits the removal of the credential in the flow flowID of the
// type `settings`. If refused is true, the flow must refuse the removal of the last sign-in
// method. Else the flow must remove the credential.
func expectRemoval(t *testing.T, b *browser, flowID, credentialID string, refused bool) {
	t.Helper()
	res := b.submit(flowID, "settings", map[string]any{"remove_credential": credentialID})
	status, key := http.StatusOK, "success.credential_removed"
	if refused {
		status, key = http.StatusBadRequest, "error.last_method"
	}
	expectStatus(t, res, status, "")
	if got, _ := stepMessage(t, res); got != key {
		t.Fatalf("the removal: %s, want %s: %s", got, key, res.raw)
	}
}

// TestPasswordNeedsOwnedIdentifier makes sure that a password counts as a sign-in
// method in the flow type `settings` only with an owned identifier (issue #218). The
// sign_in flow must accept that identifier for a password. The identity has a
// verified phone number, an unverified email address from a hook, a password and a
// passkey. The SMS code is not a sign-in method: the region of the phone number is
// not in sms_countries. The removal of the passkey agrees with a password sign-in
// with the identifier of the case.
func TestPasswordNeedsOwnedIdentifier(t *testing.T) {
	for _, c := range []struct {
		name       string
		methods    []string
		verify     bool
		identifier string
		refused    bool
	}{
		// The example of the issue: the tenant removed sms_code from the sign_in
		// flow. The email address can be the address of a different person.
		{"unverified email from a hook", []string{methodPasskey, methodPassword}, false, addressEmail, true},
		{"verified email", []string{methodPasskey, methodPassword}, true, addressEmail, false},
		// The password sign-in accepts a phone number if the flow has sms_code. The
		// regions of sms_countries apply only to a code.
		{"phone number with sms_code", []string{methodPasskey, methodPassword, methodSMSCode}, false, phoneGB, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			h.enableSMS([]string{"GB"}, false, methodPasskey, methodSMSCode)
			ident := createHookEmailIdentity(t, h)
			b, passkeyID := lastMethodSession(t, h, phoneGB)
			if c.verify {
				if err := h.s.Q().SetIdentifierVerified(context.Background(), h.ten.ID, ident.ID, "email", addressEmail, time.Now()); err != nil {
					t.Fatal(err)
				}
			}
			h.enableSMS([]string{"FR"}, false, c.methods...)
			_, res := signInPassword(t, h.browser(), c.identifier, "the correct password")
			if signedIn := res.status == http.StatusOK && res.body["state"] == stateCompleted; signedIn == c.refused {
				t.Fatalf("the password sign-in with %s: %s", c.identifier, res.raw)
			}
			flowID, _ := startSettings(t, b)
			expectRemoval(t, b, flowID, passkeyID, c.refused)
		})
	}
}

// TestEmailSignInAtRemoval makes sure that the email code counts as a sign-in method
// in the flow type `settings` only with a verified email address (issue #218,
// proof.go). The check uses the identifiers of the identity at the time of the
// removal. It does not
// use the identifier that the flow copied at its start. The identity has a passkey,
// and the SMS code is not a sign-in method. The identifiers change after the start
// of the flow.
func TestEmailSignInAtRemoval(t *testing.T) {
	t.Run("the email address of the flow goes", func(t *testing.T) {
		h := newHarness(t)
		h.enableSMS([]string{"GB"}, false, methodPasskey, methodEmailCode, methodSMSCode)
		ident := h.createPhoneIdentity(map[string]any{"email": "ada@example.com"}, true)
		b, passkeyID := lastMethodSession(t, h, "ada@example.com")
		flowID, _ := startSettings(t, b)
		// A hook replaces the email address with an address that can be the address
		// of a different person.
		h.setTraits(ident.ID, map[string]any{"email": addressEmail}, store.IdentifierSourceHook)
		expectRemoval(t, b, flowID, passkeyID, true)
		if err := h.s.Q().SetIdentifierVerified(context.Background(), h.ten.ID, ident.ID, "email", addressEmail, time.Now()); err != nil {
			t.Fatal(err)
		}
		expectRemoval(t, b, flowID, passkeyID, false)
	})
	t.Run("an email address comes after a phone number", func(t *testing.T) {
		h := newHarness(t)
		h.enableSMS([]string{"GB"}, false, methodPasskey, methodEmailCode, methodSMSCode)
		ident := h.createPhoneIdentity(map[string]any{"mobile": phoneGB}, true)
		b, passkeyID := lastMethodSession(t, h, phoneGB)
		// The identifier of the flow is the phone number.
		flowID, _ := startSettings(t, b)
		h.ten.Settings.SMSCountries = []string{"FR"}
		expectRemoval(t, b, flowID, passkeyID, true)
		// An unverified email address from an operator is owned, but a code to it
		// alone does not sign in to an identity with a verified identifier.
		h.setTraits(ident.ID, map[string]any{"mobile": phoneGB, "email": addressEmail}, store.IdentifierSourceAdmin)
		expectRemoval(t, b, flowID, passkeyID, true)
		h.verifyIdentifier(ident.ID, "email", addressEmail)
		expectRemoval(t, b, flowID, passkeyID, false)
	})
}

// TestPasskeyNeedsSignInMethod makes sure that in the flow type `settings`, a passkey
// counts only if the sign_in flow has the passkey method (record 0032, item 79). The identity has a verified email address, a password and a
// passkey. Without the passkey method, the password is the last sign-in method.
func TestPasskeyNeedsSignInMethod(t *testing.T) {
	h := newHarness(t)
	ident := h.createWithPassword("ada@example.com", "the correct password")
	b, _ := lastMethodSession(t, h, "ada@example.com")
	creds, _ := h.passwordCreds(ident.ID)
	if len(creds) != 1 {
		t.Fatalf("%d password credentials", len(creds))
	}
	h.enablePasswords(false, methodPassword)
	flowID, _ := startSettings(t, b)
	expectRemoval(t, b, flowID, creds[0].ID, true)
	h.enablePasswords(false, methodPasskey, methodPassword)
	expectRemoval(t, b, flowID, creds[0].ID, false)
}

// TestRemovalOfCredentialThatCannotSignIn makes sure that the flow type `settings`
// removes a passkey or a password that cannot sign in (record 0032, item 79). No
// other method of the identity can sign in. The removal does not change the methods
// that can sign in, thus the last-method check does not apply.
func TestRemovalOfCredentialThatCannotSignIn(t *testing.T) {
	t.Run("a passkey without the passkey method", func(t *testing.T) {
		h := newHarness(t)
		h.createIdentity("ada@example.com")
		b, passkeyID := lastMethodSession(t, h, "ada@example.com")
		// The identity has no password.
		h.enablePasswords(false, methodPassword)
		flowID, _ := startSettings(t, b)
		expectRemoval(t, b, flowID, passkeyID, false)
	})
	t.Run("a password without an owned identifier", func(t *testing.T) {
		h := newHarness(t)
		h.enableSMS([]string{"GB"}, false, methodSMSCode)
		ident := createHookEmailIdentity(t, h)
		b := h.browser()
		_, res := smsSignIn(t, h, b)
		expectCompleted(t, res)
		// The password sign-in accepts the phone number only with sms_code. The
		// email address can be the address of a different person.
		h.enableSMS([]string{"GB"}, false, methodPassword)
		creds, _ := h.passwordCreds(ident.ID)
		if len(creds) != 1 {
			t.Fatalf("%d password credentials", len(creds))
		}
		flowID, _ := startSettings(t, b)
		expectRemoval(t, b, flowID, creds[0].ID, false)
	})
}
