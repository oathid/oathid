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
// flow refuses the removal of a passkey or a password if no other method can sign
// in with the sign_in flow (error.last_method).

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
			b, passkeyID := lastMethodSession(t, h, phoneGB)
			hash, err := password.Hash(ctx, "the correct password")
			if err != nil {
				t.Fatal(err)
			}
			h.addPasswordHash(ident.ID, hash)
			if c.verify {
				if err := h.s.Q().SetIdentifierVerified(ctx, h.ten.ID, ident.ID, "email", addressEmail, time.Now()); err != nil {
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
// in the flow type `settings` only with an owned email address (issue #218). The
// check uses the identifiers of the identity at the time of the removal. It does not
// use the identifier that the flow copied at its start. The identity has a passkey,
// and the SMS code is not a sign-in method. The identifiers change after the start
// of the flow.
func TestEmailSignInAtRemoval(t *testing.T) {
	// updateTraits sets the traits of the identity. A new identifier gets the source.
	updateTraits := func(t *testing.T, h *harness, identityID string, traits map[string]any, source string) {
		t.Helper()
		raw, err := json.Marshal(traits)
		if err != nil {
			t.Fatal(err)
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
			t.Fatal(err)
		}
	}
	t.Run("the email address of the flow goes", func(t *testing.T) {
		h := newHarness(t)
		h.enableSMS([]string{"GB"}, false, methodPasskey, methodEmailCode, methodSMSCode)
		ident := h.createPhoneIdentity(map[string]any{"email": "ada@example.com"}, true)
		b, passkeyID := lastMethodSession(t, h, "ada@example.com")
		flowID, _ := startSettings(t, b)
		// A hook replaces the email address with an address that can be the address
		// of a different person.
		updateTraits(t, h, ident.ID, map[string]any{"email": addressEmail}, store.IdentifierSourceHook)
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
		// An unverified email address from an operator is owned.
		updateTraits(t, h, ident.ID, map[string]any{"mobile": phoneGB, "email": addressEmail}, store.IdentifierSourceAdmin)
		expectRemoval(t, b, flowID, passkeyID, false)
	})
}
