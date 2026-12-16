package flow

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/password"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

// The tests of proof.go: the proof of an unverified identifier from an import, from
// an operator or of unknown source.

// The password of the holder of a credential in the tests of proof.go.
const heldPassword = "imported password 1"

// proofSources are the sources of an unverified identifier that the sign-in finds:
// an import, an operator, and unknown (a row from before migration 0009).
var proofSources = []string{store.IdentifierSourceImport, store.IdentifierSourceAdmin, ""}

// sourceName returns the name of a source for a subtest.
func sourceName(source string) string {
	if source == "" {
		return "unknown"
	}
	return source
}

// createWithAddresses makes an identity of the schema sch_two (twoEmailSchema) with
// the traits and the source. The identifiers of verified get the verified state. If
// pw is true, the identity also gets the password heldPassword.
func (h *harness) createWithAddresses(traits map[string]any, source string, pw bool, verified ...string) *store.Identity {
	h.t.Helper()
	ctx := context.Background()
	raw, err := json.Marshal(traits)
	if err != nil {
		h.t.Fatal(err)
	}
	var refs []identity.IdentifierRef
	for _, v := range verified {
		refs = append(refs, identity.IdentifierRef{Type: "email", Value: v})
	}
	var ident *store.Identity
	err = h.s.Tx(ctx, func(q *store.Q) error {
		var err error
		ident, err = identity.Create(ctx, q, h.ten.ID, identity.CreateParams{SchemaID: "sch_two", Traits: raw, Verified: refs, Source: source})
		return err
	})
	if err != nil {
		h.t.Fatal(err)
	}
	if pw {
		hash, err := password.Hash(ctx, heldPassword)
		if err != nil {
			h.t.Fatal(err)
		}
		h.addPasswordHash(ident.ID, hash)
	}
	return ident
}

// addTOTP adds an authenticator app to the identity and returns its secret in base32.
func (h *harness) addTOTP(identityID string) string {
	h.t.Helper()
	secret := make([]byte, 20)
	if _, err := rand.Read(secret); err != nil {
		h.t.Fatal(err)
	}
	cid := id.New(id.Credential)
	data, err := json.Marshal(totpData{SecretEnc: h.km.MasterKey().Seal(secret, credentialAD(h.ten.ID, cid)), Algorithm: "SHA1",
		Digits: 6, Period: totpPeriod})
	if err != nil {
		h.t.Fatal(err)
	}
	if err := h.s.Q().CreateCredential(context.Background(), &store.Credential{TenantID: h.ten.ID, ID: cid, IdentityID: identityID,
		Type: store.CredentialTOTP, Data: data}); err != nil {
		h.t.Fatal(err)
	}
	return b32.EncodeToString(secret)
}

// startCode starts a flow of the type typ in the browser b and submits the identifier
// with the email code. It returns the flow ID.
func startCode(t *testing.T, b *browser, typ, email string) string {
	t.Helper()
	res := b.start(map[string]any{"type": typ, "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": email, "method": "email_code"}), http.StatusOK, "")
	return flowID
}

// expectHeld makes sure that the response shows the step second_factor with the
// methods of the identity, and that the browser has no session. It returns the
// nodes of the step.
func expectHeld(t *testing.T, b *browser, res result, methods ...string) []any {
	t.Helper()
	expectStatus(t, res, http.StatusOK, "")
	name, nodes := stepOf(t, res)
	if name != stepSecondFactor || res.body["state"] != stateActive {
		t.Fatalf("the code alone gave a sign-in: %s", res.raw)
	}
	var got []string
	for _, n := range nodes {
		m := n.(map[string]any)
		switch {
		case m["type"] == "button" && m["name"] == "method":
			got = append(got, m["value"].(string))
		case m["type"] == "passkey":
			got = append(got, methodPasskey)
		}
	}
	if !slices.Equal(got, methods) {
		t.Fatalf("the methods of the step: %v, want %v: %s", got, methods, res.raw)
	}
	expectStatus(t, b.do("GET", "/v1/session", nil, nil), http.StatusUnauthorized, "unauthenticated")
	return nodes
}

// expectSession makes sure that the browser has a session of the identity with the
// ACR value and the AMR values.
func expectSession(t *testing.T, b *browser, identityID, acr, amr string) {
	t.Helper()
	ses := b.do("GET", "/v1/session", nil, nil)
	expectStatus(t, ses, http.StatusOK, "")
	got, _ := json.Marshal(ses.body["amr"])
	if ses.body["identity"].(map[string]any)["id"] != identityID || ses.body["acr"] != acr || string(got) != amr {
		t.Fatalf("session: %s", ses.raw)
	}
}

// TestCodeToUnprovedAddressOfHolder is the attack of the correction: an identity has
// an unverified address of a different person and a credential of its holder (here
// a password). The owner of the address gets no sign-in with a code or a sign-in
// link alone. The owner can register with the address: the registration takes the
// address from the identity, and the identity keeps the password.
func TestCodeToUnprovedAddressOfHolder(t *testing.T) {
	for _, source := range proofSources {
		t.Run(sourceName(source), func(t *testing.T) {
			h := newHarness(t)
			h.enablePasswords(false, methodPasskey, methodEmailCode, methodPassword, methodMagicLink)
			h.twoEmailSchema()
			holder := h.createWithAddresses(map[string]any{"email": "ada@example.com"}, source, true)

			// The holder signs in with the password: the address stays unverified.
			holderBrowser := h.browser()
			_, res := signInPassword(t, holderBrowser, "ada@example.com", heldPassword)
			expectCompleted(t, res)

			// The email code of the owner of the address.
			owner := h.browser()
			flowID := startCode(t, owner, typeSignIn, "ada@example.com")
			res = owner.submit(flowID, "code", map[string]any{"code": h.lastCode()})
			expectHeld(t, owner, res, methodPassword)
			// The step offers no email code: the identity has no verified email address.
			expectStatus(t, owner.submit(flowID, stepSecondFactor, map[string]any{"method": "email_code"}), http.StatusBadRequest, "validation_failed")

			// The sign-in link of the owner, in a different browser.
			linkFlow, _ := startLink(t, h.browser(), "ada@example.com")
			token, _ := h.lastLink()
			other := h.browser()
			expectStatus(t, other.confirm(token), http.StatusOK, "")
			res = other.do("GET", "/v1/flows/"+linkFlow, nil, nil)
			expectHeld(t, other, res, methodPassword)
			if st := h.identifierState("email", "ada@example.com"); st["ada@example.com"] != "unverified "+source {
				t.Fatalf("the code proved the address: %v", st)
			}

			// The owner registers with the address.
			regFlow := startCode(t, owner, typeRegistration, "ada@example.com")
			if to := h.newestEmail().To; to != "ada@example.com" {
				t.Fatalf("the code went to %s", to)
			}
			res = owner.submit(regFlow, "code", map[string]any{"code": h.lastCode()})
			if name, _ := stepOf(t, res); name == stepPasskeyEnroll {
				res = owner.submit(regFlow, stepPasskeyEnroll, map[string]any{"action": "skip"})
			}
			expectCompleted(t, res)
			ownerID := identityIDOf(t, owner)
			if ownerID == holder.ID {
				t.Fatal("the registration signed in to the identity of the holder")
			}
			if st := h.identifierState("email", "ada@example.com"); len(st) != 1 || st["ada@example.com"] != "verified person" {
				t.Fatalf("the identifiers of the new identity: %v", st)
			}
			got, err := h.s.Q().GetIdentity(context.Background(), h.ten.ID, holder.ID)
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Identifiers) != 0 {
				t.Fatalf("the identity of the holder keeps the address: %+v", got.Identifiers)
			}
			if creds, _ := h.passwordCreds(holder.ID); len(creds) != 1 {
				t.Fatalf("the password of the holder: %d", len(creds))
			}
			if evs := h.auditEvents("identifier.removed", holder.ID); len(evs) != 1 {
				t.Fatalf("audit events identifier.removed: %d", len(evs))
			}
			// The password of the holder gives no sign-in with the address.
			_, res = signInPassword(t, h.browser(), "ada@example.com", heldPassword)
			expectStatus(t, res, http.StatusBadRequest, "")
		})
	}
}

// TestRegistrationTakesUnprovedAddressUniform: the sign-in form uniform. The
// registration flow sends a code to an unverified address of an identity with a
// credential, not the email account_exists. The registration takes the address.
func TestRegistrationTakesUnprovedAddressUniform(t *testing.T) {
	h := newHarness(t)
	h.useUniform()
	h.twoEmailSchema()
	holder := h.createWithAddresses(map[string]any{"email": "ada@example.com"}, store.IdentifierSourceImport, true)
	b := h.browser()
	flowID := startCode(t, b, typeRegistration, "ada@example.com")
	res := b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	if name, _ := stepOf(t, res); name == stepPasskeyEnroll {
		res = b.submit(flowID, stepPasskeyEnroll, map[string]any{"action": "skip"})
	}
	expectCompleted(t, res)
	if identityIDOf(t, b) == holder.ID {
		t.Fatal("the registration signed in to the identity of the holder")
	}
	if st := h.identifierState("email", "ada@example.com"); st["ada@example.com"] != "verified person" {
		t.Fatalf("the address: %v", st)
	}
}

// TestCodeToMistypedAddress: an operator gave the identity of Ada an extra address
// of a different person by mistake. The holder of that mailbox gets no sign-in with
// a code to it:
//   - With a second factor (an authenticator app), the step second_factor offers the
//     first factors of the identity: the email code to the verified address of Ada.
//     The code to the extra address is not a first factor, thus the step does not
//     accept the authenticator app.
//   - With a password only, the step offers the password and the email code to the
//     verified address of Ada, not to the extra address.
func TestCodeToMistypedAddress(t *testing.T) {
	t.Run("second factor", func(t *testing.T) {
		h := newHarness(t)
		h.twoEmailSchema()
		ada := h.createWithAddresses(map[string]any{"email": "ada@example.com", "backup_email": "mallory@example.com"},
			store.IdentifierSourceAdmin, false, "ada@example.com")
		secret := h.addTOTP(ada.ID)
		b := h.browser()
		flowID := startCode(t, b, typeSignIn, "mallory@example.com")
		res := b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
		// The step offers only the first factors: the authenticator app comes after
		// a first factor of the identity. The code is not a first factor.
		expectHeld(t, b, res, methodEmailCode)
		expectStatus(t, b.submit(flowID, stepSecondFactor, map[string]any{"method": "totp", "totp_code": totpCode(t, secret, h.eng.now())}),
			http.StatusBadRequest, "validation_failed")
		// The email code goes to the verified address of Ada.
		expectStatus(t, b.submit(flowID, stepSecondFactor, map[string]any{"method": "email_code"}), http.StatusOK, "")
		if to := h.newestEmail().To; to != "ada@example.com" {
			t.Fatalf("the email code went to %s", to)
		}
		expectStatus(t, b.do("GET", "/v1/session", nil, nil), http.StatusUnauthorized, "unauthenticated")
		if st := h.identifierState("email", "mallory@example.com"); st["mallory@example.com"] != "unverified admin" {
			t.Fatalf("the extra address: %v", st)
		}
	})
	t.Run("password only", func(t *testing.T) {
		h := newHarness(t)
		h.enablePasswords(false)
		h.twoEmailSchema()
		h.createWithAddresses(map[string]any{"email": "ada@example.com", "backup_email": "mallory@example.com"},
			store.IdentifierSourceAdmin, true, "ada@example.com")
		b := h.browser()
		flowID := startCode(t, b, typeSignIn, "mallory@example.com")
		res := b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
		expectHeld(t, b, res, methodEmailCode, methodPassword)
		expectStatus(t, b.submit(flowID, stepSecondFactor, map[string]any{"method": "email_code"}), http.StatusOK, "")
		if to := h.newestEmail().To; to != "ada@example.com" {
			t.Fatalf("the email code went to %s", to)
		}
		if st := h.identifierState("email", "mallory@example.com"); st["mallory@example.com"] != "unverified admin" {
			t.Fatalf("the extra address: %v", st)
		}
	})
}

// TestCodeToInvitedIdentity: an identity without a credential and without a verified
// identifier is an invitation. A code to its unverified address alone signs in and
// proves the address. The registration flow also signs in to it, and the
// verification flow proves the address.
func TestCodeToInvitedIdentity(t *testing.T) {
	for _, source := range proofSources {
		t.Run(sourceName(source), func(t *testing.T) {
			h := newHarness(t)
			h.twoEmailSchema()
			invite := h.createWithAddresses(map[string]any{"email": "ada@example.com"}, source, false)
			b := h.browser()
			_, res := signInEmail(t, h, b, "ada@example.com")
			expectCompleted(t, res)
			expectSession(t, b, invite.ID, session.AAL1, `["otp"]`)
			if st := h.identifierState("email", "ada@example.com"); st["ada@example.com"] != "verified person" {
				t.Fatalf("the address: %v", st)
			}

			// The registration flow and the verification flow.
			for _, typ := range []string{typeRegistration, typeVerification} {
				other := h.createWithAddresses(map[string]any{"email": typ + "@example.com"}, source, false)
				b := h.browser()
				flowID := startCode(t, b, typ, typ+"@example.com")
				res := b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
				expectCompleted(t, res)
				if typ == typeRegistration {
					expectSession(t, b, other.ID, session.AAL1, `["otp"]`)
				}
				if st := h.identifierState("email", typ+"@example.com"); st[typ+"@example.com"] != "verified person" {
					t.Fatalf("%s: the address: %v", typ, st)
				}
			}
		})
	}
}

// TestUnprovedCodeIsNoSecondFactor: the email code of the step second_factor goes
// only to a verified address. The identity has a passkey, an authenticator app and
// an unverified email address from an operator. After a passkey without user
// verification, the step offers only the authenticator app. A held code to the
// address with that passkey also does not give two factors.
func TestUnprovedCodeIsNoSecondFactor(t *testing.T) {
	h := newHarness(t)
	auth := &softAuthenticator{rpID: "localhost", origin: "http://localhost:8000"}
	b := h.browser()
	flowID := startCode(t, b, typeRegistration, "grace@example.com")
	res := b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	_, nodes := stepOf(t, res)
	copts := nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any)
	expectStatus(t, b.submit(flowID, "passkey_enroll", map[string]any{"passkey": auth.create(t, copts)}), http.StatusOK, "")
	identityID := identityIDOf(t, b)
	h.addTOTP(identityID)
	if _, err := h.s.Pool().Exec(context.Background(), `UPDATE identifiers SET verified = false, verified_at = NULL, source = 'admin'
		WHERE tenant_id = $1 AND identity_id = $2`, h.ten.ID, identityID); err != nil {
		t.Fatal(err)
	}

	auth.noUV = true
	b2 := h.browser()
	res = b2.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	flowID = res.body["id"].(string)
	_, nodes = stepOf(t, res)
	gopts := nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any)
	res = b2.submit(flowID, "identifier", map[string]any{"passkey": auth.get(t, gopts)})
	expectHeld(t, b2, res, methodTOTP)
	sent := h.emailCount()
	expectStatus(t, b2.submit(flowID, stepSecondFactor, map[string]any{"method": "email_code"}), http.StatusBadRequest, "validation_failed")
	if n := h.emailCount(); n != sent {
		t.Fatalf("emails: %d, want %d", n, sent)
	}

	// A held code to the address and a passkey without user verification are not
	// two factors: after the passkey, the step offers the authenticator app.
	b3 := h.browser()
	flowID = startCode(t, b3, typeSignIn, "grace@example.com")
	res = b3.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	nodes = expectHeld(t, b3, res, methodPasskey)
	gopts = nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any)
	expectHeld(t, b3, b3.submit(flowID, stepSecondFactor, map[string]any{"passkey": auth.get(t, gopts)}), methodTOTP)
}

// TestHeldCodeProvesAfterFactors: after the factors of the identity, the held code
// proves the address. The address gets the verified state and the source person.
// The session gets the level of the factors of the identity only.
func TestHeldCodeProvesAfterFactors(t *testing.T) {
	t.Run("password", func(t *testing.T) {
		h := newHarness(t)
		h.enablePasswords(false)
		h.twoEmailSchema()
		ident := h.createWithAddresses(map[string]any{"email": "ada@example.com"}, store.IdentifierSourceImport, true)
		b := h.browser()
		flowID := startCode(t, b, typeSignIn, "ada@example.com")
		expectHeld(t, b, b.submit(flowID, "code", map[string]any{"code": h.lastCode()}), methodPassword)
		res := b.submit(flowID, stepSecondFactor, map[string]any{"method": "password"})
		if name, _ := stepOf(t, res); name != stepPassword {
			t.Fatalf("no password step: %s", res.raw)
		}
		// The back action returns to the step second_factor.
		expectHeld(t, b, b.submit(flowID, stepPassword, map[string]any{"action": "back"}), methodPassword)
		expectStatus(t, b.submit(flowID, stepSecondFactor, map[string]any{"method": "password"}), http.StatusOK, "")
		res = b.submit(flowID, stepPassword, map[string]any{"password": "not the password"})
		expectStatus(t, res, http.StatusBadRequest, "")
		if st := h.identifierState("email", "ada@example.com"); st["ada@example.com"] != "unverified import" {
			t.Fatalf("an incorrect password proved the address: %v", st)
		}
		expectCompleted(t, b.submit(flowID, stepPassword, map[string]any{"password": heldPassword}))
		expectSession(t, b, ident.ID, session.AAL1, `["pwd"]`)
		if st := h.identifierState("email", "ada@example.com"); st["ada@example.com"] != "verified person" {
			t.Fatalf("the address: %v", st)
		}
	})
	t.Run("second factor", func(t *testing.T) {
		h := newHarness(t)
		h.twoEmailSchema()
		ada := h.createWithAddresses(map[string]any{"email": "ada@example.com", "backup_email": "ada.work@example.com"},
			store.IdentifierSourceAdmin, false, "ada@example.com")
		secret := h.addTOTP(ada.ID)
		b := h.browser()
		flowID := startCode(t, b, typeSignIn, "ada.work@example.com")
		expectHeld(t, b, b.submit(flowID, "code", map[string]any{"code": h.lastCode()}), methodEmailCode)
		expectStatus(t, b.submit(flowID, stepSecondFactor, map[string]any{"method": "email_code"}), http.StatusOK, "")
		expectHeld(t, b, b.submit(flowID, stepCode, map[string]any{"code": h.lastCode()}), methodTOTP)
		expectCompleted(t, b.submit(flowID, stepSecondFactor, map[string]any{"method": "totp", "totp_code": totpCode(t, secret, h.eng.now())}))
		expectSession(t, b, ada.ID, session.AAL2, `["otp","mfa"]`)
		if st := h.identifierState("email", "ada.work@example.com"); st["ada.work@example.com"] != "verified person" {
			t.Fatalf("the address: %v", st)
		}
	})
	t.Run("sms code", func(t *testing.T) {
		h := newHarness(t)
		h.enableSMS([]string{"GB"}, false, methodPasskey, methodEmailCode, methodSMSCode)
		ident := h.createPhoneIdentity(map[string]any{"mobile": phoneGB, "email": "ada@example.com"}, false)
		h.verifyIdentifier(ident.ID, "email", "ada@example.com")
		b := h.browser()
		flowID, res := smsSignIn(t, h, b)
		expectHeld(t, b, res, methodEmailCode)
		expectStatus(t, b.submit(flowID, stepSecondFactor, map[string]any{"method": "email_code"}), http.StatusOK, "")
		if to := h.newestEmail().To; to != "ada@example.com" {
			t.Fatalf("the email code went to %s", to)
		}
		expectCompleted(t, b.submit(flowID, stepCode, map[string]any{"code": h.lastCode()}))
		expectSession(t, b, ident.ID, session.AAL1, `["otp"]`)
		if st := h.identifierState("phone", phoneGB); st[phoneGB] != "verified person" {
			t.Fatalf("the phone number: %v", st)
		}
	})
}

// TestRecoveryToUnprovedAddress: the recovery flow sends no email code to an
// unverified address, also for an invited identity. Each code is incorrect.
func TestRecoveryToUnprovedAddress(t *testing.T) {
	for _, pw := range []bool{true, false} {
		h := newHarness(t)
		h.twoEmailSchema()
		h.createWithAddresses(map[string]any{"email": "ada@example.com"}, store.IdentifierSourceImport, pw)
		b := h.browser()
		flowID, _ := startRecovery(t, b, nil)
		sent := h.emailCount()
		res := b.submit(flowID, "identifier", map[string]any{"identifier": "ada@example.com", "method": "email_code"})
		if name, _ := stepOf(t, res); name != stepCode {
			t.Fatalf("password %v: no code step: %s", pw, res.raw)
		}
		if n := h.emailCount(); n != sent {
			t.Fatalf("password %v: emails %d, want %d", pw, n, sent)
		}
		expectStatus(t, b.submit(flowID, "code", map[string]any{"code": "000000"}), http.StatusBadRequest, "")
		expectStatus(t, b.do("GET", "/v1/session", nil, nil), http.StatusUnauthorized, "unauthenticated")
	}
}

// TestVerificationOfUnprovedAddress: the verification flow makes no session and has
// no step for a factor. It proves an unverified address of an identity with a credential
// only for a request with an active session of the identity.
func TestVerificationOfUnprovedAddress(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(false)
	h.twoEmailSchema()
	h.createWithAddresses(map[string]any{"email": "ada@example.com"}, store.IdentifierSourceImport, true)

	// Without a session: no code.
	owner := h.browser()
	sent := h.emailCount()
	flowID := startCode(t, owner, typeVerification, "ada@example.com")
	if n := h.emailCount(); n != sent {
		t.Fatalf("emails %d, want %d", n, sent)
	}
	expectStatus(t, owner.submit(flowID, "code", map[string]any{"code": "000000"}), http.StatusBadRequest, "")

	// With a session of the identity: the code proves the address. If the session
	// ends before the code, the code is not a proof.
	holder := h.browser()
	_, res := signInPassword(t, holder, "ada@example.com", heldPassword)
	expectCompleted(t, res)
	flowID = startCode(t, holder, typeVerification, "ada@example.com")
	if to := h.newestEmail().To; to != "ada@example.com" {
		t.Fatalf("the code went to %s", to)
	}
	ses := holder.do("GET", "/v1/session", nil, nil)
	if _, err := h.s.Q().RevokeSession(context.Background(), h.ten.ID, ses.body["id"].(string), session.CauseAdmin, time.Now()); err != nil {
		t.Fatal(err)
	}
	res = holder.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusBadRequest, "")
	if _, nodes := stepOf(t, res); nodeMessageKey(nodes, "input", "code") != "error.code_invalid" {
		t.Fatalf("the code after the end of the session: %s", res.raw)
	}
	if st := h.identifierState("email", "ada@example.com"); st["ada@example.com"] != "unverified import" {
		t.Fatalf("the address: %v", st)
	}

	_, res = signInPassword(t, holder, "ada@example.com", heldPassword)
	expectCompleted(t, res)
	flowID = startCode(t, holder, typeVerification, "ada@example.com")
	expectCompleted(t, holder.submit(flowID, "code", map[string]any{"code": h.lastCode()}))
	if st := h.identifierState("email", "ada@example.com"); st["ada@example.com"] != "verified person" {
		t.Fatalf("the address: %v", st)
	}
}

// waitForLockWait waits until a backend of the test database waits for a lock. It
// stops the test if the submit returns first.
func waitForLockWait(t *testing.T, h *harness, submitted chan result) {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case res := <-submitted:
			t.Fatalf("the submit did not wait for the row lock: %s", res.raw)
		default:
		}
		var n int
		if err := h.s.Pool().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
			AND wait_event_type = 'Lock'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no backend waits for the row lock")
}

// withIdentityLock holds the row lock of the identity in a transaction while the
// submit runs, then runs fn in that transaction and ends it. It returns the result
// of the submit.
func withIdentityLock(t *testing.T, h *harness, identityID string, submit func() result, fn func(q *store.Q) error) result {
	t.Helper()
	ctx := context.Background()
	locked, release := make(chan struct{}), make(chan struct{})
	txDone := make(chan error, 1)
	go func() {
		txDone <- h.s.Tx(ctx, func(q *store.Q) error {
			_, err := q.GetIdentityForUpdate(ctx, h.ten.ID, identityID)
			close(locked)
			if err != nil {
				return err
			}
			<-release
			if fn != nil {
				return fn(q)
			}
			return nil
		})
	}()
	<-locked
	submitted := make(chan result, 1)
	go func() { submitted <- submit() }()
	waitForLockWait(t, h, submitted)
	close(release)
	if err := <-txDone; err != nil {
		t.Fatal(err)
	}
	return <-submitted
}

// TestCodeDecisionWaitsForLock: the decision of a correct code reads the credentials
// after the row lock of the identity. A credential that a different transaction adds
// during the decision counts: the code of the invitation then gives no sign-in.
func TestCodeDecisionWaitsForLock(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(false)
	h.twoEmailSchema()
	invite := h.createWithAddresses(map[string]any{"email": "ada@example.com"}, store.IdentifierSourceAdmin, false)
	b := h.browser()
	flowID := startCode(t, b, typeSignIn, "ada@example.com")
	code := h.lastCode()
	hash, err := password.Hash(context.Background(), heldPassword)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(store.PasswordData{Hash: hash})
	if err != nil {
		t.Fatal(err)
	}
	res := withIdentityLock(t, h, invite.ID, func() result {
		return b.submit(flowID, "code", map[string]any{"code": code})
	}, func(q *store.Q) error {
		return q.CreateCredential(context.Background(), &store.Credential{TenantID: h.ten.ID, ID: id.New(id.Credential),
			IdentityID: invite.ID, Type: store.CredentialPassword, Data: data})
	})
	expectHeld(t, b, res, methodPassword)
}

// TestCredentialAddWaitsForLock: each path that adds a passkey reads the credentials
// after the row lock of the identity. The paths are the step settings and the step
// passkey_enroll. A different transaction holds the lock and adds the same passkey.
// After the lock, the path finds that passkey and refuses the new one with the node
// message error.passkey_invalid.
func TestCredentialAddWaitsForLock(t *testing.T) {
	// samePasskey returns the function of the transaction that adds the passkey of
	// the authenticator to the identity.
	samePasskey := func(h *harness, auth *softAuthenticator, identityID string) func(q *store.Q) error {
		return func(q *store.Q) error {
			return q.CreateCredential(context.Background(), &store.Credential{TenantID: h.ten.ID, ID: id.New(id.Credential),
				IdentityID: identityID, Type: store.CredentialPasskey, WebAuthnID: auth.credID, Data: json.RawMessage(`{}`)})
		}
	}
	// expectRefused makes sure that the response refuses the passkey, and that the
	// identity has only the passkey of the other transaction.
	expectRefused := func(t *testing.T, h *harness, res result, identityID string) {
		t.Helper()
		expectStatus(t, res, http.StatusBadRequest, "")
		if _, nodes := stepOf(t, res); nodeMessageKey(nodes, "passkey", "passkey") != "error.passkey_invalid" {
			t.Fatalf("the second passkey: %s", res.raw)
		}
		if ids := h.credentialIDs(identityID); len(ids) != 1 {
			t.Fatalf("credentials %v", ids)
		}
	}
	t.Run("settings", func(t *testing.T) {
		h := newHarness(t)
		ctx := context.Background()
		def, err := h.s.Q().GetFlowDefinition(ctx, h.ten.ID, typeSettings)
		if err != nil {
			t.Fatal(err)
		}
		def.Definition.Methods = []string{methodPasskey, methodTOTP}
		if err := h.s.Q().PutFlowDefinition(ctx, def, def.Version); err != nil {
			t.Fatal(err)
		}
		ident := h.createIdentity("ada@example.com")
		b := h.browser()
		signInEmail(t, h, b, "ada@example.com")
		flowID, res := startSettings(t, b)
		_, nodes := stepOf(t, res)
		opts := nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any)
		auth := &softAuthenticator{rpID: "localhost", origin: "http://localhost:8000"}
		cred := auth.create(t, opts)
		res = withIdentityLock(t, h, ident.ID, func() result {
			return b.submit(flowID, stepSettings, map[string]any{"passkey": cred})
		}, samePasskey(h, auth, ident.ID))
		expectRefused(t, h, res, ident.ID)
	})
	t.Run("passkey_enroll", func(t *testing.T) {
		h := newHarness(t)
		b := h.browser()
		flowID := startCode(t, b, typeRegistration, "grace@example.com")
		res := b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
		_, nodes := stepOf(t, res)
		opts := nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any)
		auth := &softAuthenticator{rpID: "localhost", origin: "http://localhost:8000"}
		cred := auth.create(t, opts)
		identityID := identityIDOf(t, b)
		res = withIdentityLock(t, h, identityID, func() result {
			return b.submit(flowID, stepPasskeyEnroll, map[string]any{"passkey": cred})
		}, samePasskey(h, auth, identityID))
		expectRefused(t, h, res, identityID)
	})
}

// TestRegistrationKeepsAddressOfDisabledIdentity: the registration flow does not take
// an unverified address of a disabled identity. The identity becomes disabled at
// these times:
//   - Before the start: the flow sends no code to the address.
//   - After the code went to the address: the step code refuses the registration
//     (prepareRegistration).
//   - At the step password_create: the new password does not make the identity
//     (takesAtProof).
func TestRegistrationKeepsAddressOfDisabledIdentity(t *testing.T) {
	// expectFailed makes sure that the response refuses the registration, and that
	// the address stays on the identity.
	expectFailed := func(t *testing.T, h *harness, res result) {
		t.Helper()
		expectStatus(t, res, http.StatusBadRequest, "")
		if keys := stepMessageKeys(t, res); !slices.Equal(keys, []string{"error.registration_failed"}) {
			t.Fatalf("the registration: %s", res.raw)
		}
		if st := h.identifierState("email", "ada@example.com"); st["ada@example.com"] != "unverified import" {
			t.Fatalf("the address: %v", st)
		}
	}
	// startWithPassword starts a registration with the password method.
	startWithPassword := func(t *testing.T, b *browser) string {
		t.Helper()
		res := b.start(map[string]any{"type": "registration", "client_id": "cli_app"})
		expectStatus(t, res, http.StatusCreated, "")
		flowID := res.body["id"].(string)
		expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "ada@example.com", "method": "password"}), http.StatusOK, "")
		return flowID
	}
	t.Run("before the start", func(t *testing.T) {
		h := newHarness(t)
		h.twoEmailSchema()
		ident := h.createWithAddresses(map[string]any{"email": "ada@example.com"}, store.IdentifierSourceImport, true)
		h.disable(ident.ID)
		b := h.browser()
		sent := h.emailCount()
		flowID := startCode(t, b, typeRegistration, "ada@example.com")
		if n := h.emailCount(); n != sent {
			t.Fatalf("emails %d, want %d", n, sent)
		}
		expectStatus(t, b.submit(flowID, "code", map[string]any{"code": "000000"}), http.StatusBadRequest, "")
		if st := h.identifierState("email", "ada@example.com"); st["ada@example.com"] != "unverified import" {
			t.Fatalf("the address: %v", st)
		}
	})
	t.Run("after the code", func(t *testing.T) {
		h := newHarness(t)
		h.enablePasswords(false)
		h.twoEmailSchema()
		ident := h.createWithAddresses(map[string]any{"email": "ada@example.com"}, store.IdentifierSourceImport, true)
		b := h.browser()
		flowID := startWithPassword(t, b)
		code := h.lastCode()
		h.disable(ident.ID)
		expectFailed(t, h, b.submit(flowID, "code", map[string]any{"code": code}))
	})
	t.Run("at the step password_create", func(t *testing.T) {
		h := newHarness(t)
		h.enablePasswords(false)
		h.twoEmailSchema()
		ident := h.createWithAddresses(map[string]any{"email": "ada@example.com"}, store.IdentifierSourceImport, true)
		b := h.browser()
		flowID := startWithPassword(t, b)
		res := b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
		if name, _ := stepOf(t, res); name != stepPasswordCreate {
			t.Fatalf("no password_create step: %s", res.raw)
		}
		h.disable(ident.ID)
		expectFailed(t, h, b.submit(flowID, stepPasswordCreate, map[string]any{"password": "a new long password 1"}))
	})
}

// TestSignInRegistrationKeepsOwnedAddress: the registration of the sign_in flow does
// not take an unverified address from an operator. The operator adds the address
// to an identity while the registration waits at the step password_create.
func TestSignInRegistrationKeepsOwnedAddress(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(true)
	h.twoEmailSchema()
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	res = b.submit(flowID, "identifier", map[string]any{"identifier": "ada@example.com", "method": "password"})
	if name, _ := stepOf(t, res); name != stepCode {
		t.Fatalf("no code step: %s", res.raw)
	}
	res = b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	if name, _ := stepOf(t, res); name != stepPasswordCreate {
		t.Fatalf("no password_create step: %s", res.raw)
	}
	h.createWithAddresses(map[string]any{"email": "ada@example.com"}, store.IdentifierSourceAdmin, true)
	res = b.submit(flowID, stepPasswordCreate, map[string]any{"password": "a new long password 1"})
	expectStatus(t, res, http.StatusBadRequest, "")
	if keys := stepMessageKeys(t, res); !slices.Equal(keys, []string{"error.registration_failed"}) {
		t.Fatalf("the registration: %s", res.raw)
	}
	if st := h.identifierState("email", "ada@example.com"); st["ada@example.com"] != "unverified admin" {
		t.Fatalf("the address: %v", st)
	}
}

// TestRegistrationLinkInOtherBrowser: the sign-in link of a registration that takes
// an address does not move the flow to a different browser. The owner of the
// address does not lose the identity with a click on a link that a different person
// asked for. In the browser of the flow, the link completes the registration.
func TestRegistrationLinkInOtherBrowser(t *testing.T) {
	h := newHarness(t)
	h.enableLinks(true)
	h.twoEmailSchema()
	holder := h.createWithAddresses(map[string]any{"email": "ada@example.com"}, store.IdentifierSourceImport, true)
	starter := h.browser()
	res := starter.start(map[string]any{"type": "registration", "client_id": "cli_app", "return_to": "http://localhost:3001/home"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	expectStatus(t, starter.submit(flowID, "identifier", map[string]any{"identifier": "ada@example.com", "method": "magic_link"}), http.StatusOK, "")
	token, _ := h.lastLink()
	owner := h.browser()
	expectGone(t, owner.confirm(token), true)
	expectStatus(t, owner.do("GET", "/v1/session", nil, nil), http.StatusUnauthorized, "unauthenticated")
	if st := h.identifierState("email", "ada@example.com"); st["ada@example.com"] != "unverified import" {
		t.Fatalf("the address: %v", st)
	}
	expectStatus(t, starter.confirm(token), http.StatusOK, "")
	if identityIDOf(t, starter) == holder.ID {
		t.Fatal("the registration signed in to the identity of the holder")
	}
	if st := h.identifierState("email", "ada@example.com"); st["ada@example.com"] != "verified person" {
		t.Fatalf("the address: %v", st)
	}
}

// credentialIDs returns the IDs of the credentials of the identity.
func (h *harness) credentialIDs(identityID string) []string {
	h.t.Helper()
	creds, err := h.s.Q().ListCredentials(context.Background(), h.ten.ID, identityID)
	if err != nil {
		h.t.Fatal(err)
	}
	out := []string{}
	for _, c := range creds {
		out = append(out, c.ID)
	}
	return out
}

// TestUnprovedCodeIsNoLastMethod: in the flow type `settings`, a code to an unverified
// phone number is not a sign-in method of an identity with a credential. Thus the
// removal of the passkey is the removal of the last sign-in method. The identity has
// a verified email address, an unverified phone number of unknown source and a
// passkey. The sign_in flow has the methods passkey and sms_code.
func TestUnprovedCodeIsNoLastMethod(t *testing.T) {
	h := newHarness(t)
	h.enableSMS([]string{"GB"}, false, methodPasskey, methodEmailCode, methodSMSCode)
	ident := h.createPhoneIdentity(map[string]any{"mobile": phoneGB, "email": "ada@example.com"}, false)
	h.verifyIdentifier(ident.ID, "email", "ada@example.com")
	b, passkeyID := lastMethodSession(t, h, "ada@example.com")
	h.enableSMS([]string{"GB"}, false, methodPasskey, methodSMSCode)
	flowID, _ := startSettings(t, b)
	expectRemoval(t, b, flowID, passkeyID, true)
	h.verifyIdentifier(ident.ID, "phone", phoneGB)
	expectRemoval(t, b, flowID, passkeyID, false)
}

// TestCodeToIdentityWithLink: a link to a connection is a credential of the invite
// rule. The identity has only a link and an unverified address from an operator. A
// code to the address gives no sign-in. The step offers no method: the person signs
// in through the connection.
func TestCodeToIdentityWithLink(t *testing.T) {
	h := newHarness(t)
	h.twoEmailSchema()
	ident := h.createWithAddresses(map[string]any{"email": "ada@example.com"}, store.IdentifierSourceAdmin, false)
	data, err := json.Marshal(store.ConnectionData{ConnectionID: "con_test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.s.Q().CreateCredential(context.Background(), &store.Credential{TenantID: h.ten.ID, ID: id.New(id.Credential),
		IdentityID: ident.ID, Type: store.CredentialConnection, Data: data}); err != nil {
		t.Fatal(err)
	}
	b := h.browser()
	flowID := startCode(t, b, typeSignIn, "ada@example.com")
	nodes := expectHeld(t, b, b.submit(flowID, "code", map[string]any{"code": h.lastCode()}))
	if nodeByName(nodes, "text", "step_up_unavailable") == nil {
		t.Fatalf("the step offers a method: %v", nodes)
	}
	if st := h.identifierState("email", "ada@example.com"); st["ada@example.com"] != "unverified admin" {
		t.Fatalf("the address: %v", st)
	}
}

// TestHeldCodeBeforeLinkStep: the sign_in flow keeps an account at a provider for a
// link to the identity. A held code to the unverified address of the identity does
// not give the step link_connection. That step comes after the factors of the
// identity, and the code then proves the address.
func TestHeldCodeBeforeLinkStep(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(false)
	h.twoEmailSchema()
	ident := h.createWithAddresses(map[string]any{"email": "ada@example.com"}, store.IdentifierSourceImport, true)
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	h.editFlow(flowID, func(_ *store.Flow, d *flowData) {
		d.Linkable = &linkableAccount{ConnectionID: "con_test", Name: "Example", Subject: "subject-1", Account: "ada@example.com",
			IdentityID: ident.ID}
	})
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "ada@example.com", "method": "email_code"}), http.StatusOK, "")
	expectHeld(t, b, b.submit(flowID, "code", map[string]any{"code": h.lastCode()}), methodPassword)
	expectStatus(t, b.submit(flowID, stepSecondFactor, map[string]any{"method": "password"}), http.StatusOK, "")
	res = b.submit(flowID, stepPassword, map[string]any{"password": heldPassword})
	if name, _ := stepOf(t, res); name != stepLinkConnection {
		t.Fatalf("no step link_connection after the factors: %s", res.raw)
	}
	if st := h.identifierState("email", "ada@example.com"); st["ada@example.com"] != "verified person" {
		t.Fatalf("the address: %v", st)
	}
	expectCompleted(t, b.submit(flowID, stepLinkConnection, map[string]any{"action": "skip"}))
	expectSession(t, b, ident.ID, session.AAL1, `["pwd"]`)
}
