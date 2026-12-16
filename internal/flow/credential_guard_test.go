package flow

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
)

// credentialTypes returns the types of the credentials of the identity.
func (h *harness) credentialTypes(identityID string) []string {
	h.t.Helper()
	creds, err := h.s.Q().ListCredentials(context.Background(), h.ten.ID, identityID)
	if err != nil {
		h.t.Fatal(err)
	}
	out := []string{}
	for _, c := range creds {
		out = append(out, c.Type)
	}
	return out
}

// identifierOnly starts a sign_in flow and submits only the identifier step with an
// email code. The flow knows the identity, but the person completed no factor.
func identifierOnly(t *testing.T, b *browser, email string) string {
	t.Helper()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": email, "method": "email_code"}), http.StatusOK, "")
	return flowID
}

// passkeyOptions makes new passkey options for the identity of the flow data and
// returns them as the node options.
func (h *harness) passkeyOptions(d *flowData) map[string]any {
	h.t.Helper()
	if err := h.eng.beginRegistration(h.ten, d, nil); err != nil {
		h.t.Fatal(err)
	}
	var opts map[string]any
	if err := json.Unmarshal(d.PasskeyCreateOptions, &opts); err != nil {
		h.t.Fatal(err)
	}
	return opts
}

// TestCredentialGuardPasskeyEnroll: the passkey_enroll step of a sign_in flow with
// only the identifier step refuses a passkey. The flow did not authenticate the
// identity.
func TestCredentialGuardPasskeyEnroll(t *testing.T) {
	h := newHarness(t)
	ident := h.createIdentity("ada@example.com")
	auth := &softAuthenticator{rpID: "localhost", origin: "http://localhost:8000"}
	b := h.browser()
	flowID := identifierOnly(t, b, "ada@example.com")
	var opts map[string]any
	h.editFlow(flowID, func(f *store.Flow, d *flowData) {
		next := stepPasskeyEnroll
		f.Step = &next
		opts = h.passkeyOptions(d)
	})
	res := b.submit(flowID, stepPasskeyEnroll, map[string]any{"passkey": auth.create(t, opts)})
	expectStatus(t, res, http.StatusBadRequest, "")
	_, nodes := stepOf(t, res)
	if nodeMessageKey(nodes, "passkey", "passkey") != "error.passkey_invalid" {
		t.Fatalf("response: %s", res.raw)
	}
	if got := h.credentialTypes(ident.ID); len(got) != 0 {
		t.Fatalf("credentials after the refusal: %v", got)
	}
}

// TestCredentialGuardTOTPEnroll: the confirmation of an authenticator app in a
// sign_in flow with only the identifier step is refused.
func TestCredentialGuardTOTPEnroll(t *testing.T) {
	h := newHarness(t)
	ident := h.createIdentity("ada@example.com")
	b := h.browser()
	flowID := identifierOnly(t, b, "ada@example.com")
	secret, err := newTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	h.editFlow(flowID, func(f *store.Flow, d *flowData) {
		next := stepTOTPEnroll
		f.Step = &next
		d.TOTPEnroll = h.km.MasterKey().Seal(secret, enrollAD(h.ten.ID, f.ID))
		// Without the method recovery_code, a new authenticator app goes directly to
		// the step settings.
		d.Def.Methods = slices.DeleteFunc(d.Def.Methods, func(m string) bool { return m == methodRecoveryCode })
	})
	res := b.submit(flowID, stepTOTPEnroll, map[string]any{"totp_code": totpCode(t, b32.EncodeToString(secret), time.Now())})
	expectStatus(t, res, http.StatusBadRequest, "")
	_, nodes := stepOf(t, res)
	if nodeMessageKey(nodes, "input", "totp_code") != "error.code_invalid" {
		t.Fatalf("response: %s", res.raw)
	}
	if got := h.credentialTypes(ident.ID); len(got) != 0 {
		t.Fatalf("credentials after the refusal: %v", got)
	}
}

// TestCredentialGuardSettingsOtherIdentity: a settings flow writes credentials only
// for the identity of its session. A flow state with a different identity gets a
// refusal for each writer: a passkey, recovery codes, a password and a removal.
func TestCredentialGuardSettingsOtherIdentity(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(false)
	h.createIdentity("ada@example.com")
	other := h.createIdentity("bob@example.com")
	totpCred := &store.Credential{TenantID: h.ten.ID, ID: id.New(id.Credential), IdentityID: other.ID, Type: store.CredentialTOTP,
		Data: json.RawMessage(`{}`)}
	if err := h.s.Q().CreateCredential(context.Background(), totpCred); err != nil {
		t.Fatal(err)
	}
	auth := &softAuthenticator{rpID: "localhost", origin: "http://localhost:8000"}
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	flowID, _ := startSettings(t, b)
	var opts map[string]any
	h.editFlow(flowID, func(_ *store.Flow, d *flowData) {
		d.IdentityID = other.ID
		opts = h.passkeyOptions(d)
	})
	expectOnlyTOTP := func(what string) {
		t.Helper()
		if got := h.credentialTypes(other.ID); !slices.Equal(got, []string{store.CredentialTOTP}) {
			t.Fatalf("%s: credentials of the other identity: %v", what, got)
		}
	}

	res := b.submit(flowID, stepSettings, map[string]any{"passkey": auth.create(t, opts)})
	expectStatus(t, res, http.StatusBadRequest, "")
	expectOnlyTOTP("passkey")

	expectStatus(t, b.submit(flowID, stepSettings, map[string]any{"action": "new_recovery_codes"}), http.StatusBadRequest, "validation_failed")
	expectOnlyTOTP("recovery codes")

	expectStatus(t, b.submit(flowID, stepSettings, map[string]any{"remove_credential": totpCred.ID}), http.StatusBadRequest, "validation_failed")
	expectOnlyTOTP("removal")

	expectStatus(t, b.submit(flowID, stepSettings, map[string]any{"action": "set_password"}), http.StatusOK, "")
	res = b.submit(flowID, stepPasswordCreate, map[string]any{"password": "a long password for the guard test"})
	expectStatus(t, res, http.StatusConflict, "flow_not_active")
	expectOnlyTOTP("password")
}

// TestCredentialGuardRecoveryPassword: the password_create step of a recovery flow
// with only the identifier step refuses a password. The flow did not authenticate
// the identity.
func TestCredentialGuardRecoveryPassword(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(false)
	ident := h.createIdentity("ada@example.com")
	s, _ := h.sessionToken(ident.ID, "cli_app", 0)
	b := h.browser()
	flowID, _ := startRecovery(t, b, nil)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "ada@example.com", "method": "email_code"}), http.StatusOK, "")
	h.editFlow(flowID, func(f *store.Flow, d *flowData) {
		next := stepPasswordCreate
		f.Step = &next
		d.SessionID = s.ID
	})
	res := b.submit(flowID, stepPasswordCreate, map[string]any{"password": "a long password for the guard test"})
	expectStatus(t, res, http.StatusConflict, "flow_not_active")
	if got := h.credentialTypes(ident.ID); len(got) != 0 {
		t.Fatalf("credentials after the refusal: %v", got)
	}
}

// TestCredentialGuardConnectionLink: the step link_connection links the kept
// account only to the identity of the factors of the flow. A flow state with a
// different identity gets no link and no session (flow_not_active). The same flow
// without a change links the account.
func TestCredentialGuardConnectionLink(t *testing.T) {
	h := newHarness(t)
	ada := h.createIdentity("ada@example.com")
	other := h.createIdentity("bob@example.com")
	if err := h.s.Q().CreateConnection(context.Background(), &store.Connection{TenantID: h.ten.ID, ID: "con_guard", Type: "oidc",
		Name: "Example", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	linkFlow := func(b *browser) string {
		t.Helper()
		res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
		expectStatus(t, res, http.StatusCreated, "")
		flowID := res.body["id"].(string)
		h.editFlow(flowID, func(_ *store.Flow, d *flowData) {
			d.Linkable = &linkableAccount{ConnectionID: "con_guard", Name: "Example", Subject: "subject-1",
				Account: "ada@example.com", IdentityID: ada.ID}
		})
		expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "ada@example.com", "method": "email_code"}), http.StatusOK, "")
		res = b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
		if name, _ := stepOf(t, res); name != stepLinkConnection {
			t.Fatalf("no step link_connection: %s", res.raw)
		}
		return flowID
	}

	b := h.browser()
	flowID := linkFlow(b)
	h.editFlow(flowID, func(_ *store.Flow, d *flowData) {
		d.IdentityID = other.ID
		d.Linkable.IdentityID = other.ID
	})
	expectStatus(t, b.submit(flowID, stepLinkConnection, map[string]any{"action": "link"}), http.StatusConflict, "flow_not_active")
	if got := h.credentialTypes(other.ID); len(got) != 0 {
		t.Fatalf("credentials of the other identity: %v", got)
	}
	if n := h.sessionCount(other.ID); n != 0 {
		t.Fatalf("sessions of the other identity: %d", n)
	}

	b = h.browser()
	flowID = linkFlow(b)
	res := b.submit(flowID, stepLinkConnection, map[string]any{"action": "link"})
	if got := h.credentialTypes(ada.ID); !slices.Equal(got, []string{store.CredentialConnection}) {
		t.Fatalf("credentials after the link: %v, response %s", got, res.raw)
	}
}

// TestAuthenticatedFor: the rules of mayWriteCredential for a flow without a
// session. The settings tests examine the rule of a session.
func TestAuthenticatedFor(t *testing.T) {
	const ada, bob = "idn_ada", "idn_bob"
	signIn := &store.Flow{Type: typeSignIn}
	tests := []struct {
		name    string
		d       flowData
		created string
		id      string
		want    bool
	}{
		{"no identity", flowData{IdentityID: ""}, "", "", false},
		{"identifier only", flowData{IdentityID: ada}, "", ada, false},
		{"made in this operation", flowData{}, ada, ada, true},
		{"made in this operation, other identity", flowData{}, ada, bob, false},
		// A subsequent step after a registration uses the factor of the new identity.
		{"registered without a factor", flowData{IdentityID: ada, Registered: true}, "", ada, false},
		{"registered with a factor", flowData{IdentityID: ada, Registered: true,
			Auth: authState{Factors: []factor{{Method: methodEmailCode, IdentityID: ada}}}}, "", ada, true},
		{"factor of the identity", flowData{IdentityID: ada, Auth: authState{Factors: []factor{{Method: methodEmailCode, IdentityID: ada}}}}, "", ada, true},
		{"factor of a different identity", flowData{IdentityID: bob, Auth: authState{Factors: []factor{{Method: methodEmailCode, IdentityID: ada}}}}, "", bob, false},
		{"factor of an earlier release", flowData{IdentityID: ada, Auth: authState{Factors: []factor{{Method: methodEmailCode}}}}, "", ada, false},
	}
	for _, tt := range tests {
		o := &op{f: signIn, d: &tt.d, created: tt.created}
		got, err := o.authenticatedFor(tt.id)
		if err != nil || got != tt.want {
			t.Errorf("%s: %v %v, want %v", tt.name, got, err, tt.want)
		}
	}
}
