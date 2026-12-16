package server

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/oathid/oathid/internal/connectors/socialtest"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/password"
	"github.com/oathid/oathid/internal/store"
)

// The email trust of record 0032, item 12: an email address of an account at a
// provider becomes a verified identifier only if the connection trusts the email
// claim (trust_email_verified) and the provider marks the address as verified. Else
// it becomes an unverified identifier with the source connection.

// untrustedConnection makes a generic OpenID Connect connection to the test provider
// without trust_email_verified: the default is false.
func (s *socialE2E) untrustedConnection() string {
	s.t.Helper()
	c := s.connection(map[string]any{
		"type": "oidc", "name": "Untrusted IdP", "enabled": true, "client_id": socialtest.ClientID,
		"client_secret": socialtest.ClientSecret, "issuer": s.p.URL(),
	})
	if c["trust_email_verified"] != false {
		s.t.Fatalf("connection %v", c)
	}
	return c["id"].(string)
}

// identifierRow is the row of an email identifier in the store.
type identifierRow struct {
	identityID string
	verified   bool
	source     string
}

// identifierRow reads the row of the email identifier, or gives false if the store
// does not have it.
func (s *socialE2E) identifierRow(email string) (identifierRow, bool) {
	s.t.Helper()
	var r identifierRow
	err := s.s.Pool().QueryRow(context.Background(), `SELECT identity_id, verified, COALESCE(source, '') FROM identifiers
		WHERE tenant_id = $1 AND type = 'email' AND value = $2`, s.tn.ID, email).Scan(&r.identityID, &r.verified, &r.source)
	if err != nil {
		return identifierRow{}, false
	}
	return r, true
}

// upstreamIdentity signs in through the connection in a new browser, and returns the
// identity of the session.
func (s *socialE2E) upstreamIdentity(connectionID string) string {
	s.t.Helper()
	s.newBrowser()
	f, _ := s.signInWith("sign_in", connectionID)
	f = s.skipEnroll(f)
	if f.State != "completed" || f.Result == nil {
		s.t.Fatalf("the upstream sign-in did not complete: %+v", f)
	}
	sess, err := s.s.Q().GetSession(context.Background(), s.tn.ID, f.Result.SessionID)
	if err != nil {
		s.t.Fatal(err)
	}
	return sess.IdentityID
}

// setSignIn sets the methods and the registration of the sign_in flow.
func (s *socialE2E) setSignIn(methods []string, registration bool) {
	s.t.Helper()
	ctx := context.Background()
	def, err := s.s.Q().GetFlowDefinition(ctx, s.tn.ID, "sign_in")
	if err != nil {
		s.t.Fatal(err)
	}
	def.Definition.Methods, def.Definition.RegistrationEnabled = methods, registration
	if err := s.s.Q().PutFlowDefinition(ctx, def, def.Version); err != nil {
		s.t.Fatal(err)
	}
}

// emailCount returns the number of emails of the tenant in the outbox.
func (s *socialE2E) emailCount() int {
	s.t.Helper()
	entries, err := s.s.Q().ListOutbox(context.Background(), s.tn.ID, store.OutboxEmail, 1000)
	if err != nil {
		s.t.Fatal(err)
	}
	return len(entries)
}

// submitFlow starts a flow of the type in a new browser and submits the identifier
// with the method. It returns a function that submits a step of the flow and gives
// the status.
func (s *socialE2E) submitFlow(typ, identifier, method string) func(step string, values map[string]any) int {
	s.t.Helper()
	s.newBrowser()
	f := s.start(typ)
	submit := func(step string, values map[string]any) int {
		var out map[string]any
		return s.jsonDo("POST", s.pub.URL+"/v1/flows/"+f.ID+"/submit", map[string]any{"step": step, "values": values},
			map[string]string{"X-OathID-CSRF": f.CSRFToken}, &out)
	}
	if st := submit("identifier", map[string]any{"identifier": identifier, "method": method}); st != http.StatusOK {
		s.t.Fatalf("%s: identifier: status %d", typ, st)
	}
	return submit
}

// expectNoSession makes sure that the browser has no session.
func (s *socialE2E) expectNoSession(what string) {
	s.t.Helper()
	if resp, body := s.do("GET", s.pub.URL+"/v1/session", nil, nil); resp.StatusCode == http.StatusOK {
		s.t.Fatalf("%s gave a session: %s", what, body)
	}
}

// The attack: an account at a provider that the connection does not trust has the
// email address of a victim. The provider marks the address as verified. The
// refusal: the upstream registration makes an unverified identifier with the source
// connection. A code, a recovery and a password to that address do not reach the
// identity of the attacker. The victim registers with a code and takes the address.
func TestSocialUntrustedProviderGivesNoSignIn(t *testing.T) {
	s := newSocialE2E(t, true)
	cid := s.untrustedConnection()
	ctx := context.Background()
	s.p.SetAccount(socialtest.Account{Subject: "sub-attacker", Claims: map[string]any{
		"email": "Victim@Example.com", "email_verified": true, "name": "Mallory"}})
	attacker := s.upstreamIdentity(cid)
	row, ok := s.identifierRow("victim@example.com")
	if !ok || row.identityID != attacker || row.verified || row.source != store.IdentifierSourceConnection {
		t.Fatalf("the identifier of the upstream registration: %+v %v", row, ok)
	}

	// The address is not an address of the identity: the settings flow does not show
	// it as the email address of the account.
	sf := s.start("settings")
	if sf.Step == nil || sf.Step.Name != "settings" {
		t.Fatalf("settings flow %+v", sf)
	}
	for _, n := range sf.Step.Nodes {
		if n.Type == "input" && n.Name == "email" && n.Value != "" {
			t.Fatalf("the settings flow shows the address %q", n.Value)
		}
	}

	// The attacker also has a password.
	hash, err := password.Hash(ctx, "the password of the attacker")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(store.PasswordData{Hash: hash})
	if err := s.s.Q().CreateCredential(ctx, &store.Credential{TenantID: s.tn.ID, ID: id.New(id.Credential), IdentityID: attacker,
		Type: store.CredentialPassword, Data: data}); err != nil {
		t.Fatal(err)
	}
	s.setSignIn([]string{"passkey", "email_code", "password"}, false)

	// No code goes to the address, and a code submit gives no session.
	for _, typ := range []string{"sign_in", "recovery"} {
		before := s.emailCount()
		submit := s.submitFlow(typ, "victim@example.com", "email_code")
		if s.emailCount() != before {
			t.Fatalf("%s: a code went to the address of the victim", typ)
		}
		if st := submit("code", map[string]any{"code": "000000"}); st != http.StatusBadRequest {
			t.Fatalf("%s: code: status %d", typ, st)
		}
		s.expectNoSession(typ)
	}
	// The password of the attacker with the address gives no session.
	submit := s.submitFlow("sign_in", "victim@example.com", "password")
	if st := submit("password", map[string]any{"password": "the password of the attacker"}); st != http.StatusBadRequest {
		t.Fatalf("password: status %d", st)
	}
	s.expectNoSession("the password sign-in")

	// The victim registers with a code. The code proves the address: the identity of
	// the attacker loses the identifier and the trait.
	s.setSignIn([]string{"passkey", "email_code", "password"}, true)
	s.newBrowser()
	s.signIn("victim@example.com")
	row, ok = s.identifierRow("victim@example.com")
	if !ok || row.identityID == attacker || !row.verified || row.source != store.IdentifierSourcePerson {
		t.Fatalf("the identifier after the registration of the victim: %+v %v", row, ok)
	}
	ident, err := s.s.Q().GetIdentity(ctx, s.tn.ID, attacker)
	if err != nil {
		t.Fatal(err)
	}
	var traits map[string]any
	_ = json.Unmarshal(ident.Traits, &traits)
	if len(ident.Identifiers) != 0 || traits["email"] != nil || traits["name"] != "Mallory" {
		t.Fatalf("the identity of the attacker: %+v %v", ident.Identifiers, traits)
	}
	var events struct {
		Data []struct {
			Target struct {
				ID string `json:"id"`
			} `json:"target"`
			Details map[string]any `json:"details"`
		} `json:"data"`
	}
	s.jsonDo("GET", s.adm.URL+"/admin/v1/tenants/"+s.tn.ID+"/audit-events?action=identifier.removed", nil, s.key, &events)
	if len(events.Data) != 1 || events.Data[0].Target.ID != attacker || events.Data[0].Details["source"] != "connection" ||
		events.Data[0].Details["identifier_type"] != "email" {
		t.Fatalf("identifier.removed %+v", events.Data)
	}

	// The account at the provider still signs in to the identity of the attacker.
	// The identity lost the necessary trait email, thus the profile step comes before
	// the session (record 0032, item 28). An address from the step stays unverified.
	s.newBrowser()
	f, _ := s.signInWith("sign_in", cid)
	expectProfileInputs(t, f, "email")
	f, resp := s.submitProfile(f, map[string]any{"traits.email": "mallory@example.com"})
	if resp.StatusCode != http.StatusOK || f.State != "completed" || f.Result == nil {
		t.Fatalf("the upstream sign-in after the profile step: status %d, flow %+v", resp.StatusCode, f)
	}
	if sess, err := s.s.Q().GetSession(ctx, s.tn.ID, f.Result.SessionID); err != nil || sess.IdentityID != attacker {
		t.Fatalf("the upstream sign-in gave the session %+v, want the identity %s: %v", sess, attacker, err)
	}
	if row, ok := s.identifierRow("mallory@example.com"); !ok || row.identityID != attacker || row.verified ||
		row.source != store.IdentifierSourcePerson {
		t.Fatalf("the address from the profile step: %+v %v", row, ok)
	}
}

// A provider that the connection trusts, with an address that the provider marks as
// verified, gives a verified identifier. Without the mark, the identifier is
// unverified, also with a trusted provider.
func TestSocialTrustedProviderVerifiesTheAddress(t *testing.T) {
	s := newSocialE2E(t, true)
	cid := s.oidcConnection()
	s.p.SetAccount(socialtest.Account{Subject: "sub-verified", Claims: map[string]any{"email": "ada@example.com", "email_verified": true}})
	ada := s.upstreamIdentity(cid)
	if row, ok := s.identifierRow("ada@example.com"); !ok || row.identityID != ada || !row.verified ||
		row.source != store.IdentifierSourceConnection {
		t.Fatalf("the identifier of a verified address: %+v %v", row, ok)
	}

	s.p.SetAccount(socialtest.Account{Subject: "sub-not-verified", Claims: map[string]any{"email": "bob@example.com", "email_verified": false}})
	bob := s.upstreamIdentity(cid)
	if row, ok := s.identifierRow("bob@example.com"); !ok || row.identityID != bob || row.verified ||
		row.source != store.IdentifierSourceConnection {
		t.Fatalf("the identifier of an address without the mark: %+v %v", row, ok)
	}
}

// The email address of an upstream registration belongs to a different identity
// (record 0032, item 12):
//   - An address of that identity (a verified identifier, or an unverified identifier
//     from the Admin API) gives error.connection_account_exists. OathID makes no link.
//   - An unverified identifier from a connection does not stop a verified address of
//     a trusted provider: the registration takes it.
//   - It stops an unverified address: in this release, the store keeps one row for
//     each address.
func TestSocialEmailOfADifferentIdentity(t *testing.T) {
	s := newSocialE2E(t, true)
	trusted := s.oidcConnection()
	untrusted := s.untrustedConnection()

	expectExists := func(cid, subject, email string) {
		t.Helper()
		s.p.SetAccount(socialtest.Account{Subject: subject, Claims: map[string]any{"email": email, "email_verified": true}})
		s.newBrowser()
		f, _ := s.signInWith("sign_in", cid)
		if f.State != "active" || stepMessage(f, "error.connection_account_exists") == nil {
			t.Fatalf("%s: flow %+v", subject, f)
		}
		s.expectNoSession(subject)
	}

	// An unverified identifier from the Admin API is an address of its identity.
	var ident map[string]any
	if st := s.jsonDo("POST", s.adm.URL+"/admin/v1/tenants/"+s.tn.ID+"/identities", map[string]any{
		"traits": map[string]any{"email": "admin@example.com"}}, s.key, &ident); st != http.StatusCreated {
		t.Fatalf("identity: %d %v", st, ident)
	}
	expectExists(trusted, "sub-admin-1", "admin@example.com")
	expectExists(untrusted, "sub-admin-2", "admin@example.com")
	if row, _ := s.identifierRow("admin@example.com"); row.identityID != ident["id"] || row.verified {
		t.Fatalf("the identifier from the Admin API: %+v", row)
	}

	// An unverified identifier from a connection.
	s.p.SetAccount(socialtest.Account{Subject: "sub-first", Claims: map[string]any{"email": "eve@example.com", "email_verified": true}})
	first := s.upstreamIdentity(untrusted)
	expectExists(untrusted, "sub-second", "eve@example.com")
	if row, _ := s.identifierRow("eve@example.com"); row.identityID != first {
		t.Fatalf("the identifier after a second unverified address: %+v", row)
	}
	s.p.SetAccount(socialtest.Account{Subject: "sub-proved", Claims: map[string]any{"email": "eve@example.com", "email_verified": true}})
	proved := s.upstreamIdentity(trusted)
	if row, _ := s.identifierRow("eve@example.com"); row.identityID != proved || !row.verified || row.source != store.IdentifierSourceConnection {
		t.Fatalf("the identifier after a verified address: %+v", row)
	}
	if got, _ := s.s.Q().GetIdentity(context.Background(), s.tn.ID, first); len(got.Identifiers) != 0 {
		t.Fatalf("the first identity kept the identifier: %+v", got.Identifiers)
	}

	// A verified identifier of a different identity.
	expectExists(trusted, "sub-third", "eve@example.com")
	expectExists(untrusted, "sub-fourth", "eve@example.com")
}

// In the settings flow, a link to an enabled connection is a sign-in method (record
// 0032, item 79): the identity can remove its last passkey. After that, the
// link is the last sign-in method, and the settings flow refuses its removal.
func TestSocialSettingsCountsTheConnection(t *testing.T) {
	s := newSocialE2E(t, true)
	cid := s.untrustedConnection()
	ctx := context.Background()
	s.p.SetAccount(socialtest.Account{Subject: "sub-settings", Claims: map[string]any{"email": "carol@example.com", "email_verified": true}})
	carol := s.upstreamIdentity(cid)
	passkey := &store.Credential{TenantID: s.tn.ID, ID: id.New(id.Credential), IdentityID: carol, Type: store.CredentialPasskey,
		WebAuthnID: []byte(id.Secret(16)), Data: json.RawMessage(`{}`)}
	if err := s.s.Q().CreateCredential(ctx, passkey); err != nil {
		t.Fatal(err)
	}
	creds, err := s.s.Q().ListCredentials(ctx, s.tn.ID, carol)
	if err != nil {
		t.Fatal(err)
	}
	var link string
	for _, c := range creds {
		if c.Type == store.CredentialConnection {
			link = c.ID
		}
	}
	remove := func(credentialID string) int {
		t.Helper()
		f := s.start("settings")
		if f.Step == nil || f.Step.Name != "settings" {
			t.Fatalf("settings flow %+v", f)
		}
		var out map[string]any
		return s.jsonDo("POST", s.pub.URL+"/v1/flows/"+f.ID+"/submit", map[string]any{"step": "settings",
			"values": map[string]any{"remove_credential": credentialID}}, map[string]string{"X-OathID-CSRF": f.CSRFToken}, &out)
	}
	if st := remove(passkey.ID); st != http.StatusOK {
		t.Fatalf("the removal of the passkey: status %d", st)
	}
	if st := remove(link); st != http.StatusBadRequest {
		t.Fatalf("the removal of the last link: status %d", st)
	}
	creds, _ = s.s.Q().ListCredentials(ctx, s.tn.ID, carol)
	if len(creds) != 1 || creds[0].ID != link {
		t.Fatalf("credentials %+v", creds)
	}
}
