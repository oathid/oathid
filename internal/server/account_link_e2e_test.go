package server

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/oathid/oathid/internal/connectors/socialtest"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

// The tests of issue #39: the account linking (record 0032, items 29, 30, 53, 56 and
// 79). OathID never links an account automatically. The person signs in with a
// method of the identity first, in the sign_in flow or in the settings flow.

// connectionCredentials returns the credentials of the type connection of the
// identity.
func (s *upE2E) connectionCredentials(identityID string) []*store.Credential {
	s.t.Helper()
	creds, err := s.s.Q().ListCredentials(context.Background(), s.tn.ID, identityID)
	if err != nil {
		s.t.Fatal(err)
	}
	var out []*store.Credential
	for _, c := range creds {
		if c.Type == store.CredentialConnection {
			out = append(out, c)
		}
	}
	return out
}

// expectNoAccount makes sure that the account with the subject at the connection
// has no link to an identity.
func (s *upE2E) expectNoAccount(connectionID, subject string) {
	s.t.Helper()
	if c, err := s.s.Q().GetConnectionCredential(context.Background(), s.tn.ID, connectionID, subject); err == nil {
		s.t.Fatalf("the account %s has a link to the identity %s", subject, c.IdentityID)
	}
}

// expectCredentialAudit makes sure that the audit log has the action for the
// credential, with the identity as the actor and the connection in the details.
func (s *upE2E) expectCredentialAudit(action, credentialID, identityID, connectionID string) {
	s.t.Helper()
	events, _, err := s.s.Q().ListAuditEvents(context.Background(), s.tn.ID, store.AuditFilter{Action: action, Target: credentialID},
		store.Page{Limit: 10})
	if err != nil {
		s.t.Fatal(err)
	}
	if len(events) != 1 || events[0].ActorType != "identity" || events[0].ActorID == nil || *events[0].ActorID != identityID {
		s.t.Fatalf("audit events %s of %s: %+v", action, credentialID, events)
	}
	var details map[string]any
	if err := json.Unmarshal(events[0].Details, &details); err != nil || details["connection_id"] != connectionID ||
		details["credential_type"] != "connection" || details["identity_id"] != identityID {
		s.t.Fatalf("details of %s: %s", action, events[0].Details)
	}
}

// redirectFor returns the redirect node with the name for the connection, or fails.
func redirectFor(t *testing.T, f upFlow, name, connectionID string) upNode {
	t.Helper()
	for _, n := range f.redirects() {
		if n.Name == name && n.Value == connectionID {
			return n
		}
	}
	t.Fatalf("the step %s has no redirect node %s for %s: %+v", f.step(), name, connectionID, f.Step)
	return upNode{}
}

// accountExists starts a sign_in flow in a new browser and signs in through the
// connection with the account of the provider. The address of the account belongs to
// an identity: the flow gets error.connection_account_exists. It returns the flow.
func (s *upE2E) accountExists(connectionID string) upFlow {
	s.t.Helper()
	s.newBrowser()
	f := s.begin("sign_in")
	s.viaNode(redirectFor(s.t, f, "connection", connectionID))
	got := s.read(f)
	if got.step() != "identifier" || got.message("error.connection_account_exists") == nil {
		s.t.Fatalf("flow after the upstream sign-in %+v", got)
	}
	return got
}

// withCode submits the identifier with the method email_code and the code of the
// email. It returns the flow after the code.
func (s *upE2E) withCode(f upFlow, email string) upFlow {
	s.t.Helper()
	code, st := s.send(f, "identifier", map[string]any{"identifier": email, "method": "email_code"})
	if st != http.StatusOK || code.step() != "code" {
		s.t.Fatalf("identifier: status %d, flow %+v", st, code)
	}
	got, st := s.send(code, "code", map[string]any{"code": s.latestCode()})
	if st != http.StatusOK {
		s.t.Fatalf("code: status %d, flow %+v", st, got)
	}
	return got
}

// The acceptance criterion of issue #39: an identity with email codes links the
// account at the test provider after a sign-in with its email code. Then the email
// code and the provider sign in to the same identity. The upstream sign-in alone
// makes no link.
func TestAccountLinkInSignIn(t *testing.T) {
	s := newUpE2E(t)
	corp := s.enterprise("Example Corp", nil)
	s.signIn("ada@example.com")
	ada := s.identityOf("ada@example.com").ID
	s.p.SetAccount(socialtest.Account{Subject: "ada-sub", Claims: map[string]any{"email": "ada@example.com", "email_verified": true}})

	// The upstream sign-in: the message with the name of the connection, and the
	// hint. No link.
	f := s.accountExists(corp)
	m := f.message("error.connection_account_exists")
	hint := f.node("text", "connection_link_hint")
	if m.Context["name"] != "Example Corp" || hint == nil || hint.Text.Key != "info.connection_link_hint" ||
		hint.Text.Text != "Sign in with your other method. Then you can link {name}." || hint.Text.Context["name"] != "Example Corp" {
		t.Fatalf("identifier step %+v", f.Step)
	}
	s.expectNoAccount(corp, "ada-sub")
	if len(s.connectionCredentials(ada)) != 0 {
		t.Fatal("OathID linked the account automatically")
	}
	// A read of the flow shows the hint.
	if again := s.read(f); again.node("text", "connection_link_hint") == nil {
		t.Fatalf("read %+v", again.Step)
	}

	// The email code of the identity gives the step link_connection.
	link := s.withCode(f, "ada@example.com")
	text := link.node("text", "link_connection")
	if link.step() != "link_connection" || text == nil || text.Text.Key != "info.connection_link" ||
		text.Text.Context["name"] != "Example Corp" || text.Text.Context["account"] != "ada@example.com" ||
		len(link.Step.Nodes) != 3 || link.Step.Nodes[1].Value != "link" || link.Step.Nodes[1].Label.Key != "button.connection_link" ||
		link.Step.Nodes[1].Label.Text != "Link Example Corp" || link.Step.Nodes[2].Value != "skip" {
		t.Fatalf("step link_connection %+v", link.Step)
	}
	// The step link_connection comes before the session.
	s.expectNoSession("the step link_connection")
	done, st := s.send(link, "link_connection", map[string]any{"action": "link"})
	if st != http.StatusOK || done.State != "completed" || done.Result == nil || done.Result.Type != "session" {
		t.Fatalf("link: status %d, flow %+v", st, done)
	}
	creds := s.connectionCredentials(ada)
	if len(creds) != 1 {
		t.Fatalf("credentials of the type connection %+v", creds)
	}
	if c, err := s.s.Q().GetConnectionCredential(context.Background(), s.tn.ID, corp, "ada-sub"); err != nil || c.ID != creds[0].ID {
		t.Fatalf("the account has no link to the credential: %v", err)
	}
	s.expectCredentialAudit("credential.added", creds[0].ID, ada, corp)

	// The two methods sign in to the same identity: the provider here, and the email
	// code below.
	if got := s.upstreamIdentity(corp); got != ada {
		t.Fatalf("the provider signs in to %s, want %s", got, ada)
	}

	// An identity has one account at each connection: a different account with the
	// same address gets no step link_connection.
	s.p.SetAccount(socialtest.Account{Subject: "ada-second", Claims: map[string]any{"email": "ada@example.com", "email_verified": true}})
	f = s.accountExists(corp)
	done = s.withCode(f, "ada@example.com")
	if done.State != "completed" || done.Result == nil || len(s.connectionCredentials(ada)) != 1 {
		t.Fatalf("a second account at the connection: flow %+v", done)
	}
	s.expectNoAccount(corp, "ada-second")
	if sess, err := s.s.Q().GetSession(context.Background(), s.tn.ID, done.Result.SessionID); err != nil || sess.IdentityID != ada {
		t.Fatalf("the email code signs in to a different identity: %v", err)
	}
	if ids := s.identitiesWith("ada@example.com"); len(ids) != 1 || ids[0] != ada {
		t.Fatalf("identities %v", ids)
	}
}

// The kept account gives no link without a sign-in to the identity of its address:
//
//   - A submit of the step link_connection without the sign-in gets step_mismatch.
//   - A sign-in to a different identity in the same flow gives no step
//     link_connection: a link to a different identity is not possible.
//   - A different flow of the same browser does not have the kept account.
//   - The action skip makes no link.
//   - A sign-in link that moves the flow to a different browser removes the kept
//     account (record 0032, item 30).
func TestAccountLinkOnlyAfterSignIn(t *testing.T) {
	s := newUpE2E(t)
	corp := s.enterprise("Example Corp", nil)
	s.setSignIn([]string{"passkey", "email_code", "magic_link"}, true)
	s.signIn("ada@example.com")
	ada := s.identityOf("ada@example.com").ID
	s.newBrowser()
	s.signIn("bob@example.com")
	bob := s.identityOf("bob@example.com").ID
	s.p.SetAccount(socialtest.Account{Subject: "ada-sub", Claims: map[string]any{"email": "ada@example.com", "email_verified": true}})
	noLinks := func(what string) {
		t.Helper()
		s.expectNoAccount(corp, "ada-sub")
		if len(s.connectionCredentials(ada)) != 0 || len(s.connectionCredentials(bob)) != 0 {
			t.Fatalf("%s: a link", what)
		}
	}

	f := s.accountExists(corp)
	if _, st := s.send(f, "link_connection", map[string]any{"action": "link"}); st != http.StatusConflict {
		t.Fatalf("link without a sign-in: status %d", st)
	}
	// A sign-in to a different identity.
	if done := s.withCode(f, "bob@example.com"); done.State != "completed" {
		t.Fatalf("sign-in of a different identity %+v", done)
	}
	noLinks("a different identity")

	// A different flow of the same browser.
	f = s.accountExists(corp)
	other := s.begin("sign_in")
	if done := s.withCode(other, "ada@example.com"); done.State != "completed" {
		t.Fatalf("a different flow %+v", done)
	}
	noLinks("a different flow")
	// The flow of the kept account asks, and skip makes no link.
	link := s.withCode(f, "ada@example.com")
	if link.step() != "link_connection" {
		t.Fatalf("flow of the kept account %+v", link)
	}
	if done, st := s.send(link, "link_connection", map[string]any{"action": "skip"}); st != http.StatusOK || done.State != "completed" {
		t.Fatalf("skip: status %d, flow %+v", st, done)
	}
	noLinks("skip")

	// The attack: a sign-in link to the address of the identity that a different
	// browser opens. The refusal: the move removes the kept account.
	f = s.accountExists(corp)
	if code, st := s.send(f, "identifier", map[string]any{"identifier": "ada@example.com", "method": "magic_link"}); st != http.StatusOK ||
		code.step() != "code" {
		t.Fatalf("magic link: status %d, flow %+v", st, code)
	}
	token := s.latestLinkToken()
	s.newBrowser()
	var confirm map[string]any
	if st := s.jsonDo("POST", s.pub.URL+"/v1/links", map[string]any{"token": token, "confirm": true}, nil, &confirm); st != http.StatusOK ||
		confirm["flow_id"] != f.ID {
		t.Fatalf("confirm: status %d, %v", st, confirm)
	}
	var moved upFlow
	if st := s.jsonDo("GET", s.pub.URL+"/v1/flows/"+f.ID, nil, nil, &moved); st != http.StatusOK || moved.State != "completed" {
		t.Fatalf("flow in the second browser: status %d, flow %+v", st, moved)
	}
	noLinks("a sign-in link in a different browser")
	if s.keepsAccount(f.ID) {
		t.Fatal("the moved flow keeps the account")
	}

	// The end of the flow removes the kept account: a cancel, and a completion.
	f = s.accountExists(corp)
	if !s.keepsAccount(f.ID) {
		t.Fatal("the flow does not keep the account")
	}
	if resp, _ := s.do("DELETE", s.pub.URL+"/v1/flows/"+f.ID, nil, f.headers()); resp.StatusCode != http.StatusNoContent || s.keepsAccount(f.ID) {
		t.Fatalf("cancel: status %d, kept %v", resp.StatusCode, s.keepsAccount(f.ID))
	}
	// The completion of a registration in the flow.
	f = s.accountExists(corp)
	done := s.withCode(f, "carol@example.com")
	if done.step() == "passkey_enroll" {
		done, _ = s.send(done, "passkey_enroll", map[string]any{"action": "skip"})
	}
	if done.State != "completed" || s.keepsAccount(f.ID) {
		t.Fatalf("completion: flow %+v, kept %v", done, s.keepsAccount(f.ID))
	}
}

// keepsAccount tells if the stored data of the flow has a kept account for a link.
func (s *upE2E) keepsAccount(flowID string) bool {
	s.t.Helper()
	var kept bool
	if err := s.s.Pool().QueryRow(context.Background(), `SELECT data ? 'linkable' FROM flows WHERE tenant_id = $1 AND id = $2`,
		s.tn.ID, flowID).Scan(&kept); err != nil {
		s.t.Fatal(err)
	}
	return kept
}

// sessionACR returns the ACR value of the session of the browser.
func (s *upE2E) sessionACR() string {
	s.t.Helper()
	var sess struct {
		ID string `json:"id"`
	}
	if st := s.jsonDo("GET", s.pub.URL+"/v1/session", nil, nil, &sess); st != http.StatusOK {
		s.t.Fatalf("session: status %d", st)
	}
	stored, err := s.s.Q().GetSession(context.Background(), s.tn.ID, sess.ID)
	if err != nil {
		s.t.Fatal(err)
	}
	return stored.ACR
}

// linkInText finds the token of a sign-in link in the text of an email.
var linkInText = regexp.MustCompile(`/v1/links/([A-Za-z0-9_.\-]+)`)

// latestLinkToken returns the token of the sign-in link of the last email.
func (s *upE2E) latestLinkToken() string {
	s.t.Helper()
	entries, err := s.s.Q().ListOutbox(context.Background(), s.tn.ID, store.OutboxEmail, 1)
	if err != nil || len(entries) == 0 {
		s.t.Fatalf("no email in the outbox: %v", err)
	}
	var m struct {
		Text string `json:"text"`
	}
	_ = json.Unmarshal(entries[0].Payload, &m)
	got := linkInText.FindStringSubmatch(m.Text)
	if got == nil {
		s.t.Fatalf("the email has no sign-in link: %s", entries[0].Payload)
	}
	return got[1]
}

// totpAt returns the TOTP code of the base32 secret at the time.
func totpAt(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	code, err := totp.GenerateCodeCustom(secret, at, totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// If the identity has a second factor, the step link_connection comes only after
// the second factor.
func TestAccountLinkNeedsTheSecondFactor(t *testing.T) {
	s := newUpE2E(t)
	corp := s.enterprise("Example Corp", nil)
	s.signIn("ada@example.com")
	ada := s.identityOf("ada@example.com").ID
	// An authenticator app through the settings flow.
	set := s.begin("settings")
	enroll, st := s.send(set, "settings", map[string]any{"action": "add_totp"})
	img := enroll.node("image", "totp_qr")
	if st != http.StatusOK || enroll.step() != "totp_enroll" || img == nil || img.Value == "" {
		t.Fatalf("add_totp: status %d, flow %+v", st, enroll)
	}
	secret := img.Value
	codes, st := s.send(enroll, "totp_enroll", map[string]any{"action": "submit", "totp_code": totpAt(t, secret, time.Now().Add(-30*time.Second))})
	if st != http.StatusOK || codes.step() != "recovery_codes" {
		t.Fatalf("totp_enroll: status %d, flow %+v", st, codes)
	}

	s.p.SetAccount(socialtest.Account{Subject: "ada-sub", Claims: map[string]any{"email": "ada@example.com", "email_verified": true}})
	f := s.accountExists(corp)
	second := s.withCode(f, "ada@example.com")
	if second.step() != "second_factor" {
		t.Fatalf("flow after the email code %+v", second)
	}
	if _, st := s.send(second, "link_connection", map[string]any{"action": "link"}); st != http.StatusConflict {
		t.Fatalf("link before the second factor: status %d", st)
	}
	link, st := s.send(second, "second_factor", map[string]any{"method": "totp", "totp_code": totpAt(t, secret, time.Now().Add(30*time.Second))})
	if st != http.StatusOK || link.step() != "link_connection" {
		t.Fatalf("second factor: status %d, flow %+v", st, link)
	}
	if done, st := s.send(link, "link_connection", map[string]any{"action": "link"}); st != http.StatusOK || done.State != "completed" {
		t.Fatalf("link: status %d, flow %+v", st, done)
	}
	if len(s.connectionCredentials(ada)) != 1 || s.sessionACR() != "urn:oathid:aal2" {
		t.Fatalf("credentials %+v, acr %s", s.connectionCredentials(ada), s.sessionACR())
	}
}

// The settings flow links a connection (record 0032, items 30 and 56):
//
//   - The group connection has a redirect node link_connection for each enabled
//     connection with a button that the identity does not have.
//   - A recent sign-in is necessary for the start. Else the flow goes to the step
//     step_up.
//   - After the callback, the step settings has success.connection_linked.
//   - An account of a different identity gets error.connection_linked_other: one
//     account at a provider gives one identity.
//   - The removal of the link stops the sign-in through that account.
func TestAccountLinkInSettings(t *testing.T) {
	s := newUpE2E(t)
	corp := s.enterprise("Example Corp", nil)
	other := s.enterprise("Other IdP", nil)
	hidden := s.enterprise("No Button", map[string]any{"button": false, "domains": []string{"hidden.example"}})
	s.signIn("ada@example.com")
	ada := s.identityOf("ada@example.com").ID
	browserA := s.client
	s.p.SetAccount(socialtest.Account{Subject: "ada-sub", Claims: map[string]any{"email": "ada@example.com", "email_verified": true}})

	f := s.begin("settings")
	n := redirectFor(t, f, "link_connection", corp)
	redirectFor(t, f, "link_connection", other)
	if n.Group != "connection" || n.Label.Key != "button.connection_link" || n.Label.Text != "Link Example Corp" ||
		n.Label.Context["name"] != "Example Corp" || n.URL != tenant.DevIssuer+"/v1/flows/"+f.ID+"/connections/"+corp {
		t.Fatalf("redirect node %+v", n)
	}
	for _, r := range f.redirects() {
		if r.Value == hidden {
			t.Fatalf("a node for a connection without a button %+v", r)
		}
	}
	if resp, _ := s.do("GET", s.pub.URL+"/v1/flows/"+f.ID+"/connections/"+hidden, nil, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("start of a connection without a button: status %d", resp.StatusCode)
	}

	// The link.
	resp := s.viaNode(n)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != tenant.DevUIURL+"/account?flow="+f.ID {
		t.Fatalf("callback: status %d, location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	got := s.read(f)
	m := got.message("success.connection_linked")
	creds := s.connectionCredentials(ada)
	if got.step() != "settings" || m == nil || m.Context["name"] != "Example Corp" || len(creds) != 1 {
		t.Fatalf("settings after the link %+v, credentials %+v", got, creds)
	}
	text := got.node("text", "credential."+creds[0].ID)
	if text == nil || text.Group != "connection" || text.Text.Context["name"] != "Example Corp" || text.Text.Context["type"] != "connection" {
		t.Fatalf("text of the link %+v", got.Step)
	}
	for _, r := range got.redirects() {
		if r.Value == corp {
			t.Fatalf("a link node for a linked connection %+v", r)
		}
	}
	if resp, _ := s.do("GET", s.pub.URL+"/v1/flows/"+f.ID+"/connections/"+corp, nil, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("start of a linked connection: status %d", resp.StatusCode)
	}
	s.expectCredentialAudit("credential.added", creds[0].ID, ada, corp)
	// The next submit removes the message.
	if after, _ := s.send(got, "settings", map[string]any{"action": "save_profile"}); after.message("success.connection_linked") != nil {
		t.Fatalf("the message after a submit %+v", after.Step)
	}
	// A callback without a link of the flow gives no message.
	s.callback(s.pub.URL + "/v1/connections/" + corp + "/callback?code=x&state=" + f.ID + ".not-the-state")
	if after := s.read(f); after.step() != "settings" || len(after.Step.Messages) != 0 {
		t.Fatalf("settings after a callback without a link %+v", after.Step)
	}
	if id := s.upstreamIdentity(corp); id != ada {
		t.Fatalf("the provider signs in to %s, want %s", id, ada)
	}

	// The same account and a different identity.
	s.newBrowser()
	s.signIn("bob@example.com")
	bob := s.identityOf("bob@example.com").ID
	g := s.begin("settings")
	s.viaNode(redirectFor(t, g, "link_connection", corp))
	if got := s.read(g); got.message("error.connection_linked_other") == nil || got.message("error.connection_linked_other").Context["name"] != "Example Corp" ||
		len(s.connectionCredentials(bob)) != 0 {
		t.Fatalf("settings of a different identity %+v", got)
	}

	// Without a recent sign-in, the start goes to the step step_up and to the UI,
	// not to the provider.
	s.client = browserA
	s.ageSession()
	f = s.begin("settings")
	before := s.p.LastAuthorization().Encode()
	resp, _ = s.do("GET", s.local(redirectFor(t, f, "link_connection", other).URL), nil, nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != tenant.DevUIURL+"/account?flow="+f.ID ||
		s.p.LastAuthorization().Encode() != before {
		t.Fatalf("start without a recent sign-in: status %d, location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	up := s.read(f)
	if up.step() != "step_up" {
		t.Fatalf("flow after the start %+v", up)
	}
	code, st := s.send(up, "step_up", map[string]any{"method": "email_code"})
	if st != http.StatusOK || code.step() != "code" {
		t.Fatalf("step_up: status %d, flow %+v", st, code)
	}
	back, st := s.send(code, "code", map[string]any{"code": s.latestCode()})
	if st != http.StatusOK || back.step() != "settings" || len(s.connectionCredentials(ada)) != 1 {
		t.Fatalf("code: status %d, flow %+v", st, back)
	}
	s.p.SetAccount(socialtest.Account{Subject: "ada-other", Claims: map[string]any{"email": "ada@example.com", "email_verified": true}})
	s.viaNode(redirectFor(t, back, "link_connection", other))
	if got := s.read(f); got.message("success.connection_linked") == nil || len(s.connectionCredentials(ada)) != 2 {
		t.Fatalf("link after the step-up %+v", got)
	}

	// The authentication must also be recent at the callback: the flow goes to the
	// step step_up without the link.
	third := s.enterprise("Third IdP", nil)
	f = s.begin("settings")
	cb := s.atProvider(s.toProvider(socialNode{URL: redirectFor(t, f, "link_connection", third).URL}))
	s.ageSession()
	if resp := s.callback(cb); resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != tenant.DevUIURL+"/account?flow="+f.ID {
		t.Fatalf("late callback: status %d, location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if got := s.read(f); got.step() != "step_up" || len(s.connectionCredentials(ada)) != 2 {
		t.Fatalf("flow after a late callback %+v, credentials %d", got, len(s.connectionCredentials(ada)))
	}
	code, st = s.send(s.read(f), "step_up", map[string]any{"method": "email_code"})
	if st != http.StatusOK || code.step() != "code" {
		t.Fatalf("step_up after a late callback: status %d, flow %+v", st, code)
	}
	if back, st := s.send(code, "code", map[string]any{"code": s.latestCode()}); st != http.StatusOK || back.step() != "settings" {
		t.Fatalf("step-up after a late callback: status %d, flow %+v", st, back)
	}

	// The removal of the link.
	got = s.read(f)
	rm, st := s.send(got, "settings", map[string]any{"remove_credential": creds[0].ID})
	if st != http.StatusOK || rm.message("success.credential_removed") == nil || len(s.connectionCredentials(ada)) != 1 {
		t.Fatalf("removal: status %d, flow %+v", st, rm)
	}
	s.expectNoAccount(corp, "ada-sub")
	s.expectCredentialAudit("credential.removed", creds[0].ID, ada, corp)
	// The account at the provider no longer signs in to the identity.
	s.p.SetAccount(socialtest.Account{Subject: "ada-sub", Claims: map[string]any{"email": "ada@example.com", "email_verified": true}})
	s.accountExists(corp)
	s.expectNoSession("the removed link")
}

// A native settings flow has no redirect node link_connection (record 0032, item 53):
// a native app links a connection on the account page in a browser. The removal of
// a link works in native mode.
func TestAccountLinkNativeSettings(t *testing.T) {
	s := newUpE2E(t)
	corp := s.enterprise("Example Corp", nil)
	s.enterprise("Other IdP", nil)
	s.p.SetAccount(socialtest.Account{Subject: "nat-sub", Claims: map[string]any{"email": "nat@example.com", "email_verified": true}})
	nat := s.upstreamIdentity(corp)
	creds := s.connectionCredentials(nat)
	if len(creds) != 1 {
		t.Fatalf("credentials %+v", creds)
	}
	// A native session of the identity, through its email code.
	s.nativeClient("cli_native", nativeReturnTo)
	verifier, challenge := pkce()
	f, st := s.beginNative("sign_in", "cli_native", challenge, "")
	if st != http.StatusCreated {
		t.Fatalf("native sign-in: status %d", st)
	}
	done := s.withCode(f, "nat@example.com")
	if done.State != "completed" || done.Result == nil || done.Result.Code == "" {
		t.Fatalf("native sign-in %+v", done)
	}
	hdr := map[string]string{"Authorization": "Bearer " + s.nativeToken(done.Result.Code, verifier)}

	var set upFlow
	if st := s.jsonDo("POST", s.pub.URL+"/v1/flows", map[string]any{"type": "settings", "client_id": "cli_native", "mode": "native"},
		hdr, &set); st != http.StatusCreated || set.step() != "settings" {
		t.Fatalf("native settings: status %d, flow %+v", st, set)
	}
	if len(set.redirects()) != 0 {
		t.Fatalf("a native settings flow has redirect nodes %+v", set.redirects())
	}
	text := set.node("text", "credential."+creds[0].ID)
	if text == nil || text.Group != "connection" || text.Text.Context["name"] != "Example Corp" {
		t.Fatalf("group connection %+v", set.Step)
	}
	if resp, _ := s.do("GET", s.pub.URL+"/v1/flows/"+set.ID+"/connections/"+corp, nil, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("start URL of a native settings flow: status %d", resp.StatusCode)
	}
	hdr["X-OathID-Flow-Token"] = set.FlowToken
	var rm upFlow
	if st := s.jsonDo("POST", s.pub.URL+"/v1/flows/"+set.ID+"/submit", map[string]any{"step": "settings",
		"values": map[string]any{"remove_credential": creds[0].ID}}, hdr, &rm); st != http.StatusOK || rm.message("success.credential_removed") == nil {
		t.Fatalf("native removal: status %d, flow %+v", st, rm)
	}
	if len(s.connectionCredentials(nat)) != 0 {
		t.Fatal("the link stays")
	}
	s.expectNoAccount(corp, "nat-sub")
}
