package flow

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/audit"
	"github.com/oathid/oathid/internal/events"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

// sessionOf returns the current session of the browser.
func sessionOf(t *testing.T, h *harness, b *browser) *store.Session {
	t.Helper()
	ses := b.do("GET", "/v1/session", nil, nil)
	expectStatus(t, ses, http.StatusOK, "")
	s, err := h.s.Q().GetSession(context.Background(), h.ten.ID, ses.body["id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// expectRecent makes sure that the session got a new authentication in the last
// minute, with the AMR value amr.
func expectRecent(t *testing.T, h *harness, b *browser, amr string) {
	t.Helper()
	s := sessionOf(t, h, b)
	if time.Since(s.AuthenticatedAt) > time.Minute || !slices.Contains(s.AMR, amr) {
		t.Fatalf("session authenticated at %s with amr %v", s.AuthenticatedAt, s.AMR)
	}
}

// expectPasswordStep makes sure that the response is the password step of the flow,
// with the identifier of the identity.
func expectPasswordStep(t *testing.T, res result, email string) {
	t.Helper()
	expectStatus(t, res, http.StatusOK, "")
	name, nodes := stepOf(t, res)
	if name != stepPassword || len(nodes) != 4 || nodeByName(nodes, "input", "identifier")["value"] != email ||
		nodeByName(nodes, "input", "password")["attributes"].(map[string]any)["autocomplete"] != "current-password" ||
		buttonKey(nodes, "action", "submit") != "button.sign_in" || buttonKey(nodes, "action", "back") != "button.use_other_method" {
		t.Fatalf("password step: %s", res.raw)
	}
}

// expectStepUpNodes makes sure that the response is the step_up step with the nodes
// want (see stepUpNodes). The status is 200 for a submit and 201 for a start.
func expectStepUpNodes(t *testing.T, res result, want string) []any {
	t.Helper()
	if res.status != http.StatusCreated {
		expectStatus(t, res, http.StatusOK, "")
	}
	name, nodes := stepOf(t, res)
	if got := strings.Join(stepUpNodes(nodes), " "); name != stepStepUp || got != want {
		t.Fatalf("step %s nodes %q, want %q: %s", name, got, want, res.raw)
	}
	return nodes
}

// TestSettingsStepUpPassword is the acceptance criterion "an identity with only a
// password can change its settings after the maximum age". The sign_in flow has only
// the password method. The step_up step offers the password, and after the correct
// password, OathID applies the change.
func TestSettingsStepUpPassword(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(false, methodPassword)
	h.createWithPassword("ada@example.com", "the first password")
	b := h.browser()
	_, res := signInPassword(t, b, "ada@example.com", "the first password")
	expectStatus(t, res, http.StatusOK, "")
	flowID, _ := startSettings(t, b)
	makeStale(t, h, b)

	nodes := expectStepUpNodes(t, b.submit(flowID, "settings", map[string]any{"action": "change_password"}),
		"step_up_intro method=password action=cancel")
	for _, n := range nodes {
		if m := n.(map[string]any); m["value"] == methodPassword &&
			(m["group"] != "password" || m["label"].(map[string]any)["key"] != "button.password") {
			t.Fatalf("password button %v", m)
		}
	}

	// The button goes to the password step. Its back action returns to the step_up
	// step.
	expectPasswordStep(t, b.submit(flowID, stepStepUp, map[string]any{"method": "password"}), "ada@example.com")
	expectStepUpNodes(t, b.submit(flowID, stepPassword, map[string]any{"action": "back"}), "step_up_intro method=password action=cancel")
	expectPasswordStep(t, b.submit(flowID, stepStepUp, map[string]any{"method": "password"}), "ada@example.com")

	// An incorrect password: the step stays, and the session gets no new
	// authentication.
	res = b.submit(flowID, stepPassword, map[string]any{"password": "an incorrect password", "action": "submit"})
	expectStatus(t, res, http.StatusBadRequest, "")
	if name, _ := stepOf(t, res); name != stepPassword || !slices.Equal(stepMessageKeys(t, res), []string{"error.password_invalid"}) {
		t.Fatalf("incorrect password: %s", res.raw)
	}
	if s := sessionOf(t, h, b); time.Since(s.AuthenticatedAt) < 30*time.Minute {
		t.Fatal("an incorrect password gave a new authentication")
	}

	// The correct password applies the pending change.
	res = b.submit(flowID, stepPassword, map[string]any{"password": "the first password", "action": "submit"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepPasswordCreate {
		t.Fatalf("after the password: %s", res.raw)
	}
	expectRecent(t, h, b, "pwd")
	res = b.submit(flowID, stepPasswordCreate, map[string]any{"password": "the second password"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepSettings || !slices.Equal(stepMessageKeys(t, res), []string{"success.password_saved"}) {
		t.Fatalf("after the new password: %s", res.raw)
	}
	_, res = signInPassword(t, h.browser(), "ada@example.com", "the second password")
	expectStatus(t, res, http.StatusOK, "")
}

// TestStepUpFlowPassword: the step_up flow offers the password for max_age, and not
// for acr_values with AAL2. The password alone cannot give AAL2.
func TestStepUpFlowPassword(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(false, methodPassword)
	h.createWithPassword("ada@example.com", "the first password")
	b := h.browser()
	_, res := signInPassword(t, b, "ada@example.com", "the first password")
	expectStatus(t, res, http.StatusOK, "")
	makeStale(t, h, b)
	before := sessionOf(t, h, b)
	ctx := context.Background()
	if ok, err := h.eng.CanStepUp(ctx, h.ten, before, session.AAL1); err != nil || !ok {
		t.Fatalf("CanStepUp AAL1: %v %v", ok, err)
	}
	if ok, err := h.eng.CanStepUp(ctx, h.ten, before, session.AAL2); err != nil || ok {
		t.Fatalf("CanStepUp AAL2: %v %v", ok, err)
	}

	// A request for AAL2: the step offers no method, thus no password.
	res = b.start(map[string]any{"type": "step_up", "client_id": "cli_app", "acr_values": session.AAL2})
	expectStatus(t, res, http.StatusCreated, "")
	expectStepUpNodes(t, res, "step_up_unavailable action=cancel")
	expectStatus(t, b.submit(res.body["id"].(string), stepStepUp, map[string]any{"method": "password"}), http.StatusBadRequest, "validation_failed")

	// max_age only: the password.
	res = b.start(map[string]any{"type": "step_up", "client_id": "cli_app", "max_age": 0, "return_to": "http://localhost:3002/orders"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	expectStepUpNodes(t, res, "step_up_intro method=password action=cancel")
	expectPasswordStep(t, b.submit(flowID, stepStepUp, map[string]any{"method": "password"}), "ada@example.com")
	res = b.submit(flowID, stepPassword, map[string]any{"password": "the first password"})
	expectStatus(t, res, http.StatusOK, "")
	result, _ := res.body["result"].(map[string]any)
	if res.body["state"] != "completed" || result["session_id"] != before.ID || result["redirect_to"] != "http://localhost:3002/orders" {
		t.Fatalf("result: %s", res.raw)
	}
	expectRecent(t, h, b, "pwd")
	if s := sessionOf(t, h, b); s.ACR != session.AAL1 {
		t.Fatalf("acr %s", s.ACR)
	}
}

// TestStepUpPasswordWithSecondFactor: for an identity with a second factor, a request
// for AAL2 does not offer the password. In the settings flow, the step_up step offers
// the password, but the password alone is not sufficient: the person must also use
// the second factor. The second_factor step of a sign-in never offers the password.
func TestStepUpPasswordWithSecondFactor(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(true)
	h.createWithPassword("ada@example.com", "the first password")
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	secret := enrollTOTP(t, h, b)

	res := b.start(map[string]any{"type": "step_up", "client_id": "cli_app", "acr_values": session.AAL2})
	expectStatus(t, res, http.StatusCreated, "")
	expectStepUpNodes(t, res, "step_up_intro totp_code method=totp method=email_code method=recovery_code action=cancel")
	expectStatus(t, b.submit(res.body["id"].(string), stepStepUp, map[string]any{"method": "password"}), http.StatusBadRequest, "validation_failed")

	flowID, _ := startSettings(t, b)
	makeStale(t, h, b)
	expectStepUpNodes(t, b.submit(flowID, "settings", map[string]any{"action": "change_password"}),
		"step_up_intro totp_code method=totp method=email_code method=password method=recovery_code action=cancel")
	expectPasswordStep(t, b.submit(flowID, stepStepUp, map[string]any{"method": "password"}), "ada@example.com")
	// After the password, the step offers the second factor only: no email code.
	expectStepUpNodes(t, b.submit(flowID, stepPassword, map[string]any{"password": "the first password"}),
		"step_up_intro totp_code method=totp method=recovery_code action=cancel")
	if s := sessionOf(t, h, b); time.Since(s.AuthenticatedAt) < 30*time.Minute {
		t.Fatal("the password alone gave a new authentication")
	}
	res = b.submit(flowID, stepStepUp, map[string]any{"method": "totp", "totp_code": totpCode(t, secret, time.Now().Add(totpPeriod*time.Second))})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepPasswordCreate {
		t.Fatalf("after the TOTP code: %s", res.raw)
	}

	// The second_factor step of a sign-in with an email code.
	b2 := h.browser()
	_, res = signInEmail(t, h, b2, "ada@example.com")
	if name, nodes := stepOf(t, res); name != stepSecondFactor || buttonKey(nodes, "method", "password") != "" {
		t.Fatalf("second_factor: %s", res.raw)
	}
}

// newRefreshToken adds a refresh token of the session s.
func (h *harness) newRefreshToken(s *store.Session) *store.RefreshToken {
	h.t.Helper()
	rt := &store.RefreshToken{TenantID: h.ten.ID, ID: id.New(id.Refresh), TokenHash: id.Hash(id.Secret(32)), SessionID: &s.ID,
		IdentityID: s.IdentityID, ClientID: "cli_app", Scopes: []string{"openid"}, AuthTime: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	if err := h.s.Q().CreateRefreshToken(context.Background(), rt); err != nil {
		h.t.Fatal(err)
	}
	return rt
}

// refreshRevoked tells if the refresh token is revoked.
func (h *harness) refreshRevoked(rt *store.RefreshToken) bool {
	h.t.Helper()
	got, err := h.s.Q().GetRefreshToken(context.Background(), h.ten.ID, rt.ID)
	if err != nil {
		h.t.Fatal(err)
	}
	return got.RevokedAt != nil
}

// sessionWebhook adds a webhook for the event oathid.session.revoked.
func (h *harness) sessionWebhook() {
	h.t.Helper()
	ctx := context.Background()
	whID := id.New(id.Webhook)
	if err := h.s.Tx(ctx, func(q *store.Q) error {
		return q.CreateWebhook(ctx, &store.Webhook{
			TenantID: h.ten.ID, ID: whID, URL: "https://hooks.example.com/oathid", EventTypes: []string{events.SessionRevoked},
			Enabled: true, SecretEnc: sealSecret(h, whID),
		})
	}); err != nil {
		h.t.Fatal(err)
	}
}

// revokedEvents returns the cause of each oathid.session.revoked event in the outbox,
// by session ID.
func (h *harness) revokedEvents() map[string]string {
	h.t.Helper()
	es, err := h.s.Q().ListOutbox(context.Background(), h.ten.ID, store.OutboxWebhook, 100)
	if err != nil {
		h.t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range es {
		var p struct {
			Event struct {
				Type string         `json:"type"`
				Data map[string]any `json:"data"`
			} `json:"event"`
		}
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			h.t.Fatal(err)
		}
		if p.Event.Type == events.SessionRevoked {
			out[p.Event.Data["session_id"].(string)], _ = p.Event.Data["cause"].(string)
		}
	}
	return out
}

// expectSignOuts makes sure that each session of revoked is revoked as a sign-out by
// the identity, with its refresh token. Each session of active stays active.
func (h *harness) expectSignOuts(identityID string, revoked []*store.Session, tokens []*store.RefreshToken, active []*store.Session) {
	h.t.Helper()
	evs := h.revokedEvents()
	for _, s := range revoked {
		got, err := h.s.Q().GetSession(context.Background(), h.ten.ID, s.ID)
		if err != nil {
			h.t.Fatal(err)
		}
		if got.Active(time.Now()) || got.RevokeCause == nil || *got.RevokeCause != session.CauseSignOut {
			h.t.Fatalf("session %s: revoked %v cause %v", s.ID, got.RevokedAt, got.RevokeCause)
		}
		aes := h.auditEvents("session.revoked", s.ID)
		if len(aes) != 1 || aes[0].ActorType != audit.ActorIdentity || aes[0].ActorID == nil || *aes[0].ActorID != identityID {
			h.t.Fatalf("audit events of %s: %+v", s.ID, aes)
		}
		if evs[s.ID] != session.CauseSignOut {
			h.t.Fatalf("event of %s: %v", s.ID, evs)
		}
	}
	for _, rt := range tokens {
		if !h.refreshRevoked(rt) {
			h.t.Fatalf("refresh token %s is not revoked", rt.ID)
		}
	}
	for _, s := range active {
		if !h.sessionActive(s.ID) {
			h.t.Fatalf("session %s is not active", s.ID)
		}
		if _, found := evs[s.ID]; found {
			h.t.Fatalf("event of the active session %s", s.ID)
		}
	}
}

// expectPasswordAudit makes sure that the newest audit event of the action
// identity.password_changed has the change and the number of revoked sessions.
func (h *harness) expectPasswordAudit(identityID, change string, revoked int) {
	h.t.Helper()
	evs := h.auditEvents("identity.password_changed", identityID)
	if len(evs) == 0 {
		h.t.Fatal("no audit event identity.password_changed")
	}
	var d map[string]any
	if err := json.Unmarshal(evs[0].Details, &d); err != nil {
		h.t.Fatal(err)
	}
	if evs[0].ActorType != audit.ActorIdentity || evs[0].ActorID == nil || *evs[0].ActorID != identityID ||
		d["change"] != change || d["sessions_revoked"] != float64(revoked) || d["flow_id"] == nil {
		h.t.Fatalf("audit event %+v %v", evs[0], d)
	}
}

// TestSettingsPasswordRevokesOtherSessions is the acceptance criterion "after a
// change or a removal of a password, the other sessions and their refresh tokens stop
// working, and the current session stays". The first password of an identity is not
// a change: the other sessions stay.
func TestSettingsPasswordRevokesOtherSessions(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(true)
	h.sessionWebhook()
	ident := h.createIdentity("ada@example.com")
	bob := h.createIdentity("bob@example.com")
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	cur := sessionOf(t, h, b)
	curRT := h.newRefreshToken(cur)
	other1, tok1 := h.newSession(ident.ID, "Firefox", "192.0.2.10")
	other2, _ := h.newSession(ident.ID, "Safari", "192.0.2.11")
	rt2 := h.newRefreshToken(other2)
	bobS, _ := h.newSession(bob.ID, "Chrome", "192.0.2.20")
	bobRT := h.newRefreshToken(bobS)
	expectStatus(t, h.browser().do("GET", "/v1/session", nil, cookieHdr(tok1)), http.StatusOK, "")

	// The first password: no revocation.
	flowID, _ := startSettings(t, b)
	expectStatus(t, b.submit(flowID, "settings", map[string]any{"action": "set_password"}), http.StatusOK, "")
	expectStatus(t, b.submit(flowID, stepPasswordCreate, map[string]any{"password": "the first password"}), http.StatusOK, "")
	h.expectSignOuts(ident.ID, nil, nil, []*store.Session{cur, other1, other2, bobS})
	if len(h.auditEvents("identity.password_changed", "")) != 0 || h.refreshRevoked(rt2) {
		t.Fatal("the first password revoked a session")
	}

	// A change of the password.
	expectStatus(t, b.submit(flowID, "settings", map[string]any{"action": "change_password"}), http.StatusOK, "")
	res := b.submit(flowID, stepPasswordCreate, map[string]any{"password": "the second password"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepSettings {
		t.Fatalf("after the change: %s", res.raw)
	}
	h.expectSignOuts(ident.ID, []*store.Session{other1, other2}, []*store.RefreshToken{rt2}, []*store.Session{cur, bobS})
	if h.refreshRevoked(curRT) || h.refreshRevoked(bobRT) {
		t.Fatal("the change revoked the refresh token of the current session or of a different identity")
	}
	h.expectPasswordAudit(ident.ID, passwordReplaced, 2)
	// The cookie of a revoked session does not work. The current session works.
	expectStatus(t, h.browser().do("GET", "/v1/session", nil, cookieHdr(tok1)), http.StatusUnauthorized, "unauthenticated")
	expectStatus(t, b.do("GET", "/v1/session", nil, nil), http.StatusOK, "")

	// A removal of the password.
	other3, _ := h.newSession(ident.ID, "Edge", "192.0.2.12")
	rt3 := h.newRefreshToken(other3)
	creds, _ := h.passwordCreds(ident.ID)
	res = b.submit(flowID, "settings", map[string]any{"remove_credential": creds[0].ID})
	expectStatus(t, res, http.StatusOK, "")
	if creds, _ := h.passwordCreds(ident.ID); len(creds) != 0 {
		t.Fatal("the password is not removed")
	}
	h.expectSignOuts(ident.ID, []*store.Session{other3}, []*store.RefreshToken{rt3}, []*store.Session{cur, bobS})
	h.expectPasswordAudit(ident.ID, passwordRemoved, 1)
	if h.refreshRevoked(curRT) {
		t.Fatal("the removal revoked the refresh token of the current session")
	}
}

// TestPasswordResetRevokesOtherSessions is the acceptance criterion "after a password
// reset, the other sessions and their refresh tokens stop working, and the current
// session stays". The skip action keeps the sessions.
func TestPasswordResetRevokesOtherSessions(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(true)
	h.sessionWebhook()
	ident := h.createWithPassword("ada@example.com", "the old password value")
	before, beforeTok := h.newSession(ident.ID, "Firefox", "192.0.2.10")
	rt := h.newRefreshToken(before)
	expectStatus(t, h.browser().do("GET", "/v1/session", nil, cookieHdr(beforeTok)), http.StatusOK, "")

	// The skip action: no reset, no revocation.
	b := h.browser()
	flowID, _ := startRecovery(t, b, nil)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "ada@example.com", "method": "email_code"}), http.StatusOK, "")
	expectStatus(t, b.submit(flowID, "code", map[string]any{"code": h.newestEmail().Code}), http.StatusOK, "")
	expectStatus(t, b.submit(flowID, stepPasswordCreate, map[string]any{"action": "skip"}), http.StatusOK, "")
	skipped := sessionOf(t, h, b)
	h.expectSignOuts(ident.ID, nil, nil, []*store.Session{before, skipped})
	if h.refreshRevoked(rt) {
		t.Fatal("the skip action revoked a refresh token")
	}

	// The reset.
	r := h.browser()
	flowID, _ = startRecovery(t, r, nil)
	expectStatus(t, r.submit(flowID, "identifier", map[string]any{"identifier": "ada@example.com", "method": "email_code"}), http.StatusOK, "")
	expectStatus(t, r.submit(flowID, "code", map[string]any{"code": h.newestEmail().Code}), http.StatusOK, "")
	cur := sessionOf(t, h, r)
	curRT := h.newRefreshToken(cur)
	res := r.submit(flowID, stepPasswordCreate, map[string]any{"password": "the new password value"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepPasskeyEnroll {
		t.Fatalf("after the reset: %s", res.raw)
	}
	h.expectSignOuts(ident.ID, []*store.Session{before, skipped}, []*store.RefreshToken{rt}, []*store.Session{cur})
	if h.refreshRevoked(curRT) {
		t.Fatal("the reset revoked the refresh token of the current session")
	}
	h.expectPasswordAudit(ident.ID, passwordReset, 2)
	expectStatus(t, h.browser().do("GET", "/v1/session", nil, cookieHdr(beforeTok)), http.StatusUnauthorized, "unauthenticated")
	expectStatus(t, b.do("GET", "/v1/session", nil, nil), http.StatusUnauthorized, "unauthenticated")
	expectStatus(t, r.do("GET", "/v1/session", nil, nil), http.StatusOK, "")
}

// TestStepUpPasswordLowerTarget: a session at AAL2 whose identity can no longer get
// AAL2 (the person removed the passkey) gets a step_up flow at the lower level for
// max_age. The step then offers the password. The password and the email code
// together do not make AAL2 reachable, because a target above AAL1 stops the password.
func TestStepUpPasswordLowerTarget(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(true)
	ident := h.createWithPassword("ada@example.com", "the first password")
	auth := &softAuthenticator{rpID: "localhost", origin: "http://localhost:8000"}
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	addPasskey(t, b, auth)
	res := b.start(map[string]any{"type": "step_up", "client_id": "cli_app", "acr_values": session.AAL2})
	expectStatus(t, res, http.StatusCreated, "")
	_, nodes := stepOf(t, res)
	opts := nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any)
	res = b.submit(res.body["id"].(string), stepStepUp, map[string]any{"passkey": auth.get(t, opts)})
	expectStatus(t, res, http.StatusOK, "")
	if s := sessionOf(t, h, b); s.ACR != session.AAL2 {
		t.Fatalf("acr %s", s.ACR)
	}
	creds, err := h.s.Q().ListCredentials(context.Background(), h.ten.ID, ident.ID)
	if err != nil {
		t.Fatal(err)
	}
	flowID, _ := startSettings(t, b)
	for _, c := range creds {
		if c.Type == store.CredentialPasskey {
			expectStatus(t, b.submit(flowID, "settings", map[string]any{"remove_credential": c.ID}), http.StatusOK, "")
		}
	}
	makeStale(t, h, b)

	res = b.start(map[string]any{"type": "step_up", "client_id": "cli_app", "max_age": 0})
	expectStatus(t, res, http.StatusCreated, "")
	expectStepUpNodes(t, res, "step_up_intro method=email_code method=password action=cancel")
	flowID = res.body["id"].(string)
	expectPasswordStep(t, b.submit(flowID, stepStepUp, map[string]any{"method": "password"}), "ada@example.com")
	res = b.submit(flowID, stepPassword, map[string]any{"password": "the first password"})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" {
		t.Fatalf("after the password: %s", res.raw)
	}
	if s := sessionOf(t, h, b); s.ACR != session.AAL1 || time.Since(s.AuthenticatedAt) > time.Minute {
		t.Fatalf("session acr %s authenticated at %s", s.ACR, s.AuthenticatedAt)
	}
}

// TestPasswordAndEmailCodeAAL1: a password and an email code together give AAL1 and no
// "mfa" in the AMR values, because NIST SP 800-63B-4 does not accept email as an
// out-of-band authenticator. A password with TOTP or with a security key gives AAL2
// and "mfa".
func TestPasswordAndEmailCodeAAL1(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		name    string
		factors []factor
		acr     string
		amr     []string
	}{
		{"password and email code", []factor{{Method: methodPassword, AMR: []string{"pwd"}}, {Method: methodEmailCode, AMR: []string{"otp"}}},
			session.AAL1, []string{"pwd", "otp"}},
		{"email code and password", []factor{{Method: methodEmailCode, AMR: []string{"otp"}}, {Method: methodPassword, AMR: []string{"pwd"}}},
			session.AAL1, []string{"otp", "pwd"}},
		{"password and TOTP", []factor{{Method: methodPassword, AMR: []string{"pwd"}}, {Method: methodTOTP, AMR: []string{"otp"}}},
			session.AAL2, []string{"pwd", "otp", "mfa"}},
		{"password and security key", []factor{{Method: methodPassword, AMR: []string{"pwd"}}, {Method: methodSecurityKey, AMR: []string{"hwk"}}},
			session.AAL2, []string{"pwd", "hwk", "mfa"}},
		{"password, email code and TOTP", []factor{{Method: methodPassword, AMR: []string{"pwd"}}, {Method: methodEmailCode, AMR: []string{"otp"}},
			{Method: methodTOTP, AMR: []string{"otp"}}}, session.AAL2, []string{"pwd", "otp", "mfa"}},
		{"email code and TOTP", []factor{{Method: methodEmailCode, AMR: []string{"otp"}}, {Method: methodTOTP, AMR: []string{"otp"}}},
			session.AAL2, []string{"otp", "mfa"}},
	} {
		a := authState{}
		for _, f := range c.factors {
			f.At = now
			a.add(f)
		}
		if got := a.acr(); got != c.acr {
			t.Errorf("%s: acr %s, want %s", c.name, got, c.acr)
		}
		if got := a.amr(); !slices.Equal(got, c.amr) {
			t.Errorf("%s: amr %v, want %v", c.name, got, c.amr)
		}
	}
}

// TestPasswordSignInAAL2: a sign-in for AAL2 of an identity with a password and an
// email address, without a second factor, cannot use the email code after the
// password: the second_factor step shows that the person cannot get the level.
func TestPasswordSignInAAL2(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(false, methodEmailCode, methodPassword)
	h.createWithPassword("ada@example.com", "the first password")
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app", "acr_values": session.AAL2})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	expectPasswordStep(t, b.submit(flowID, "identifier", map[string]any{"identifier": "ada@example.com", "method": "password"}), "ada@example.com")
	res = b.submit(flowID, stepPassword, map[string]any{"password": "the first password"})
	expectStatus(t, res, http.StatusOK, "")
	name, nodes := stepOf(t, res)
	if got := strings.Join(stepUpNodes(nodes), " "); name != stepSecondFactor || got != "step_up_unavailable action=cancel" {
		t.Fatalf("second_factor %s %q: %s", name, got, res.raw)
	}
	expectStatus(t, b.submit(flowID, stepSecondFactor, map[string]any{"method": "email_code"}), http.StatusBadRequest, "validation_failed")
}
