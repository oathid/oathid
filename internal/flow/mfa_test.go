package flow

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

// signInEmail signs in the browser with an email code and returns the last response.
func signInEmail(t *testing.T, h *harness, b *browser, email string) (string, result) {
	t.Helper()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": email, "method": "email_code"}), http.StatusOK, "")
	res = b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusOK, "")
	return flowID, res
}

// totpCode returns the TOTP code of the base32 secret at the time.
func totpCode(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	code, err := totp.GenerateCodeCustom(secret, at, totpOpts)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// startSettings starts a settings flow with the session of the browser.
func startSettings(t *testing.T, b *browser) (string, result) {
	t.Helper()
	res := b.start(map[string]any{"type": "settings", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	name, _ := stepOf(t, res)
	if name != stepSettings {
		t.Fatalf("first step %s: %s", name, res.raw)
	}
	return res.body["id"].(string), res
}

// enrollTOTP adds an authenticator app through the settings flow of the browser. The
// session must be recent. It returns the base32 secret.
func enrollTOTP(t *testing.T, h *harness, b *browser) string {
	t.Helper()
	secret, _ := enrollTOTPCodes(t, h, b)
	return secret
}

// expectRecoveryCodes reads the codes of the recovery_codes step and submits done.
func expectRecoveryCodes(t *testing.T, b *browser, flowID string, res result) ([]string, result) {
	t.Helper()
	name, nodes := stepOf(t, res)
	n := nodeByName(nodes, "text", "recovery_codes")
	if name != stepRecoveryCodes || n == nil {
		t.Fatalf("no recovery_codes step: %s", res.raw)
	}
	var codes []string
	for _, v := range n["values"].([]any) {
		c := v.(string)
		if len(c) != 19 || c[4] != '-' || c[9] != '-' || c[14] != '-' {
			t.Fatalf("code form: %q", c)
		}
		codes = append(codes, c)
	}
	if len(codes) != 10 || n["text"].(map[string]any)["key"] != "info.recovery_codes" {
		t.Fatalf("recovery codes: %s", res.raw)
	}
	res = b.submit(flowID, "recovery_codes", map[string]any{"action": "done"})
	expectStatus(t, res, http.StatusOK, "")
	msgs := res.body["step"].(map[string]any)["messages"].([]any)
	if name, _ := stepOf(t, res); name != stepSettings || len(msgs) != 1 || msgs[0].(map[string]any)["key"] != "success.credential_added" {
		t.Fatalf("after the codes: %s", res.raw)
	}
	return codes, res
}

// enrollTOTPCodes is enrollTOTP, and it returns the recovery codes of the first
// second factor, or nil.
func enrollTOTPCodes(t *testing.T, h *harness, b *browser) (string, []string) {
	t.Helper()
	flowID, res := startSettings(t, b)
	_, nodes := stepOf(t, res)
	if nodeByName(nodes, "button", "action") == nil {
		t.Fatalf("settings nodes: %s", res.raw)
	}
	res = b.submit(flowID, "settings", map[string]any{"action": "add_totp"})
	expectStatus(t, res, http.StatusOK, "")
	name, nodes := stepOf(t, res)
	if name != stepTOTPEnroll {
		t.Fatalf("step %s: %s", name, res.raw)
	}
	img := nodeByName(nodes, "image", "totp_qr")
	if img == nil || !strings.HasPrefix(img["src"].(string), "data:image/png;base64,") {
		t.Fatalf("image node: %s", res.raw)
	}
	if img["label"].(map[string]any)["key"] != "image.totp_qr" || img["value_label"].(map[string]any)["key"] != "label.totp_secret" {
		t.Fatalf("image labels: %v", img)
	}
	secret := img["value"].(string)
	if len(secret) != 32 {
		t.Fatalf("secret length %d", len(secret))
	}
	if nodeByName(nodes, "text", "totp_secret") != nil {
		t.Fatal("the step has the text node totp_secret")
	}

	// An incorrect code does not add the app.
	wrong := "000000"
	if totpCode(t, secret, h.eng.now()) == wrong {
		wrong = "111111"
	}
	bad := b.submit(flowID, "totp_enroll", map[string]any{"action": "submit", "totp_code": wrong})
	expectStatus(t, bad, http.StatusBadRequest, "")
	_, nodes = stepOf(t, bad)
	if nodeMessageKey(nodes, "input", "totp_code") != "error.code_invalid" {
		t.Fatalf("message: %s", bad.raw)
	}

	res = b.submit(flowID, "totp_enroll", map[string]any{"action": "submit", "totp_code": totpCode(t, secret, h.eng.now())})
	expectStatus(t, res, http.StatusOK, "")
	var codes []string
	if name, _ := stepOf(t, res); name == stepRecoveryCodes {
		codes, res = expectRecoveryCodes(t, b, flowID, res)
	}
	name, nodes = stepOf(t, res)
	msgs := res.body["step"].(map[string]any)["messages"].([]any)
	if name != stepSettings || len(msgs) != 1 || msgs[0].(map[string]any)["key"] != "success.credential_added" {
		t.Fatalf("after the enrollment: %s", res.raw)
	}
	found := false
	for _, n := range nodes {
		m := n.(map[string]any)
		if m["type"] == "text" && strings.HasPrefix(m["name"].(string), "credential.") && m["group"] == "totp" {
			found = true
			if m["text"].(map[string]any)["context"].(map[string]any)["type"] != "totp" {
				t.Fatalf("credential context: %v", m)
			}
		}
	}
	if !found {
		t.Fatalf("no TOTP credential node: %s", res.raw)
	}
	res = b.submit(flowID, "settings", map[string]any{"action": "done"})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" || res.body["result"].(map[string]any)["type"] != "redirect" {
		t.Fatalf("done: %s", res.raw)
	}
	return secret, codes
}

// identityIDOf returns the identity of the session of the browser.
func identityIDOf(t *testing.T, b *browser) string {
	t.Helper()
	ses := b.do("GET", "/v1/session", nil, nil)
	expectStatus(t, ses, http.StatusOK, "")
	return ses.body["identity"].(map[string]any)["id"].(string)
}

func TestTOTPEnrollAndSecondFactor(t *testing.T) {
	h := newHarness(t)
	// A constant clock gives the same TOTP time steps on each run.
	now := time.Now().UTC().Truncate(time.Second)
	h.setClock(now)
	h.createIdentity("ada@example.com")
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	identityID := identityIDOf(t, b)
	secret := enrollTOTP(t, h, b)

	// The credential holds the secret only in encrypted form.
	creds, err := h.s.Q().ListCredentials(context.Background(), h.ten.ID, identityID)
	if err != nil || len(creds) != 2 || creds[0].Type != store.CredentialTOTP || creds[1].Type != store.CredentialRecoveryCodes {
		t.Fatalf("credentials: %v %v", creds, err)
	}
	if strings.Contains(string(creds[0].Data), secret) {
		t.Fatal("the credential data contains the secret")
	}

	// Sign-in: the email code, then the TOTP code. The enrollment used the code of
	// this time step, thus the sign-in uses the code of the next time step.
	b2 := h.browser()
	flowID, res := signInEmail(t, h, b2, "ada@example.com")
	name, nodes := stepOf(t, res)
	if name != stepSecondFactor || res.body["state"] != "active" {
		t.Fatalf("after the email code: %s", res.raw)
	}
	if nodeByName(nodes, "text", "second_factor_intro") == nil || nodeByName(nodes, "input", "totp_code") == nil {
		t.Fatalf("second_factor nodes: %s", res.raw)
	}
	for _, n := range nodes {
		if m := n.(map[string]any); m["name"] == "method" && m["value"] == "email_code" {
			t.Fatal("second_factor offers the email code after an email code")
		}
	}
	if b2.do("GET", "/v1/session", nil, nil).status != http.StatusUnauthorized {
		t.Fatal("a session exists before the second factor")
	}
	code := totpCode(t, secret, now.Add(totpPeriod*time.Second))
	res = b2.submit(flowID, "second_factor", map[string]any{"method": "totp", "totp_code": code})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" {
		t.Fatalf("second factor: %s", res.raw)
	}
	ses := b2.do("GET", "/v1/session", nil, nil)
	expectStatus(t, ses, http.StatusOK, "")
	amr := map[string]bool{}
	for _, v := range ses.body["amr"].([]any) {
		amr[v.(string)] = true
	}
	if !amr["otp"] || !amr["mfa"] || ses.body["acr"] != session.AAL2 {
		t.Fatalf("session: %s", ses.raw)
	}
	s, err := h.s.Q().GetSession(context.Background(), h.ten.ID, ses.body["id"].(string))
	if err != nil || len(s.Methods) != 2 || s.Methods[0] != "email_code" || s.Methods[1] != "totp" {
		t.Fatalf("session methods: %v %v", s, err)
	}

	// The same code a second time is a replay.
	b3 := h.browser()
	flowID, _ = signInEmail(t, h, b3, "ada@example.com")
	res = b3.submit(flowID, "second_factor", map[string]any{"method": "totp", "totp_code": code})
	expectStatus(t, res, http.StatusBadRequest, "")
	_, nodes = stepOf(t, res)
	if nodeMessageKey(nodes, "input", "totp_code") != "error.code_invalid" {
		t.Fatalf("replay: %s", res.raw)
	}

	// An identity that is disabled after the first factor gets no session.
	b4 := h.browser()
	flowID4, _ := signInEmail(t, h, b4, "ada@example.com")
	if _, err := h.s.Pool().Exec(context.Background(), `UPDATE identities SET state = 'disabled' WHERE id = $1`, identityID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.s.Pool().Exec(context.Background(), `UPDATE credentials SET data = jsonb_set(data, '{last_step}', '0')
		WHERE identity_id = $1`, identityID); err != nil {
		t.Fatal(err)
	}
	res = b4.submit(flowID4, "second_factor", map[string]any{"method": "totp", "totp_code": totpCode(t, secret, now.Add(-totpPeriod*time.Second))})
	if res.body["state"] != "failed" || b4.do("GET", "/v1/session", nil, nil).status != http.StatusUnauthorized {
		t.Fatalf("disabled identity: %s", res.raw)
	}
	if _, err := h.s.Pool().Exec(context.Background(), `UPDATE identities SET state = 'active' WHERE id = $1`, identityID); err != nil {
		t.Fatal(err)
	}
}

func TestTOTPGuessing(t *testing.T) {
	h := newHarness(t)
	if err := h.s.Q().CreateWebhook(context.Background(), &store.Webhook{
		TenantID: h.ten.ID, ID: "whk_test", URL: "http://127.0.0.1:1/hook", EventTypes: []string{"oathid.risk.decision"},
		Enabled: true, SecretEnc: []byte("x"),
	}); err != nil {
		t.Fatal(err)
	}
	h.createIdentity("ada@example.com")
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	identityID := identityIDOf(t, b)
	secret := enrollTOTP(t, h, b)

	b2 := h.browser()
	flowID, _ := signInEmail(t, h, b2, "ada@example.com")
	next := totpCode(t, secret, time.Now().Add(totpPeriod*time.Second))
	wrong := "000000"
	for _, c := range []string{totpCode(t, secret, time.Now()), next, totpCode(t, secret, time.Now().Add(-totpPeriod*time.Second))} {
		if c == wrong {
			wrong = "999999"
		}
	}
	for i := 1; i < h.maxCodeFailures(); i++ {
		expectStatus(t, b2.submit(flowID, "second_factor", map[string]any{"method": "totp", "totp_code": wrong}), http.StatusBadRequest, "")
	}
	res := b2.submit(flowID, "second_factor", map[string]any{"method": "totp", "totp_code": wrong})
	expectStatus(t, res, http.StatusTooManyRequests, "rate_limited")
	if res.header.Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}
	// The correct code does not help now.
	expectStatus(t, b2.submit(flowID, "second_factor", map[string]any{"method": "totp", "totp_code": next}), http.StatusTooManyRequests, "rate_limited")

	evs, _, err := h.s.Q().ListAuditEvents(context.Background(), h.ten.ID, store.AuditFilter{Action: "risk.decision", Target: identityID}, store.Page{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range evs {
		for _, c := range ev.CauseCodes {
			if c == "totp_guessing" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("no risk.decision audit event with totp_guessing: %d events", len(evs))
	}
	// The block does not lock the identity: the email code still works.
	ident, err := h.s.Q().GetIdentity(context.Background(), h.ten.ID, identityID)
	if err != nil || ident.LockedUntil != nil {
		t.Fatalf("identity: %v %v", ident, err)
	}
	var n int
	if err := h.s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND kind = 'webhook'
		AND payload::text LIKE '%oathid.risk.decision%' AND payload::text LIKE '%totp_guessing%'`, h.ten.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("no oathid.risk.decision event with totp_guessing")
	}
}

func TestSettingsNeedsSession(t *testing.T) {
	h := newHarness(t)
	b := h.browser()
	expectStatus(t, b.start(map[string]any{"type": "settings", "client_id": "cli_app"}), http.StatusUnauthorized, "unauthenticated")

	// A client without the first-party flag cannot start it, also with a session.
	h.createIdentity("ada@example.com")
	signInEmail(t, h, b, "ada@example.com")
	expectStatus(t, b.start(map[string]any{"type": "settings", "client_id": "cli_third"}), http.StatusForbidden, "first_party_required")

	// A native flow needs the bearer token of a first-party client: the session
	// cookie is not sufficient.
	expectStatus(t, b.start(map[string]any{"type": "settings", "client_id": "cli_app", "mode": "native"}), http.StatusUnauthorized, "unauthenticated")
}

func TestSettingsBoundToSession(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	h.createIdentity("bob@example.com")
	a := h.browser()
	signInEmail(t, h, a, "ada@example.com")
	flowID, _ := startSettings(t, a)

	// Browser B has the flow cookie and the CSRF token of A, but the session of Bob.
	b := h.browser()
	signInEmail(t, h, b, "bob@example.com")
	u := mustURL(t, h.srv.URL)
	for _, ck := range a.c.Jar.Cookies(u) {
		if strings.Contains(ck.Name, flowCookieBase) {
			b.c.Jar.SetCookies(u, []*http.Cookie{ck})
		}
	}
	b.csrf = a.csrf
	expectStatus(t, b.do("GET", "/v1/flows/"+flowID, nil, nil), http.StatusForbidden, "forbidden")
	expectStatus(t, b.submit(flowID, "settings", map[string]any{"action": "add_totp"}), http.StatusForbidden, "forbidden")

	// Without a session, the problem is unauthenticated.
	c := h.browser()
	for _, ck := range a.c.Jar.Cookies(u) {
		if strings.Contains(ck.Name, flowCookieBase) {
			c.c.Jar.SetCookies(u, []*http.Cookie{ck})
		}
	}
	expectStatus(t, c.do("GET", "/v1/flows/"+flowID, nil, nil), http.StatusUnauthorized, "unauthenticated")

	// The browser of A can read the flow.
	expectStatus(t, a.do("GET", "/v1/flows/"+flowID, nil, nil), http.StatusOK, "")
}

// makeStale sets the authentication time of the session of the browser to one hour
// ago.
func makeStale(t *testing.T, h *harness, b *browser) {
	t.Helper()
	ses := b.do("GET", "/v1/session", nil, nil)
	expectStatus(t, ses, http.StatusOK, "")
	if _, err := h.s.Pool().Exec(context.Background(), `UPDATE sessions SET authenticated_at = now() - interval '1 hour'
		WHERE id = $1`, ses.body["id"]); err != nil {
		t.Fatal(err)
	}
}

func TestSettingsStepUp(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	makeStale(t, h, b)
	flowID, _ := startSettings(t, b)

	// A stale session goes to step_up before the change.
	res := b.submit(flowID, "settings", map[string]any{"action": "add_totp"})
	expectStatus(t, res, http.StatusOK, "")
	name, nodes := stepOf(t, res)
	if name != stepStepUp || nodeByName(nodes, "text", "step_up_intro") == nil {
		t.Fatalf("stale session: %s", res.raw)
	}
	var cancel map[string]any
	for _, n := range nodes {
		if m := n.(map[string]any); m["name"] == "action" && m["value"] == "cancel" {
			cancel = m
		}
	}
	if cancel == nil || cancel["label"].(map[string]any)["key"] != "button.back_to_app" {
		t.Fatalf("cancel button: %s", res.raw)
	}

	// Cancel drops the pending change.
	res = b.submit(flowID, "step_up", map[string]any{"action": "cancel"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepSettings {
		t.Fatalf("cancel: %s", res.raw)
	}
	var pending int
	if err := h.s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM flows WHERE id = $1 AND data ? 'pending'`, flowID).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 0 {
		t.Fatal("the flow keeps the pending change after cancel")
	}

	// The change occurs after the authentication with an email code.
	res = b.submit(flowID, "settings", map[string]any{"action": "add_totp"})
	expectStatus(t, res, http.StatusOK, "")
	res = b.submit(flowID, "step_up", map[string]any{"method": "email_code"})
	expectStatus(t, res, http.StatusOK, "")
	if name, nodes := stepOf(t, res); name != stepCode || nodeByName(nodes, "button", "action") == nil {
		t.Fatalf("email code: %s", res.raw)
	}
	code := h.lastCode()

	// A loop of cancel and email code does not send more emails than the resend
	// limit permits.
	expectStatus(t, b.submit(flowID, "code", map[string]any{"action": "cancel"}), http.StatusOK, "")
	expectStatus(t, b.submit(flowID, "settings", map[string]any{"action": "add_totp"}), http.StatusOK, "")
	emails := h.emailCount()
	res = b.submit(flowID, "step_up", map[string]any{"method": "email_code"})
	expectStatus(t, res, http.StatusBadRequest, "")
	if msgs := res.body["step"].(map[string]any)["messages"].([]any); len(msgs) != 1 || msgs[0].(map[string]any)["key"] != "error.resend_limit" {
		t.Fatalf("second email: %s", res.raw)
	}
	if h.emailCount() != emails {
		t.Fatal("the flow sent a second email in the resend interval")
	}
	if _, err := h.s.Pool().Exec(context.Background(), `UPDATE flows SET data = jsonb_set(data, '{code_sent_at}',
		to_jsonb(now() - interval '1 minute')) WHERE id = $1`, flowID); err != nil {
		t.Fatal(err)
	}
	expectStatus(t, b.submit(flowID, "step_up", map[string]any{"method": "email_code"}), http.StatusOK, "")
	code = h.lastCode()
	res = b.submit(flowID, "code", map[string]any{"code": code})
	expectStatus(t, res, http.StatusOK, "")
	name, nodes = stepOf(t, res)
	if name != stepTOTPEnroll || nodeByName(nodes, "image", "totp_qr") == nil {
		t.Fatalf("after the step-up: %s", res.raw)
	}
	secret := nodeByName(nodes, "image", "totp_qr")["value"].(string)
	ses := b.do("GET", "/v1/session", nil, nil)
	at, err := time.Parse(time.RFC3339, ses.body["authenticated_at"].(string))
	if err != nil || time.Since(at) > time.Minute {
		t.Fatalf("the session has no new authentication: %s", ses.raw)
	}
	// One email code does not raise the level of the session.
	if got, _ := json.Marshal(ses.body["amr"]); ses.body["acr"] != session.AAL1 || string(got) != `["otp"]` {
		t.Fatalf("session after a step-up with an email code: %s", ses.raw)
	}
	res = b.submit(flowID, "totp_enroll", map[string]any{"totp_code": totpCode(t, secret, time.Now())})
	expectStatus(t, res, http.StatusOK, "")
	expectRecoveryCodes(t, b, flowID, res)

	// With a second factor, the email code alone is not sufficient.
	makeStale(t, h, b)
	_, res = startSettings(t, b)
	flowID = res.body["id"].(string)
	_, nodes = stepOf(t, res)
	var totpID string
	for _, n := range nodes {
		if m := n.(map[string]any); m["name"] == "remove_credential" && m["group"] == "totp" {
			totpID = m["value"].(string)
		}
	}
	if totpID == "" {
		t.Fatalf("no remove button: %s", res.raw)
	}
	res = b.submit(flowID, "settings", map[string]any{"remove_credential": totpID})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepStepUp {
		t.Fatalf("stale session with MFA: %s", res.raw)
	}
	expectStatus(t, b.submit(flowID, "step_up", map[string]any{"method": "email_code"}), http.StatusOK, "")
	res = b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusOK, "")
	name, nodes = stepOf(t, res)
	if name != stepStepUp || nodeByName(nodes, "input", "totp_code") == nil {
		t.Fatalf("after the email code with MFA: %s", res.raw)
	}
	for _, n := range nodes {
		if m := n.(map[string]any); m["name"] == "method" && m["value"] == "email_code" {
			t.Fatal("step_up offers the email code two times")
		}
	}
	res = b.submit(flowID, "step_up", map[string]any{"method": "totp", "totp_code": totpCode(t, secret, time.Now().Add(totpPeriod*time.Second))})
	expectStatus(t, res, http.StatusOK, "")
	msgs := res.body["step"].(map[string]any)["messages"].([]any)
	if name, _ := stepOf(t, res); name != stepSettings || len(msgs) != 1 || msgs[0].(map[string]any)["key"] != "success.credential_removed" {
		t.Fatalf("after the step-up with TOTP: %s", res.raw)
	}
	ses = b.do("GET", "/v1/session", nil, nil)
	if ses.body["acr"] != session.AAL2 {
		t.Fatalf("session after the step-up: %s", ses.raw)
	}
}

func TestPasskeyWithoutVerificationNeedsSecondFactor(t *testing.T) {
	h := newHarness(t)
	auth := &softAuthenticator{rpID: "localhost", origin: "http://localhost:8000"}
	b := h.browser()
	res := b.start(map[string]any{"type": "registration", "client_id": "cli_app"})
	flowID := res.body["id"].(string)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "grace@example.com", "method": "email_code"}), http.StatusOK, "")
	res = b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	_, nodes := stepOf(t, res)
	copts := nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any)
	expectStatus(t, b.submit(flowID, "passkey_enroll", map[string]any{"passkey": auth.create(t, copts)}), http.StatusOK, "")
	secret := enrollTOTP(t, h, b)

	auth.noUV = true
	b2 := h.browser()
	res = b2.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	flowID = res.body["id"].(string)
	_, nodes = stepOf(t, res)
	gopts := nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any)
	res = b2.submit(flowID, "identifier", map[string]any{"passkey": auth.get(t, gopts)})
	expectStatus(t, res, http.StatusOK, "")
	name, nodes := stepOf(t, res)
	if name != stepSecondFactor {
		t.Fatalf("passkey without user verification: %s", res.raw)
	}
	hasEmail := false
	for _, n := range nodes {
		if m := n.(map[string]any); m["name"] == "method" && m["value"] == "email_code" {
			hasEmail = true
		}
	}
	if !hasEmail || nodeByName(nodes, "passkey", "passkey") != nil {
		t.Fatalf("second_factor nodes: %s", res.raw)
	}
	res = b2.submit(flowID, "second_factor", map[string]any{"method": "totp", "totp_code": totpCode(t, secret, time.Now().Add(totpPeriod*time.Second))})
	expectStatus(t, res, http.StatusOK, "")
	ses := b2.do("GET", "/v1/session", nil, nil)
	got, _ := json.Marshal(ses.body["amr"])
	if string(got) != `["hwk","otp","mfa"]` || ses.body["acr"] != session.AAL2 {
		t.Fatalf("session: %s", ses.raw)
	}

	// Without the email code in the sign_in flow, second_factor does not offer it.
	ctx := context.Background()
	def, err := h.s.Q().GetFlowDefinition(ctx, h.ten.ID, typeSignIn)
	if err != nil {
		t.Fatal(err)
	}
	def.Definition.Methods = []string{"passkey"}
	if err := h.s.Q().PutFlowDefinition(ctx, def, def.Version); err != nil {
		t.Fatal(err)
	}
	b3 := h.browser()
	res = b3.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	_, nodes = stepOf(t, res)
	gopts = nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any)
	res = b3.submit(res.body["id"].(string), "identifier", map[string]any{"passkey": auth.get(t, gopts)})
	expectStatus(t, res, http.StatusOK, "")
	_, nodes = stepOf(t, res)
	for _, n := range nodes {
		if m := n.(map[string]any); m["name"] == "method" && m["value"] == "email_code" {
			t.Fatalf("second_factor offers a method that the tenant turned off: %s", res.raw)
		}
	}
	if nodeByName(nodes, "input", "totp_code") == nil {
		t.Fatalf("no TOTP input: %s", res.raw)
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestSettingsPasskeys(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	auth := &softAuthenticator{rpID: "localhost", origin: "http://localhost:8000"}
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	flowID, res := startSettings(t, b)
	_, nodes := stepOf(t, res)
	copts := nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any)
	res = b.submit(flowID, "settings", map[string]any{"passkey": auth.create(t, copts)})
	expectStatus(t, res, http.StatusOK, "")
	_, nodes = stepOf(t, res)
	var passkeyID string
	for _, n := range nodes {
		if m := n.(map[string]any); m["name"] == "remove_credential" && m["group"] == "passkey" {
			passkeyID = m["value"].(string)
		}
	}
	if passkeyID == "" {
		t.Fatalf("no passkey after the add: %s", res.raw)
	}

	// Without the email code in the sign_in flow, the passkey is the last sign-in
	// method.
	ctx := context.Background()
	def, err := h.s.Q().GetFlowDefinition(ctx, h.ten.ID, typeSignIn)
	if err != nil {
		t.Fatal(err)
	}
	def.Definition.Methods = []string{"passkey"}
	if err := h.s.Q().PutFlowDefinition(ctx, def, def.Version); err != nil {
		t.Fatal(err)
	}
	res = b.submit(flowID, "settings", map[string]any{"remove_credential": passkeyID})
	expectStatus(t, res, http.StatusBadRequest, "")
	msgs := res.body["step"].(map[string]any)["messages"].([]any)
	if len(msgs) != 1 || msgs[0].(map[string]any)["key"] != "error.last_method" {
		t.Fatalf("last method: %s", res.raw)
	}

	def, _ = h.s.Q().GetFlowDefinition(ctx, h.ten.ID, typeSignIn)
	def.Definition.Methods = []string{"passkey", "email_code"}
	if err := h.s.Q().PutFlowDefinition(ctx, def, def.Version); err != nil {
		t.Fatal(err)
	}
	res = b.submit(flowID, "settings", map[string]any{"remove_credential": passkeyID})
	expectStatus(t, res, http.StatusOK, "")
	msgs = res.body["step"].(map[string]any)["messages"].([]any)
	if len(msgs) != 1 || msgs[0].(map[string]any)["key"] != "success.credential_removed" {
		t.Fatalf("remove: %s", res.raw)
	}
	creds, _ := h.s.Q().ListCredentials(ctx, h.ten.ID, identityIDOf(t, b))
	if len(creds) != 0 {
		t.Fatalf("credentials after the removal: %v", creds)
	}
}

func TestSettingsNative(t *testing.T) {
	h := newHarness(t)
	ident := h.createIdentity("native@example.com")
	ctx := context.Background()
	var s *store.Session
	if err := h.s.Tx(ctx, func(q *store.Q) error {
		var err error
		s, _, err = session.New(h.s).Create(ctx, q, h.ten, session.CreateParams{IdentityID: ident.ID, AMR: []string{"otp"}, ACR: session.AAL1})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	tok, err := h.km.Sign(ctx, h.ten.ID, keys.DefaultAlg, "at+jwt", map[string]any{
		"iss": h.ten.Issuer, "aud": h.ten.Issuer, "client_id": "cli_app", "exp": float64(4102444800), "sid": s.ID, "sub": ident.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	bearer := map[string]string{"Authorization": "Bearer " + tok}
	b := h.browser()
	res := b.do("POST", "/v1/flows", map[string]any{"type": "settings", "client_id": "cli_app", "mode": "native"}, bearer)
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	b.tok = res.body["flow_token"].(string)
	// Each request needs the flow token and the bearer token.
	expectStatus(t, b.do("GET", "/v1/flows/"+flowID, nil, b.headers()), http.StatusUnauthorized, "unauthenticated")
	hdr := b.headers()
	hdr["Authorization"] = bearer["Authorization"]
	res = b.do("POST", "/v1/flows/"+flowID+"/submit", map[string]any{"step": "settings", "values": map[string]any{"action": "done"}}, hdr)
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" || res.body["result"].(map[string]any)["type"] != "redirect" {
		t.Fatalf("native settings: %s", res.raw)
	}
}

// maxCodeFailures returns the number of incorrect codes after which the risk policy
// of the tenant blocks (the rule code_guessing).
func (h *harness) maxCodeFailures() int {
	h.t.Helper()
	pol, err := h.s.Q().GetRiskPolicy(context.Background(), h.ten.ID)
	if err != nil {
		h.t.Fatal(err)
	}
	return pol.Policy.CodeGuessing.MaxFailures
}
