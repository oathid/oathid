package flow

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/oathid/oathid/internal/keys"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

// addPasskey adds a passkey of auth through the settings flow of the browser.
func addPasskey(t *testing.T, b *browser, auth *softAuthenticator) {
	t.Helper()
	flowID, res := startSettings(t, b)
	_, nodes := stepOf(t, res)
	copts := nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any)
	res = b.submit(flowID, "settings", map[string]any{"passkey": auth.create(t, copts)})
	expectStatus(t, res, http.StatusOK, "")
	expectStatus(t, b.submit(flowID, "settings", map[string]any{"action": "done"}), http.StatusOK, "")
}

// stepUpNodes returns the names of the methods of a step_up step: the node name,
// and the value for a button.
func stepUpNodes(nodes []any) []string {
	var out []string
	for _, n := range nodes {
		m := n.(map[string]any)
		name := m["name"].(string)
		if v, ok := m["value"].(string); ok {
			name += "=" + v
		}
		out = append(out, name)
	}
	return out
}

func TestStepUpFlowBrowser(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	auth := &softAuthenticator{rpID: "localhost", origin: "http://localhost:8000"}
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	addPasskey(t, b, auth)
	before := b.do("GET", "/v1/session", nil, nil)
	if before.body["acr"] != session.AAL1 {
		t.Fatalf("session before the step-up: %s", before.raw)
	}
	makeStale(t, h, b)

	res := b.start(map[string]any{
		"type": "step_up", "client_id": "cli_app", "acr_values": "urn:example:unknown " + session.AAL2,
		"max_age": 0, "return_to": "http://localhost:3002/orders",
	})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	name, nodes := stepOf(t, res)
	got := strings.Join(stepUpNodes(nodes), " ")
	if name != stepStepUp || got != "step_up_intro passkey method=email_code action=cancel" {
		t.Fatalf("step_up nodes %q: %s", got, res.raw)
	}
	if nodeByName(nodes, "text", "step_up_intro")["text"].(map[string]any)["key"] != "info.step_up" {
		t.Fatalf("intro: %s", res.raw)
	}
	opts := nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any)
	if allow, _ := opts["allowCredentials"].([]any); len(allow) != 1 {
		t.Fatalf("passkey options: %v", opts)
	}

	res = b.submit(flowID, stepStepUp, map[string]any{"passkey": auth.get(t, opts)})
	expectStatus(t, res, http.StatusOK, "")
	result, _ := res.body["result"].(map[string]any)
	if res.body["state"] != "completed" || result["type"] != "session" || result["session_id"] != before.body["id"] ||
		result["redirect_to"] != "http://localhost:3002/orders" {
		t.Fatalf("result: %s", res.raw)
	}
	ses := b.do("GET", "/v1/session", nil, nil)
	amr, _ := json.Marshal(ses.body["amr"])
	at, err := time.Parse(time.RFC3339, ses.body["authenticated_at"].(string))
	if ses.body["id"] != before.body["id"] || ses.body["acr"] != session.AAL2 || string(amr) != `["otp","hwk","user","mfa"]` ||
		err != nil || time.Since(at) > time.Minute {
		t.Fatalf("session after the step-up: %s", ses.raw)
	}

	// The input errors.
	for name, body := range map[string]map[string]any{
		"negative max_age":    {"type": "step_up", "client_id": "cli_app", "max_age": -1},
		"too long acr_values": {"type": "step_up", "client_id": "cli_app", "acr_values": strings.Repeat("a", 1025)},
	} {
		if res := b.start(body); res.status != http.StatusBadRequest {
			t.Errorf("%s: status %d: %s", name, res.status, res.raw)
		}
	}
	expectStatus(t, b.start(map[string]any{"type": "step_up", "client_id": "cli_third"}), http.StatusForbidden, "first_party_required")
	expectStatus(t, h.browser().start(map[string]any{"type": "step_up", "client_id": "cli_app"}), http.StatusUnauthorized, "unauthenticated")
}

// TestStepUpOldFactorsDoNotRaise: only the factors of the step_up flow can raise the
// level. The email code of the sign-in and a new TOTP code do not give AAL2: the
// flow asks for a second new factor.
func TestStepUpOldFactorsDoNotRaise(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	secret := enrollTOTP(t, h, b)

	res := b.start(map[string]any{"type": "step_up", "client_id": "cli_app", "acr_values": session.AAL2})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	_, nodes := stepOf(t, res)
	if got := strings.Join(stepUpNodes(nodes), " "); got != "step_up_intro totp_code method=totp method=email_code method=recovery_code action=cancel" {
		t.Fatalf("step_up nodes %q", got)
	}
	res = b.submit(flowID, stepStepUp, map[string]any{"method": "totp", "totp_code": totpCode(t, secret, time.Now().Add(totpPeriod*time.Second))})
	expectStatus(t, res, http.StatusOK, "")
	name, nodes := stepOf(t, res)
	if got := strings.Join(stepUpNodes(nodes), " "); name != stepStepUp || got != "step_up_intro method=email_code method=recovery_code action=cancel" {
		t.Fatalf("after the TOTP code: %s %q", name, got)
	}
	if ses := b.do("GET", "/v1/session", nil, nil); ses.body["acr"] != session.AAL1 {
		t.Fatalf("the session changed before the end of the flow: %s", ses.raw)
	}
	expectStatus(t, b.submit(flowID, stepStepUp, map[string]any{"method": "email_code"}), http.StatusOK, "")
	res = b.submit(flowID, stepCode, map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" {
		t.Fatalf("after the email code: %s", res.raw)
	}
	ses := b.do("GET", "/v1/session", nil, nil)
	amr, _ := json.Marshal(ses.body["amr"])
	if ses.body["acr"] != session.AAL2 || string(amr) != `["otp","mfa"]` {
		t.Fatalf("session after the step-up: %s", ses.raw)
	}
}

// TestStepUpUnavailable: if no method of the person can give the target, the step has
// only the text step_up_unavailable and the cancel button. Without a target, the
// email code is sufficient.
func TestStepUpUnavailable(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("bob@example.com")
	b := h.browser()
	signInEmail(t, h, b, "bob@example.com")

	res := b.start(map[string]any{
		"type": "step_up", "client_id": "cli_app", "acr_values": session.AAL2, "return_to": "http://localhost:3002/orders",
	})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	_, nodes := stepOf(t, res)
	text := nodeByName(nodes, "text", "step_up_unavailable")
	if got := strings.Join(stepUpNodes(nodes), " "); got != "step_up_unavailable action=cancel" ||
		text["text"].(map[string]any)["key"] != "error.acr_unavailable" || text["text"].(map[string]any)["type"] != "error" {
		t.Fatalf("step_up nodes %q: %s", got, res.raw)
	}
	expectStatus(t, b.submit(flowID, stepStepUp, map[string]any{"method": "email_code"}), http.StatusBadRequest, "validation_failed")
	// The cancel goes back to the app, without a change of the session.
	res = b.submit(flowID, stepStepUp, map[string]any{"action": "cancel"})
	expectStatus(t, res, http.StatusOK, "")
	result, _ := res.body["result"].(map[string]any)
	if res.body["state"] != "failed" || result["type"] != "redirect" || result["redirect_to"] != "http://localhost:3002/orders" {
		t.Fatalf("cancel: %s", res.raw)
	}
	if got := b.do("GET", "/v1/flows/"+flowID, nil, nil); got.body["state"] != "failed" {
		t.Fatalf("the flow after the cancel: %s", got.raw)
	}

	// Without acr_values, the email code is sufficient. The level stays AAL1.
	makeStale(t, h, b)
	res = b.start(map[string]any{"type": "step_up", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID = res.body["id"].(string)
	expectStatus(t, b.submit(flowID, stepStepUp, map[string]any{"method": "email_code"}), http.StatusOK, "")
	res = b.submit(flowID, stepCode, map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" || res.body["result"].(map[string]any)["type"] != "session" {
		t.Fatalf("email code: %s", res.raw)
	}
	ses := b.do("GET", "/v1/session", nil, nil)
	at, _ := time.Parse(time.RFC3339, ses.body["authenticated_at"].(string))
	amr, _ := json.Marshal(ses.body["amr"])
	if ses.body["acr"] != session.AAL1 || string(amr) != `["otp"]` || time.Since(at) > time.Minute {
		t.Fatalf("session: %s", ses.raw)
	}
}

// TestSignInTargetUnavailable: a sign_in flow with acr_values adds second_factor
// after the first factor. If no method can give the target, the step has only the
// text and the cancel button, and the cancel ends the flow.
func TestSignInTargetUnavailable(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("bob@example.com")
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app", "acr_values": session.AAL2})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	expectStatus(t, b.submit(flowID, stepIdentifier, map[string]any{"identifier": "bob@example.com", "method": "email_code"}), http.StatusOK, "")
	res = b.submit(flowID, stepCode, map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusOK, "")
	name, nodes := stepOf(t, res)
	if got := strings.Join(stepUpNodes(nodes), " "); name != stepSecondFactor || got != "step_up_unavailable action=cancel" ||
		nodeByName(nodes, "button", "action")["label"].(map[string]any)["key"] != "button.cancel" {
		t.Fatalf("second_factor %q: %s", got, res.raw)
	}
	expectStatus(t, b.do("GET", "/v1/session", nil, nil), http.StatusUnauthorized, "unauthenticated")
	res = b.submit(flowID, stepSecondFactor, map[string]any{"action": "cancel"})
	expectStatus(t, res, http.StatusOK, "")
	// The cancel is stored: a submit after it finds a flow that is not active.
	if got := b.do("GET", "/v1/flows/"+flowID, nil, nil); got.body["state"] != "failed" {
		t.Fatalf("the flow after the cancel: %s", got.raw)
	}
	expectStatus(t, b.submit(flowID, stepSecondFactor, map[string]any{"action": "cancel"}), http.StatusConflict, "flow_not_active")
}

// TestACRValuesPreference: the target is the first requested value that the person
// can get. A person with the email code only cannot get AAL2: with "aal2 aal1" the
// sign_in flow and the step_up flow give AAL1, without the unavailable step.
func TestACRValuesPreference(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("bob@example.com")
	b := h.browser()
	both := session.AAL2 + " " + session.AAL1
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app", "acr_values": both})
	flowID := res.body["id"].(string)
	expectStatus(t, b.submit(flowID, stepIdentifier, map[string]any{"identifier": "bob@example.com", "method": "email_code"}), http.StatusOK, "")
	res = b.submit(flowID, stepCode, map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" {
		t.Fatalf("sign_in with %q: %s", both, res.raw)
	}

	res = b.start(map[string]any{"type": "step_up", "client_id": "cli_app", "acr_values": both})
	expectStatus(t, res, http.StatusCreated, "")
	flowID = res.body["id"].(string)
	_, nodes := stepOf(t, res)
	if got := strings.Join(stepUpNodes(nodes), " "); got != "step_up_intro method=email_code action=cancel" {
		t.Fatalf("step_up with %q: %q", both, got)
	}
	expectStatus(t, b.submit(flowID, stepStepUp, map[string]any{"method": "email_code"}), http.StatusOK, "")
	res = b.submit(flowID, stepCode, map[string]any{"code": h.lastCode()})
	if res.body["state"] != "completed" {
		t.Fatalf("step_up email code: %s", res.raw)
	}
	if ses := b.do("GET", "/v1/session", nil, nil); ses.body["acr"] != session.AAL1 {
		t.Fatalf("session: %s", ses.raw)
	}
}

// TestSignInCancelHasNoResult: the cancel of a sign_in flow of an app has no result,
// also with return_to. Only a step_up flow goes back to the app.
func TestSignInCancelHasNoResult(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("bob@example.com")
	b := h.browser()
	res := b.start(map[string]any{
		"type": "sign_in", "client_id": "cli_app", "acr_values": session.AAL2, "return_to": "http://localhost:3002/home",
	})
	flowID := res.body["id"].(string)
	expectStatus(t, b.submit(flowID, stepIdentifier, map[string]any{"identifier": "bob@example.com", "method": "email_code"}), http.StatusOK, "")
	expectStatus(t, b.submit(flowID, stepCode, map[string]any{"code": h.lastCode()}), http.StatusOK, "")
	res = b.submit(flowID, stepSecondFactor, map[string]any{"action": "cancel"})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "failed" || res.body["result"] != nil {
		t.Fatalf("cancel: %s", res.raw)
	}
}

// TestStepUpOtherSession: a step_up flow belongs to its session. The flow cookie and
// the CSRF token of the flow with the session cookie of a different person do not
// give access.
func TestStepUpOtherSession(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	h.createIdentity("bob@example.com")
	a := h.browser()
	signInEmail(t, h, a, "ada@example.com")
	res := a.start(map[string]any{"type": "step_up", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)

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
	expectStatus(t, b.submit(flowID, stepStepUp, map[string]any{"method": "email_code"}), http.StatusForbidden, "forbidden")
	expectStatus(t, b.do("DELETE", "/v1/flows/"+flowID, nil, b.headers()), http.StatusForbidden, "forbidden")
	expectStatus(t, a.do("GET", "/v1/flows/"+flowID, nil, nil), http.StatusOK, "")
}

func TestStepUpNative(t *testing.T) {
	h := newHarness(t)
	ident := h.createIdentity("native@example.com")
	ctx := context.Background()
	var s *store.Session
	if err := h.s.Tx(ctx, func(q *store.Q) error {
		var err error
		s, _, err = session.New(h.s).Create(ctx, q, h.ten, session.CreateParams{
			IdentityID: ident.ID, AMR: []string{"otp"}, ACR: session.AAL1, Methods: []string{methodEmailCode},
		})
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

	// A native step_up flow gives an authorization code, thus it needs PKCE.
	start := map[string]any{"type": "step_up", "client_id": "cli_app", "mode": "native"}
	expectStatus(t, b.do("POST", "/v1/flows", start, bearer), http.StatusBadRequest, "pkce_required")
	expectStatus(t, b.do("POST", "/v1/flows", map[string]any{
		"type": "step_up", "client_id": "cli_app", "mode": "native", "code_challenge": strings.Repeat("c", 43),
	}, nil), http.StatusUnauthorized, "unauthenticated")
	start["code_challenge"] = strings.Repeat("c", 43)
	start["state"] = "app-state"
	res := b.do("POST", "/v1/flows", start, bearer)
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	b.tok = res.body["flow_token"].(string)
	hdr := b.headers()
	hdr["Authorization"] = bearer["Authorization"]
	submit := func(step string, values map[string]any) result {
		t.Helper()
		return b.do("POST", "/v1/flows/"+flowID+"/submit", map[string]any{"step": step, "values": values}, hdr)
	}
	expectStatus(t, submit(stepStepUp, map[string]any{"method": "email_code"}), http.StatusOK, "")
	res = submit(stepCode, map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusOK, "")
	result, _ := res.body["result"].(map[string]any)
	if res.body["state"] != "completed" || result["type"] != "authorization_code" || result["code"] != "code_for_"+s.ID ||
		result["state"] != "app-state" || h.issuer.last.CodeChallenge != strings.Repeat("c", 43) {
		t.Fatalf("native result: %s", res.raw)
	}
}

// TestStepUpKeepsSessionLevel: a step_up flow without acr_values must give the level
// of the session again. One TOTP code does not give a new authentication time to a
// session at AAL2.
func TestStepUpKeepsSessionLevel(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	secret := enrollTOTP(t, h, b)
	// The session has AAL2, as after a sign-in with the email code and the TOTP code.
	ses := b.do("GET", "/v1/session", nil, nil)
	if _, err := h.s.Pool().Exec(context.Background(), `UPDATE sessions SET acr = $2 WHERE id = $1`, ses.body["id"], session.AAL2); err != nil {
		t.Fatal(err)
	}

	res := b.start(map[string]any{"type": "step_up", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	res = b.submit(flowID, stepStepUp, map[string]any{"method": "totp", "totp_code": totpCode(t, secret, time.Now().Add(totpPeriod*time.Second))})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepStepUp || res.body["state"] != "active" {
		t.Fatalf("after one TOTP code: %s", res.raw)
	}
	expectStatus(t, b.submit(flowID, stepStepUp, map[string]any{"method": "email_code"}), http.StatusOK, "")
	res = b.submit(flowID, stepCode, map[string]any{"code": h.lastCode()})
	if res.body["state"] != "completed" {
		t.Fatalf("after the email code: %s", res.raw)
	}
	if ses := b.do("GET", "/v1/session", nil, nil); ses.body["acr"] != session.AAL2 {
		t.Fatalf("session after the step-up: %s", ses.raw)
	}
}

// TestCanReachUserVerification: a passkey or a security key counts for AAL2 only if
// a WebAuthn credential of the identity did user verification before.
func TestCanReachUserVerification(t *testing.T) {
	for _, uv := range []bool{false, true} {
		data, err := json.Marshal(webauthn.Credential{Flags: webauthn.CredentialFlags{UserPresent: true, UserVerified: uv}})
		if err != nil {
			t.Fatal(err)
		}
		m := &identityMethods{ident: &store.Identity{}, webauthn: []*store.Credential{{Type: store.CredentialSecurityKey, Data: data}}}
		o := &op{f: &store.Flow{Type: typeStepUp}, d: &flowData{IdentityID: "idn_ada", Def: store.FlowDefinitionDoc{Methods: []string{methodPasskey}}}}
		o.d.Auth.TargetACR = session.AAL2
		if got := o.canReach(m, []string{methodPasskey}); got != uv {
			t.Errorf("user verification %v: canReach = %v", uv, got)
		}
		if len(o.d.Auth.Factors) != 0 {
			t.Fatal("canReach changed the factors of the flow")
		}
	}
}

// TestCanStepUp: the authorize endpoint asks if the person of a session can get a
// level. An identity that is not active cannot.
func TestCanStepUp(t *testing.T) {
	h := newHarness(t)
	ident := h.createIdentity("ada@example.com")
	ctx := context.Background()
	var s *store.Session
	if err := h.s.Tx(ctx, func(q *store.Q) error {
		var err error
		s, _, err = session.New(h.s).Create(ctx, q, h.ten, session.CreateParams{IdentityID: ident.ID, AMR: []string{"otp"}, ACR: session.AAL1})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for acr, want := range map[string]bool{session.AAL1: true, session.AAL2: false} {
		if got, err := h.eng.CanStepUp(ctx, h.ten, s, acr); err != nil || got != want {
			t.Errorf("CanStepUp(%s) = %v %v, want %v", acr, got, err, want)
		}
	}
	missing := *s
	missing.IdentityID = "idn_missing"
	if got, err := h.eng.CanStepUp(ctx, h.ten, &missing, session.AAL1); err != nil || got {
		t.Errorf("CanStepUp for a missing identity = %v %v, want false", got, err)
	}
	if _, err := h.s.Pool().Exec(ctx, `UPDATE identities SET state = 'disabled' WHERE id = $1`, ident.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := h.eng.CanStepUp(ctx, h.ten, s, session.AAL1); err != nil || got {
		t.Errorf("CanStepUp for a disabled identity = %v %v, want false", got, err)
	}
}

// TestStepUpLevelOutOfReach: if the person cannot get the level of the session again,
// for example after the removal of a method, the step_up flow accepts a lower level.
// The session then gets that level and the AMR values of the new factors only.
func TestStepUpLevelOutOfReach(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("bob@example.com")
	b := h.browser()
	signInEmail(t, h, b, "bob@example.com")
	ses := b.do("GET", "/v1/session", nil, nil)
	if _, err := h.s.Pool().Exec(context.Background(), `UPDATE sessions SET acr = $2, amr = ARRAY['hwk','user','otp','mfa']
		WHERE id = $1`, ses.body["id"], session.AAL2); err != nil {
		t.Fatal(err)
	}
	res := b.start(map[string]any{"type": "step_up", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	_, nodes := stepOf(t, res)
	if got := strings.Join(stepUpNodes(nodes), " "); got != "step_up_intro method=email_code action=cancel" {
		t.Fatalf("step_up nodes %q", got)
	}
	expectStatus(t, b.submit(flowID, stepStepUp, map[string]any{"method": "email_code"}), http.StatusOK, "")
	res = b.submit(flowID, stepCode, map[string]any{"code": h.lastCode()})
	if res.body["state"] != "completed" {
		t.Fatalf("email code: %s", res.raw)
	}
	ses = b.do("GET", "/v1/session", nil, nil)
	amr, _ := json.Marshal(ses.body["amr"])
	if ses.body["acr"] != session.AAL1 || string(amr) != `["otp"]` {
		t.Fatalf("session: %s", ses.raw)
	}
}

// toStepUpStep makes a flow of the type typ (`settings` or `step_up`) of the browser
// b that shows the step_up step. A flow of the type `settings` gets there with a
// stale session and the action add_totp. It returns the flow ID and the nodes of the step.
func toStepUpStep(t *testing.T, h *harness, b *browser, typ string) (string, []any) {
	t.Helper()
	var flowID string
	var res result
	if typ == typeSettings {
		flowID, _ = startSettings(t, b)
		makeStale(t, h, b)
		res = b.submit(flowID, stepSettings, map[string]any{"action": "add_totp"})
		expectStatus(t, res, http.StatusOK, "")
	} else {
		res = b.start(map[string]any{"type": typeStepUp, "client_id": "cli_app"})
		expectStatus(t, res, http.StatusCreated, "")
		flowID = res.body["id"].(string)
	}
	name, nodes := stepOf(t, res)
	if name != stepStepUp {
		t.Fatalf("no step_up step: %s", res.raw)
	}
	return flowID, nodes
}

// TestStepUpEmailCodeToVerifiedAddress makes sure that the email code of the step_up
// step goes to a verified email address of the identity (useFactorEmail). The flow
// reads it at the time of the send. The flows of the current session (the types
// `settings` and `step_up`) do not use the identifier that the flow copied at its
// start. The email address changes after the step_up step shows the email code:
//   - A new verified address: the code goes to it.
//   - An unverified address from an operator or from a hook: the identity gets no
//     code. A code to an unverified address is not a factor (proof.go).
func TestStepUpEmailCodeToVerifiedAddress(t *testing.T) {
	for _, typ := range []string{typeSettings, typeStepUp} {
		t.Run(typ+", a new verified address", func(t *testing.T) {
			h := newHarness(t)
			ident := h.createIdentity("ada@example.com")
			b := h.browser()
			signInEmail(t, h, b, "ada@example.com")
			flowID, nodes := toStepUpStep(t, h, b, typ)
			if buttonWith(nodes, "method", "email_code") == nil {
				t.Fatalf("no email code: %v", nodes)
			}
			h.setTraits(ident.ID, map[string]any{"email": "new@example.com"}, store.IdentifierSourceAdmin)
			h.verifyIdentifier(ident.ID, "email", "new@example.com")
			expectStatus(t, b.submit(flowID, stepStepUp, map[string]any{"method": "email_code"}), http.StatusOK, "")
			if to := h.newestEmail().To; to != "new@example.com" {
				t.Fatalf("the code went to %s", to)
			}
			res := b.submit(flowID, stepCode, map[string]any{"code": h.lastCode()})
			expectStatus(t, res, http.StatusOK, "")
			// A flow of the type `step_up` completes. A flow of the type `settings`
			// continues with the change.
			if st, _ := res.body["step"].(map[string]any); st != nil && (st["name"] == stepStepUp || st["name"] == stepCode) {
				t.Fatalf("after the code: %s", res.raw)
			}
		})
		for _, source := range []string{store.IdentifierSourceAdmin, store.IdentifierSourceHook} {
			t.Run(typ+", an unverified address from the source "+source, func(t *testing.T) {
				h := newHarness(t)
				ident := h.createIdentity("ada@example.com")
				b := h.browser()
				signInEmail(t, h, b, "ada@example.com")
				flowID, _ := toStepUpStep(t, h, b, typ)
				sent := h.emailCount()
				h.setTraits(ident.ID, map[string]any{"email": addressEmail}, source)
				expectStatus(t, b.submit(flowID, stepStepUp, map[string]any{"method": "email_code"}), http.StatusBadRequest, "validation_failed")
				if n := h.emailCount(); n != sent {
					t.Fatalf("emails: %d, want %d", n, sent)
				}
			})
		}
	}
}

// TestSettingsStepUpEmailAfterPhone makes sure that in the flow type `settings`, the
// step_up step offers the email code for a new verified email address. The address
// comes after the start of the flow. The identifier of the flow is the phone number of the identity.
func TestSettingsStepUpEmailAfterPhone(t *testing.T) {
	h := newHarness(t)
	h.enableSMS([]string{"GB"}, false, methodPasskey, methodEmailCode, methodSMSCode)
	ident := h.createPhoneIdentity(map[string]any{"mobile": phoneGB}, true)
	b := h.browser()
	_, res := smsSignIn(t, h, b)
	expectCompleted(t, res)
	flowID, _ := startSettings(t, b)
	h.setTraits(ident.ID, map[string]any{"mobile": phoneGB, "email": "new@example.com"}, store.IdentifierSourceAdmin)
	h.verifyIdentifier(ident.ID, "email", "new@example.com")
	makeStale(t, h, b)
	res = b.submit(flowID, stepSettings, map[string]any{"action": "add_totp"})
	expectStatus(t, res, http.StatusOK, "")
	if name, nodes := stepOf(t, res); name != stepStepUp || buttonWith(nodes, "method", "email_code") == nil {
		t.Fatalf("the step_up step: %s", res.raw)
	}
	expectStatus(t, b.submit(flowID, stepStepUp, map[string]any{"method": "email_code"}), http.StatusOK, "")
	if to := h.newestEmail().To; to != "new@example.com" {
		t.Fatalf("the code went to %s", to)
	}
}

// TestSessionFlowsNeedActiveSession makes sure that a flow of the current session
// (the types `settings` and `step_up`) stops when its session is revoked. Each request of the flow
// gets the problem unauthenticated, as a request without a session.
func TestSessionFlowsNeedActiveSession(t *testing.T) {
	for _, typ := range []string{typeSettings, typeStepUp} {
		t.Run(typ, func(t *testing.T) {
			h := newHarness(t)
			h.createIdentity("ada@example.com")
			b := h.browser()
			signInEmail(t, h, b, "ada@example.com")
			flowID, _ := toStepUpStep(t, h, b, typ)
			ses := b.do("GET", "/v1/session", nil, nil)
			expectStatus(t, ses, http.StatusOK, "")
			if _, err := h.s.Q().RevokeSession(context.Background(), h.ten.ID, ses.body["id"].(string), session.CauseAdmin, time.Now()); err != nil {
				t.Fatal(err)
			}
			sent := h.emailCount()
			expectStatus(t, b.submit(flowID, stepStepUp, map[string]any{"method": "email_code"}), http.StatusUnauthorized, "unauthenticated")
			expectStatus(t, b.do("GET", "/v1/flows/"+flowID, nil, nil), http.StatusUnauthorized, "unauthenticated")
			if n := h.emailCount(); n != sent {
				t.Fatalf("emails: %d, want %d", n, sent)
			}
		})
	}
}

// TestStepUpResendToVerifiedAddress makes sure that a new code of the code step goes
// to a verified email address of the identity. The flow reads it at the time of the
// send. The email address changes after the first code of the step_up step.
func TestStepUpResendToVerifiedAddress(t *testing.T) {
	for _, typ := range []string{typeSettings, typeStepUp} {
		t.Run(typ, func(t *testing.T) {
			h := newHarness(t)
			ident := h.createIdentity("ada@example.com")
			b := h.browser()
			signInEmail(t, h, b, "ada@example.com")
			flowID, _ := toStepUpStep(t, h, b, typ)
			expectStatus(t, b.submit(flowID, stepStepUp, map[string]any{"method": "email_code"}), http.StatusOK, "")
			if to := h.newestEmail().To; to != "ada@example.com" {
				t.Fatalf("the first code went to %s", to)
			}
			h.setTraits(ident.ID, map[string]any{"email": "new@example.com"}, store.IdentifierSourceAdmin)
			h.verifyIdentifier(ident.ID, "email", "new@example.com")
			h.ageCode(flowID, resendInterval)
			expectStatus(t, b.submit(flowID, stepCode, map[string]any{"action": "resend"}), http.StatusOK, "")
			if to := h.newestEmail().To; to != "new@example.com" {
				t.Fatalf("the new code went to %s", to)
			}
			// Without a verified email address, the code step sends no code. An
			// unverified address from an operator is owned, but it is not verified.
			h.setTraits(ident.ID, map[string]any{"email": addressEmail}, store.IdentifierSourceAdmin)
			h.ageCode(flowID, resendInterval)
			sent := h.emailCount()
			expectStatus(t, b.submit(flowID, stepCode, map[string]any{"action": "resend"}), http.StatusBadRequest, "validation_failed")
			if n := h.emailCount(); n != sent {
				t.Fatalf("emails: %d, want %d", n, sent)
			}
		})
	}
}
