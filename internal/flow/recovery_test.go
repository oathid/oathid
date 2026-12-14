package flow

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

// amrSet returns the amr values of the session of the browser.
func amrSet(t *testing.T, b *browser) (map[string]bool, string) {
	t.Helper()
	ses := b.do("GET", "/v1/session", nil, nil)
	expectStatus(t, ses, http.StatusOK, "")
	out := map[string]bool{}
	for _, v := range ses.body["amr"].([]any) {
		out[v.(string)] = true
	}
	return out, ses.body["acr"].(string)
}

func TestSecurityKeySecondFactorWithHybrid(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")

	// The settings flow adds a security key. The key reports the hybrid transport,
	// as a phone does.
	key := &softAuthenticator{rpID: "localhost", origin: "http://localhost:8000", transports: []string{"hybrid", "internal"}}
	flowID, res := startSettings(t, b)
	_, nodes := stepOf(t, res)
	sk := nodeByName(nodes, "passkey", "security_key")
	if sk == nil || sk["group"] != "security_key" || sk["ceremony"] != "create" || sk["label"].(map[string]any)["key"] != "button.security_key_create" {
		t.Fatalf("security_key node: %s", res.raw)
	}
	opts := sk["options"].(map[string]any)
	sel := opts["authenticatorSelection"].(map[string]any)
	if sel["residentKey"] != "discouraged" || sel["userVerification"] != "discouraged" || sel["authenticatorAttachment"] != nil {
		t.Fatalf("authenticatorSelection: %v", sel)
	}
	res = b.submit(flowID, "settings", map[string]any{"security_key": key.create(t, opts)})
	expectStatus(t, res, http.StatusOK, "")
	// The first second factor makes the recovery codes.
	_, res = expectRecoveryCodes(t, b, flowID, res)
	_, nodes = stepOf(t, res)
	found := false
	for _, n := range nodes {
		if m := n.(map[string]any); m["type"] == "text" && strings.HasPrefix(m["name"].(string), "credential.") && m["group"] == "security_key" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no security key in the settings step: %s", res.raw)
	}

	// Sign-in: an email code, then the security key. The sign_in flow has no
	// passkey method, but a security key is a second factor.
	ctx := context.Background()
	def, err := h.s.Q().GetFlowDefinition(ctx, h.ten.ID, typeSignIn)
	if err != nil {
		t.Fatal(err)
	}
	def.Definition.Methods = []string{"email_code"}
	if err := h.s.Q().PutFlowDefinition(ctx, def, def.Version); err != nil {
		t.Fatal(err)
	}
	b2 := h.browser()
	flowID, res = signInEmail(t, h, b2, "ada@example.com")
	name, nodes := stepOf(t, res)
	pk := nodeByName(nodes, "passkey", "passkey")
	if name != stepSecondFactor || pk == nil || pk["ceremony"] != "get" || pk["mediation"] != "optional" {
		t.Fatalf("second_factor: %s", res.raw)
	}
	gopts := pk["options"].(map[string]any)
	allow := gopts["allowCredentials"].([]any)
	if len(allow) != 1 {
		t.Fatalf("allowCredentials: %v", gopts)
	}
	var transports []string
	for _, v := range allow[0].(map[string]any)["transports"].([]any) {
		transports = append(transports, v.(string))
	}
	if !slices.Contains(transports, "hybrid") {
		t.Fatalf("transports %v, want hybrid", transports)
	}
	res = b2.submit(flowID, "second_factor", map[string]any{"passkey": key.get(t, gopts)})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" {
		t.Fatalf("security key: %s", res.raw)
	}
	amr, acr := amrSet(t, b2)
	if !amr["otp"] || !amr["hwk"] || !amr["mfa"] || acr != session.AAL2 {
		t.Fatalf("amr %v acr %s", amr, acr)
	}
}

func TestRecoveryCodes(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	identityID := identityIDOf(t, b)
	_, codes := enrollTOTPCodes(t, h, b)
	if len(codes) != 10 {
		t.Fatalf("codes: %v", codes)
	}

	// The database holds only hashes.
	var raw string
	if err := h.s.Pool().QueryRow(context.Background(), `SELECT data::text FROM credentials WHERE identity_id = $1
		AND type = 'recovery_codes'`, identityID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	for _, c := range codes {
		if strings.Contains(raw, c) || strings.Contains(raw, strings.ReplaceAll(c, "-", "")) {
			t.Fatal("the credential data contains a recovery code")
		}
	}

	use := func(code string) result {
		t.Helper()
		bb := h.browser()
		flowID, res := signInEmail(t, h, bb, "ada@example.com")
		_, nodes := stepOf(t, res)
		var btn map[string]any
		for _, n := range nodes {
			if m := n.(map[string]any); m["name"] == "method" && m["value"] == "recovery_code" {
				btn = m
			}
		}
		if btn == nil || btn["group"] != "recovery_code" || btn["label"].(map[string]any)["key"] != "button.use_recovery_code" {
			t.Fatalf("recovery code button: %s", res.raw)
		}
		res = bb.submit(flowID, "second_factor", map[string]any{"method": "recovery_code"})
		expectStatus(t, res, http.StatusOK, "")
		name, nodes := stepOf(t, res)
		if name != stepRecoveryCode || nodeByName(nodes, "input", "recovery_code") == nil {
			t.Fatalf("recovery_code step: %s", res.raw)
		}
		// Back returns to the choice, and the method comes again.
		res = bb.submit(flowID, "recovery_code", map[string]any{"action": "back"})
		if name, _ := stepOf(t, res); name != stepSecondFactor {
			t.Fatalf("back: %s", res.raw)
		}
		bb.submit(flowID, "second_factor", map[string]any{"method": "recovery_code"})
		res = bb.submit(flowID, "recovery_code", map[string]any{"action": "submit", "recovery_code": code})
		if res.status == http.StatusOK {
			amr, acr := amrSet(t, bb)
			if !amr["otp"] || !amr["mfa"] || acr != session.AAL2 {
				t.Fatalf("amr %v acr %s", amr, acr)
			}
		}
		return res
	}

	// A code works one time. The UI can send it in capitals and without hyphens.
	first := strings.ToUpper(strings.ReplaceAll(codes[0], "-", ""))
	if res := use(first); res.body["state"] != "completed" {
		t.Fatalf("first use: %s", res.raw)
	}
	res := use(codes[0])
	expectStatus(t, res, http.StatusBadRequest, "")
	if _, nodes := stepOf(t, res); nodeMessageKey(nodes, "input", "recovery_code") != "error.code_invalid" {
		t.Fatalf("second use: %s", res.raw)
	}

	// The settings step shows the number of unused codes. A new set makes the
	// previous set invalid.
	flowID, res := startSettings(t, b)
	_, nodes := stepOf(t, res)
	left := nodeByName(nodes, "text", "recovery_codes_left")
	if left == nil || left["text"].(map[string]any)["context"].(map[string]any)["count"] != float64(9) {
		t.Fatalf("recovery_codes_left: %s", res.raw)
	}
	res = b.submit(flowID, "settings", map[string]any{"action": "new_recovery_codes"})
	expectStatus(t, res, http.StatusOK, "")
	fresh, _ := expectRecoveryCodes(t, b, flowID, res)
	expectStatus(t, use(codes[1]), http.StatusBadRequest, "")
	if res := use(fresh[0]); res.body["state"] != "completed" {
		t.Fatalf("new set: %s", res.raw)
	}
}

func TestRecoveryCodeGuessing(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	identityID := identityIDOf(t, b)
	_, codes := enrollTOTPCodes(t, h, b)

	b2 := h.browser()
	flowID, _ := signInEmail(t, h, b2, "ada@example.com")
	b2.submit(flowID, "second_factor", map[string]any{"method": "recovery_code"})
	wrong := "aaaa-aaaa-aaaa-aaaa"
	for i := 1; i < h.maxCodeFailures(); i++ {
		expectStatus(t, b2.submit(flowID, "recovery_code", map[string]any{"recovery_code": wrong}), http.StatusBadRequest, "")
	}
	expectStatus(t, b2.submit(flowID, "recovery_code", map[string]any{"recovery_code": wrong}), http.StatusTooManyRequests, "rate_limited")
	expectStatus(t, b2.submit(flowID, "recovery_code", map[string]any{"recovery_code": codes[0]}), http.StatusTooManyRequests, "rate_limited")
	evs, _, err := h.s.Q().ListAuditEvents(context.Background(), h.ten.ID, store.AuditFilter{Action: "risk.decision", Target: identityID}, store.Page{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range evs {
		if slices.Contains(ev.CauseCodes, "recovery_code_guessing") {
			found = true
		}
	}
	if !found {
		t.Fatal("no risk.decision audit event with recovery_code_guessing")
	}
}

func TestRemoveLastSecondFactorRemovesRecoveryCodes(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	identityID := identityIDOf(t, b)
	enrollTOTP(t, h, b)
	flowID, res := startSettings(t, b)
	_, nodes := stepOf(t, res)
	var totpID string
	for _, n := range nodes {
		if m := n.(map[string]any); m["name"] == "remove_credential" && m["group"] == "totp" {
			totpID = m["value"].(string)
		}
	}
	res = b.submit(flowID, "settings", map[string]any{"remove_credential": totpID})
	expectStatus(t, res, http.StatusOK, "")
	creds, err := h.s.Q().ListCredentials(context.Background(), h.ten.ID, identityID)
	if err != nil || len(creds) != 0 {
		t.Fatalf("credentials after the removal of the last second factor: %v %v", creds, err)
	}
	if _, nodes := stepOf(t, res); nodeByName(nodes, "text", "recovery_codes_left") != nil {
		t.Fatalf("settings shows recovery codes without MFA: %s", res.raw)
	}
}

// flowDataText returns the stored data of a flow as text.
func flowDataText(t *testing.T, h *harness, flowID string) string {
	t.Helper()
	var raw string
	if err := h.s.Pool().QueryRow(context.Background(), `SELECT data::text FROM flows WHERE id = $1`, flowID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	return raw
}

// expectNoCodes makes sure that the stored flow data contains no recovery code.
func expectNoCodes(t *testing.T, h *harness, flowID string, codes []string) {
	t.Helper()
	raw := flowDataText(t, h, flowID)
	for _, c := range codes {
		if strings.Contains(raw, c) || strings.Contains(raw, strings.ReplaceAll(c, "-", "")) {
			t.Fatalf("the flow data contains the recovery code %s", c)
		}
	}
}

// codesOf returns the values of the text node recovery_codes, or nil.
func codesOf(t *testing.T, res result) []string {
	t.Helper()
	_, nodes := stepOf(t, res)
	n := nodeByName(nodes, "text", "recovery_codes")
	if n == nil {
		return nil
	}
	var out []string
	for _, v := range n["values"].([]any) {
		out = append(out, v.(string))
	}
	return out
}

func TestRecoveryCodesShownOneTime(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	flowID, _ := startSettings(t, b)
	res := b.submit(flowID, "settings", map[string]any{"action": "add_totp"})
	expectStatus(t, res, http.StatusOK, "")
	_, nodes := stepOf(t, res)
	secret := nodeByName(nodes, "image", "totp_qr")["value"].(string)
	res = b.submit(flowID, "totp_enroll", map[string]any{"totp_code": totpCode(t, secret, time.Now())})
	expectStatus(t, res, http.StatusOK, "")
	codes := codesOf(t, res)
	if len(codes) != 10 {
		t.Fatalf("the response that makes the codes does not show them: %s", res.raw)
	}
	expectNoCodes(t, h, flowID, codes)

	// A later read shows only the text node recovery_codes_shown.
	res = b.do("GET", "/v1/flows/"+flowID, nil, nil)
	expectStatus(t, res, http.StatusOK, "")
	name, nodes := stepOf(t, res)
	shown := nodeByName(nodes, "text", "recovery_codes_shown")
	if name != stepRecoveryCodes || codesOf(t, res) != nil || shown == nil ||
		shown["text"].(map[string]any)["key"] != "info.recovery_codes_shown" {
		t.Fatalf("second read: %s", res.raw)
	}
	var actions []string
	for _, n := range nodes {
		if m := n.(map[string]any); m["type"] == "button" && m["name"] == "action" {
			actions = append(actions, m["value"].(string))
		}
	}
	if !slices.Equal(actions, []string{"done", "new_recovery_codes"}) {
		t.Fatalf("buttons %v", actions)
	}
	if strings.Contains(string(res.raw), codes[0]) {
		t.Fatal("the second read contains a code")
	}

	// new_recovery_codes makes a new set, and only its response shows it.
	res = b.submit(flowID, "recovery_codes", map[string]any{"action": "new_recovery_codes"})
	expectStatus(t, res, http.StatusOK, "")
	fresh := codesOf(t, res)
	if len(fresh) != 10 || fresh[0] == codes[0] {
		t.Fatalf("new set: %s", res.raw)
	}
	expectNoCodes(t, h, flowID, append(fresh, codes...))

	// With a stale session, new_recovery_codes goes to step_up first.
	makeStale(t, h, b)
	res = b.submit(flowID, "recovery_codes", map[string]any{"action": "new_recovery_codes"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepStepUp {
		t.Fatalf("stale session: %s", res.raw)
	}
	res = b.submit(flowID, "step_up", map[string]any{"action": "cancel"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepSettings {
		t.Fatalf("cancel: %s", res.raw)
	}
}
