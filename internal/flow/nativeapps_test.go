package flow

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

const (
	appFingerprint   = "14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:16:A0:83:42:E6:1D:BE:A8:8A:04:96:B2:3F:CF:44:E5"
	thirdFingerprint = "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F"
	otherFingerprint = "FF:EE:DD:CC:BB:AA:99:88:77:66:55:44:33:22:11:00:FF:EE:DD:CC:BB:AA:99:88:77:66:55:44:33:22:11:00"
)

// setAndroidApp gives the client an Android app, directly in the store. The store
// does not check the first-party flag: the Admin API does.
func (h *harness) setAndroidApp(clientID, fingerprint string) {
	h.t.Helper()
	ctx := context.Background()
	c, err := h.s.Q().GetClient(ctx, h.ten.ID, clientID)
	if err != nil {
		h.t.Fatal(err)
	}
	c.AndroidApps = []store.AndroidApp{{PackageName: "com.example." + strings.TrimPrefix(clientID, "cli_"),
		SHA256CertFingerprints: []string{fingerprint}}}
	if err := h.s.Q().UpdateClient(ctx, c, 0); err != nil {
		h.t.Fatal(err)
	}
	h.eng.d.Tenants.Invalidate()
}

// nativeSignInOptions starts a native sign-in and returns the flow and the
// options of its passkey node.
func (h *harness) nativeSignInOptions() (*browser, string, map[string]any) {
	h.t.Helper()
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "mode": "native", "client_id": "cli_app", "code_challenge": strings.Repeat("c", 43)})
	expectStatus(h.t, res, http.StatusCreated, "")
	_, nodes := stepOf(h.t, res)
	return b, res.body["id"].(string), nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any)
}

// TestPasskeyAndroidOrigins makes sure that the WebAuthn check accepts the Android
// origin of the native app of a first-party client, and refuses an unknown Android
// origin and the Android origin of a client without the first-party flag (issue
// #156, decision D-10).
func TestPasskeyAndroidOrigins(t *testing.T) {
	h := newHarness(t)
	h.setAndroidApp("cli_app", appFingerprint)
	h.setAndroidApp("cli_third", thirdFingerprint)
	appOrigin := tenant.AndroidOrigin(appFingerprint)
	auth := &softAuthenticator{rpID: "localhost", origin: appOrigin}

	// A native registration: the passkey of the Android app.
	b := h.browser()
	res := b.start(map[string]any{"type": "registration", "mode": "native", "client_id": "cli_app", "code_challenge": strings.Repeat("b", 43)})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "droid@example.com", "method": "email_code"}), http.StatusOK, "")
	res = b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusOK, "")
	_, nodes := stepOf(t, res)
	copts := nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any)

	for name, origin := range map[string]string{
		"unknown app":         tenant.AndroidOrigin(otherFingerprint),
		"third-party app":     tenant.AndroidOrigin(thirdFingerprint),
		"lowercase key hash":  strings.ToLower(appOrigin),
		"prefix without hash": tenant.AndroidOriginPrefix,
	} {
		bad := &softAuthenticator{rpID: "localhost", origin: origin}
		res = b.submit(flowID, "passkey_enroll", map[string]any{"passkey": bad.create(t, copts)})
		expectStatus(t, res, http.StatusBadRequest, "")
		_, nodes = stepOf(t, res)
		if nodeMessageKey(nodes, "passkey", "passkey") != "error.passkey_invalid" {
			t.Fatalf("%s: the registration passed: %s", name, res.raw)
		}
		copts = nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any)
	}
	res = b.submit(flowID, "passkey_enroll", map[string]any{"passkey": auth.create(t, copts)})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" || res.body["result"].(map[string]any)["type"] != "authorization_code" {
		t.Fatalf("registration with the Android origin: %s", res.raw)
	}

	// A native sign-in with the passkey: the Android origin of the app passes, the
	// origin of the third-party app does not.
	// One authenticator signs each assertion, thus its sign counter increases. Only
	// the origin of its client data changes.
	b, flowID, gopts := h.nativeSignInOptions()
	auth.origin = tenant.AndroidOrigin(thirdFingerprint)
	res = b.submit(flowID, "identifier", map[string]any{"passkey": auth.get(t, gopts)})
	expectStatus(t, res, http.StatusBadRequest, "")
	_, nodes = stepOf(t, res)
	gopts = nodeByName(nodes, "passkey", "passkey")["options"].(map[string]any)
	auth.origin = appOrigin
	res = b.submit(flowID, "identifier", map[string]any{"passkey": auth.get(t, gopts)})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" {
		t.Fatalf("sign-in with the Android origin: %s", res.raw)
	}

	// The tenant value webauthn.origins replaces the default origins. The Android
	// origins stay: the check accepts the tenant origin and the Android origin, and
	// refuses the default origin.
	h.ten.Settings.WebAuthn.Origins = []string{"https://web.example.com"}
	h.ten.Version++
	for origin, ok := range map[string]bool{
		"https://web.example.com": true,
		appOrigin:                 true,
		"http://localhost:8000":   false,
	} {
		b, flowID, gopts := h.nativeSignInOptions()
		auth.origin = origin
		res := b.submit(flowID, "identifier", map[string]any{"passkey": auth.get(t, gopts)})
		want := http.StatusBadRequest
		if ok {
			want = http.StatusOK
		}
		expectStatus(t, res, want, "")
	}

	// After the removal of the app, its origin does not pass.
	c, err := h.s.Q().GetClient(context.Background(), h.ten.ID, "cli_app")
	if err != nil {
		t.Fatal(err)
	}
	c.AndroidApps = nil
	if err := h.s.Q().UpdateClient(context.Background(), c, 0); err != nil {
		t.Fatal(err)
	}
	h.eng.d.Tenants.Invalidate()
	auth.origin = appOrigin
	b, flowID, gopts = h.nativeSignInOptions()
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"passkey": auth.get(t, gopts)}), http.StatusBadRequest, "")
}
