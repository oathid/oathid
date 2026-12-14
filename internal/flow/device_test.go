package flow

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/oathid/oathid/internal/device"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/store"
)

// deviceCookieOf returns the value of the device cookie in the jar of the browser, or
// "".
func deviceCookieOf(t *testing.T, b *browser) string {
	t.Helper()
	u, err := url.Parse(b.h.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range b.c.Jar.Cookies(u) {
		if c.Name == device.CookieBase {
			return c.Value
		}
	}
	return ""
}

// deviceIDOf returns the device ID of the device cookie of the browser, or "".
func deviceIDOf(t *testing.T, b *browser) string {
	t.Helper()
	deviceID, _, _ := strings.Cut(deviceCookieOf(t, b), ".")
	return deviceID
}

// setDeviceCookie puts a device cookie with the value in the jar of the browser.
func setDeviceCookie(t *testing.T, b *browser, value string) {
	t.Helper()
	u, err := url.Parse(b.h.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	b.c.Jar.SetCookies(u, []*http.Cookie{{Name: device.CookieBase, Value: value, Path: "/"}})
}

// makeDevice stores a device of the identity with the end and returns the value of
// its cookie.
func (h *harness) makeDevice(identityID string, expires time.Time) string {
	h.t.Helper()
	secret := id.Secret(32)
	d := &store.Device{TenantID: h.ten.ID, ID: id.New(id.Device), IdentityID: identityID, SecretHash: id.Hash(secret),
		CreatedAt: time.Now().UTC().Add(-time.Hour), ExpiresAt: expires}
	if err := h.s.Q().CreateDevice(context.Background(), d); err != nil {
		h.t.Fatal(err)
	}
	return d.ID + "." + secret
}

// identifierSubmit starts a sign-in flow in the browser and submits the address with
// the email_code method. It returns the flow ID and the response.
func identifierSubmit(t *testing.T, b *browser, email string) (string, result) {
	t.Helper()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	return flowID, b.submit(flowID, "identifier", map[string]any{"identifier": email, "method": "email_code"})
}

// expectCodeWait makes sure that the response is the wait between the codes of the
// identifier.
func expectCodeWait(t *testing.T, res result, what string) {
	t.Helper()
	if res.status != http.StatusBadRequest {
		t.Fatalf("%s: status %d, want 400 with error.code_wait: %s", what, res.status, res.raw)
	}
	if key, _ := stepMessage(t, res); key != "error.code_wait" {
		t.Fatalf("%s: message %s, want error.code_wait", what, key)
	}
}

// deviceChecks returns the values of the device cookie metric for each result.
func deviceChecks(t *testing.T) map[string]float64 {
	t.Helper()
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, mf := range mfs {
		if mf.GetName() != "oathid_device_cookie_checks_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			if len(m.GetLabel()) != 1 || m.GetLabel()[0].GetName() != "result" {
				t.Fatalf("labels %v", m.GetLabel())
			}
			out[m.GetLabel()[0].GetValue()] = m.GetCounter().GetValue()
		}
	}
	return out
}

// TestKnownDeviceDuringAttack is the acceptance test of issue #142: an attacker from
// many sources uses the shared budget of an address. The owner, with a valid device
// cookie, gets a code and signs in, also from a source with a block.
func TestKnownDeviceDuringAttack(t *testing.T) {
	h := newHarness(t)
	h.withDefaultRisk()
	h.createIdentity("ada@example.com")
	// Many customers share the address of a carrier NAT.
	const nat = "198.51.100.20"
	owner := h.browser()
	owner.ip = nat
	_, res := signInEmail(t, h, owner, "ada@example.com")
	if res.body["state"] != "completed" {
		t.Fatalf("first sign-in: %s", res.raw)
	}
	deviceID := deviceIDOf(t, owner)
	if !id.HasPrefix(deviceID, id.Device) {
		t.Fatalf("no device cookie after the sign-in: %q", deviceCookieOf(t, owner))
	}

	// An attacker behind the same NAT gets the other free codes of the address. Then
	// the attacker sends 10 incorrect codes, and the NAT address gets a block.
	attacker := h.browser()
	attacker.ip = nat
	g := h.guessCodes(attacker, "ada@example.com", 20)
	expectStatus(t, g.res, http.StatusTooManyRequests, "rate_limited")
	if g.guesses != 10 {
		t.Fatalf("block after %d guesses: %v", g.guesses, g.trace)
	}
	// More sources, also a new browser of the owner: the wait between the codes of
	// the address stops each new code.
	for _, ip := range []string{"203.0.113.5", "192.0.2.77"} {
		b := h.browser()
		b.ip = ip
		_, res := identifierSubmit(t, b, "ada@example.com")
		expectCodeWait(t, res, "source "+ip)
	}

	// The owner with the device cookie, from the NAT address with the block: a code,
	// an incorrect try and the correct code.
	decisions := len(h.riskDecisions(nat))
	emails := h.emailCount()
	flowID, res := identifierSubmit(t, owner, "ada@example.com")
	expectStatus(t, res, http.StatusOK, "")
	if h.emailCount() != emails+1 {
		t.Fatal("the owner got no code")
	}
	code := h.lastCode()
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	expectStatus(t, owner.submit(flowID, "code", map[string]any{"code": wrong}), http.StatusBadRequest, "")
	res = owner.submit(flowID, "code", map[string]any{"code": code})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" || res.body["result"].(map[string]any)["type"] != "session" {
		t.Fatalf("owner: %s", res.raw)
	}
	// The submits of the device got no risk decision: no delay of the identifier and
	// no block of the source.
	if ds := h.riskDecisions(nat); len(ds) != decisions {
		t.Fatalf("risk decisions for the device: %v", ds[:len(ds)-decisions])
	}
	// The sign-in gives the device a new secret: the same device ID.
	if got := deviceIDOf(t, owner); got != deviceID {
		t.Fatalf("device after the sign-in %q, want %q", got, deviceID)
	}
	// The code of the device does not count for the shared budget. Its incorrect code
	// does not count for the source. Thus the other sources continue to wait.
	b := h.browser()
	b.ip = "203.0.113.6"
	_, res = identifierSubmit(t, b, "ada@example.com")
	expectCodeWait(t, res, "source after the owner")
}

// TestKnownDeviceInvalidCookies makes sure that a forged, unknown, expired, revoked or
// foreign device cookie gets the shared budget of the address. A revocation stops a
// device cookie.
func TestKnownDeviceInvalidCookies(t *testing.T) {
	h := newHarness(t)
	h.withDefaultRisk()
	ada := h.createIdentity("ada@example.com")
	h.createIdentity("bob@example.com")
	owner := h.browser()
	owner.ip = "198.51.100.20"
	signInEmail(t, h, owner, "ada@example.com")
	valid := deviceCookieOf(t, owner)
	bob := h.browser()
	bob.ip = "198.51.100.30"
	signInEmail(t, h, bob, "bob@example.com")
	foreign := deviceCookieOf(t, bob)
	expired := h.makeDevice(ada.ID, time.Now().UTC().Add(-time.Minute))
	revoked := h.makeDevice(ada.ID, time.Now().UTC().Add(time.Hour))
	deviceID, _, _ := strings.Cut(valid, ".")

	// The owner revokes a device with the API.
	ses := owner.do("GET", "/v1/session", nil, nil)
	expectStatus(t, ses, http.StatusOK, "")
	csrf := map[string]string{csrfHeader: ses.body["csrf_token"].(string)}
	revokedID, _, _ := strings.Cut(revoked, ".")
	expectStatus(t, owner.do("DELETE", "/v1/devices/"+revokedID, nil, csrf), http.StatusNoContent, "")

	// The shared budget of the address: the other free codes go to the attacker.
	for i := 0; i < 2; i++ {
		b := h.browser()
		b.ip = "203.0.113.1"
		_, res := identifierSubmit(t, b, "ada@example.com")
		expectStatus(t, res, http.StatusOK, "")
	}
	before := deviceChecks(t)
	cases := []struct{ name, cookie string }{
		{"no cookie", ""},
		{"bad syntax", "not-a-device-cookie"},
		{"forged secret", deviceID + "." + id.Secret(32)},
		{"unknown device", id.New(id.Device) + "." + id.Secret(32)},
		{"foreign", foreign},
		{"expired", expired},
		{"revoked", revoked},
	}
	for i, c := range cases {
		b := h.browser()
		b.ip = "192.0.2." + strconv.Itoa(10+i)
		if c.cookie != "" {
			setDeviceCookie(t, b, c.cookie)
		}
		_, res := identifierSubmit(t, b, "ada@example.com")
		expectCodeWait(t, res, c.name)
	}
	// The valid cookie of the owner in a different browser gets a code.
	b := h.browser()
	b.ip = "192.0.2.50"
	setDeviceCookie(t, b, valid)
	_, res := identifierSubmit(t, b, "ada@example.com")
	expectStatus(t, res, http.StatusOK, "")

	// The metric counts each examined cookie by result, without a device ID.
	after := deviceChecks(t)
	want := map[string]float64{"invalid": 3, "mismatch": 1, "expired": 1, "revoked": 1, "valid": 1}
	for result, n := range want {
		if got := after[result] - before[result]; got != n {
			t.Fatalf("metric result %s: %v, want %v (%v -> %v)", result, got, n, before, after)
		}
	}
}

// TestDeviceAPI makes sure of these items of GET /v1/devices and
// DELETE /v1/devices/{device_id}:
//   - the list of the active devices of the current identity
//   - the CSRF rule, and the same 404 for a foreign device
//   - the audit event device.revoked
//   - the removal of the cookie of the current device.
func TestDeviceAPI(t *testing.T) {
	h := newHarness(t)
	ada := h.createIdentity("ada@example.com")
	h.createIdentity("bob@example.com")
	b := h.browser()
	expectStatus(t, b.do("GET", "/v1/devices", nil, nil), http.StatusUnauthorized, "unauthenticated")
	signInEmail(t, h, b, "ada@example.com")
	deviceID := deviceIDOf(t, b)
	other := h.makeDevice(ada.ID, time.Now().UTC().Add(time.Hour))
	otherID, _, _ := strings.Cut(other, ".")
	h.makeDevice(ada.ID, time.Now().UTC().Add(-time.Hour)) // expired: not in the list

	res := b.do("GET", "/v1/devices", nil, nil)
	expectStatus(t, res, http.StatusOK, "")
	if res.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control %q", res.header.Get("Cache-Control"))
	}
	ids, items := listIDs(t, res)
	if len(ids) != 2 || items[deviceID]["current"] != true || items[otherID]["current"] != false ||
		items[deviceID]["user_agent"] != "Go-http-client/1.1" || items[deviceID]["last_used_at"] == nil {
		t.Fatalf("devices: %s", res.raw)
	}
	if strings.Contains(string(res.raw), deviceCookieOf(t, b)) {
		t.Fatal("the list contains the device cookie")
	}

	ses := b.do("GET", "/v1/session", nil, nil)
	csrf := map[string]string{csrfHeader: ses.body["csrf_token"].(string)}
	// In browser mode, the request must have the CSRF header.
	expectStatus(t, b.do("DELETE", "/v1/devices/"+otherID, nil, nil), http.StatusForbidden, "csrf_invalid")
	expectStatus(t, b.do("DELETE", "/v1/devices/"+otherID, nil, map[string]string{csrfHeader: "wrong"}), http.StatusForbidden, "csrf_invalid")
	// A different identity cannot revoke the device: the same 404 as an unknown device.
	bob := h.browser()
	signInEmail(t, h, bob, "bob@example.com")
	bobSes := bob.do("GET", "/v1/session", nil, nil)
	bobCSRF := map[string]string{csrfHeader: bobSes.body["csrf_token"].(string)}
	expectStatus(t, bob.do("DELETE", "/v1/devices/"+otherID, nil, bobCSRF), http.StatusNotFound, "not_found")
	expectStatus(t, bob.do("DELETE", "/v1/devices/"+id.New(id.Device), nil, bobCSRF), http.StatusNotFound, "not_found")
	expectStatus(t, bob.do("DELETE", "/v1/devices/ses_x", nil, bobCSRF), http.StatusNotFound, "not_found")

	// The revocation of a different device of the identity keeps the cookie.
	res = b.do("DELETE", "/v1/devices/"+otherID, nil, csrf)
	expectStatus(t, res, http.StatusNoContent, "")
	if strings.Contains(strings.Join(res.header.Values("Set-Cookie"), "\n"), device.CookieBase) {
		t.Fatal("the revocation of a different device changed the device cookie")
	}
	expectStatus(t, b.do("DELETE", "/v1/devices/"+otherID, nil, csrf), http.StatusNotFound, "not_found")
	evs := h.auditEvents(device.AuditRevoked, otherID)
	if len(evs) != 1 || evs[0].ActorType != "identity" || *evs[0].ActorID != ada.ID ||
		!strings.Contains(string(evs[0].Details), `"cause": "person"`) && !strings.Contains(string(evs[0].Details), `"cause":"person"`) {
		t.Fatalf("audit events %+v", evs)
	}

	// The revocation of the current device removes the device cookie.
	res = b.do("DELETE", "/v1/devices/"+deviceID, nil, csrf)
	expectStatus(t, res, http.StatusNoContent, "")
	if !strings.Contains(strings.Join(res.header.Values("Set-Cookie"), "\n"), device.CookieBase+"=; Path=/; Max-Age=0") {
		t.Fatalf("Set-Cookie %v", res.header.Values("Set-Cookie"))
	}
	if deviceCookieOf(t, b) != "" {
		t.Fatal("the browser keeps the device cookie")
	}
	res = b.do("GET", "/v1/devices", nil, nil)
	if ids, _ := listIDs(t, res); len(ids) != 0 {
		t.Fatalf("devices after the revocations: %s", res.raw)
	}
}

// TestDeviceCookieIssue makes sure of these items:
//   - A sign-in in browser mode sets the device cookie with its attributes.
//   - The next sign-in of the same identity gives the device a new secret.
//   - A different identity gets its own device.
//   - A native flow sets no device cookie.
func TestDeviceCookieIssue(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	h.createIdentity("bob@example.com")
	b := h.browser()
	_, res := signInEmail(t, h, b, "ada@example.com")
	var set string
	for _, v := range res.header.Values("Set-Cookie") {
		if strings.HasPrefix(v, device.CookieBase+"=") {
			set = v
		}
	}
	for _, part := range []string{"Path=/", "Max-Age=315", "HttpOnly", "SameSite=Lax"} {
		if !strings.Contains(set, part) {
			t.Fatalf("Set-Cookie %q has no %s", set, part)
		}
	}
	if strings.Contains(set, "Secure") {
		t.Fatalf("Set-Cookie %q: Secure with an http issuer", set)
	}
	first := deviceCookieOf(t, b)

	// The next sign-in of the same identity: the same device, a new secret. The
	// previous cookie value stops.
	signInEmail(t, h, b, "ada@example.com")
	second := deviceCookieOf(t, b)
	firstID, _, _ := strings.Cut(first, ".")
	secondID, _, _ := strings.Cut(second, ".")
	if firstID != secondID || first == second {
		t.Fatalf("rotation: %q -> %q", firstID, secondID)
	}
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(&http.Cookie{Name: device.CookieBase, Value: first})
	if d, result, err := device.Lookup(context.Background(), h.s.Q(), req, h.ten, time.Now()); err != nil || d != nil || result != device.ResultInvalid {
		t.Fatalf("previous cookie: %v %q %v", d, result, err)
	}

	// A different identity in the same browser gets its own device. The device of
	// the first identity gets a revocation: no browser has its cookie.
	signInEmail(t, h, b, "bob@example.com")
	if third := deviceIDOf(t, b); third == firstID || !id.HasPrefix(third, id.Device) {
		t.Fatalf("device of a different identity %q", third)
	}
	if d, err := h.s.Q().GetDevice(context.Background(), h.ten.ID, firstID); err != nil || d.RevokedAt == nil {
		t.Fatalf("replaced device %+v %v", d, err)
	}
	if evs := h.auditEvents(device.AuditRevoked, firstID); len(evs) != 1 || !strings.Contains(strings.ReplaceAll(string(evs[0].Details), " ", ""), `"cause":"replaced"`) {
		t.Fatalf("audit events of the replaced device %+v", evs)
	}

	// A native flow sets no device cookie.
	n := h.browser()
	res = n.start(map[string]any{"type": "sign_in", "mode": "native", "client_id": "cli_app", "code_challenge": strings.Repeat("b", 43)})
	flowID := res.body["id"].(string)
	expectStatus(t, n.submit(flowID, "identifier", map[string]any{"identifier": "ada@example.com", "method": "email_code"}), http.StatusOK, "")
	res = n.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusOK, "")
	if strings.Contains(strings.Join(res.header.Values("Set-Cookie"), "\n"), device.CookieBase) {
		t.Fatal("a native flow set a device cookie")
	}
}

// TestAccountDeletionRemovesDevices makes sure that the deletion of an identity
// removes its devices and the counters of its devices. Then its device cookie gets
// the shared budget.
func TestAccountDeletionRemovesDevices(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	ada := h.createIdentity("ada@example.com")
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	deviceID := deviceIDOf(t, b)
	// A code with the device makes a counter of the device.
	_, res := identifierSubmit(t, b, "ada@example.com")
	expectStatus(t, res, http.StatusOK, "")
	count := func() int {
		t.Helper()
		var n int
		if err := h.s.Pool().QueryRow(ctx, `SELECT count(*) FROM risk_signals WHERE tenant_id = $1 AND key = $2`, h.ten.ID, deviceID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count() == 0 {
		t.Fatal("the device has no counters")
	}
	if err := h.s.Tx(ctx, func(q *store.Q) error { return identity.Delete(ctx, q, h.ten.ID, ada.ID) }); err != nil {
		t.Fatal(err)
	}
	if ids, err := h.s.Q().ListDeviceIDs(ctx, h.ten.ID, ada.ID); err != nil || len(ids) != 0 {
		t.Fatalf("devices after the deletion: %v %v", ids, err)
	}
	if n := count(); n != 0 {
		t.Fatalf("device counters after the deletion: %d", n)
	}
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(&http.Cookie{Name: device.CookieBase, Value: deviceCookieOf(t, b)})
	if d, _, err := device.Lookup(ctx, h.s.Q(), req, h.ten, time.Now()); err != nil || d != nil {
		t.Fatalf("cookie after the deletion: %v %v", d, err)
	}
}
