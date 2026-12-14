package flow

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/oathid/oathid/internal/i18n"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/password"
	"github.com/oathid/oathid/internal/store"
)

// opCounter counts the expensive operations of a submit: the renders of an email
// template, the outbox writes and the password verifications. Two responses with
// the same counts did the same work, thus they take the same time. A test of the wall
// clock time is not reliable.
type opCounter struct {
	h        *harness
	mu       sync.Mutex
	renders  int
	verifies int
}

// countOps replaces the seams of the renders and of the verifications for the test.
func countOps(h *harness) *opCounter {
	c := &opCounter{h: h}
	renderEmail = func(channel, kind, locale string, data any) (i18n.Message, error) {
		c.mu.Lock()
		c.renders++
		c.mu.Unlock()
		return i18n.Render(channel, kind, locale, data)
	}
	verifyPassword = func(ctx context.Context, p, hash string) (bool, error) {
		c.mu.Lock()
		c.verifies++
		c.mu.Unlock()
		return password.Verify(ctx, p, hash)
	}
	h.t.Cleanup(func() { renderEmail, verifyPassword = i18n.Render, password.Verify })
	return c
}

// outboxWrites returns the number of outbox entries of the tenant, delivered or not.
func (c *opCounter) outboxWrites() int {
	c.h.t.Helper()
	var n int
	if err := c.h.s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM outbox WHERE tenant_id = $1`, c.h.ten.ID).Scan(&n); err != nil {
		c.h.t.Fatal(err)
	}
	return n
}

// ops returns the counts: renders, outbox writes and verifications.
func (c *opCounter) ops() [3]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return [3]int{c.renders, c.outboxWrites(), c.verifies}
}

// delta returns the counts of fn.
func (c *opCounter) delta(fn func()) [3]int {
	before := c.ops()
	fn()
	after := c.ops()
	return [3]int{after[0] - before[0], after[1] - before[1], after[2] - before[2]}
}

// uniformShape returns the response without the values of the flow, with the
// identifier and its masked form replaced: they come from the submit.
func uniformShape(t *testing.T, res result, email string) string {
	t.Helper()
	res.raw = []byte(strings.ReplaceAll(string(res.raw), identity.MaskEmail(email), "MASKED"))
	return shape(t, res, email)
}

// useUniform sets the sign-in form uniform for the tenant of the harness.
func (h *harness) useUniform() {
	h.t.Helper()
	h.ten.Settings.SignInForm = store.SignInFormUniform
}

// disable sets the state disabled for the identity.
func (h *harness) disable(identityID string) {
	h.t.Helper()
	if _, err := h.s.Pool().Exec(context.Background(), `UPDATE identities SET state = 'disabled' WHERE id = $1`, identityID); err != nil {
		h.t.Fatal(err)
	}
}

// identityCount returns the number of identities of the tenant.
func (h *harness) identityCount() int {
	h.t.Helper()
	var n int
	if err := h.s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM identities WHERE tenant_id = $1`, h.ten.ID).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

// TestUniformSignInEmailCode is the acceptance criterion "with the form uniform, the
// responses for a known and an unknown identifier have the same status, body and
// time" for the email code of the sign_in flow. A known identity, a disabled
// identity and an unknown address get the same responses: the identifier step, the
// code step and an incorrect code. Each identifier submit renders one template and
// writes one outbox entry. The sign_in flow does not register,
// also with registration_enabled.
func TestUniformSignInEmailCode(t *testing.T) {
	h := newHarness(t)
	h.useUniform()
	h.createIdentity("known@example.com")
	h.disable(h.createIdentity("disabled@example.com").ID)
	c := countOps(h)
	identities := h.identityCount()

	var first, firstCode string
	var firstOps, firstCodeOps [3]int
	for _, email := range []string{"known@example.com", "disabled@example.com", "unknown@example.com"} {
		b := h.browser()
		res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
		expectStatus(t, res, http.StatusCreated, "")
		flowID := res.body["id"].(string)
		var got, gotCode string
		ops := c.delta(func() {
			got = uniformShape(t, b.submit(flowID, "identifier", map[string]any{"identifier": email, "method": "email_code"}), email)
		})
		wrong := "000000"
		if email == "known@example.com" && h.lastCode() == wrong {
			wrong = "111111"
		}
		codeOps := c.delta(func() {
			gotCode = uniformShape(t, b.submit(flowID, "code", map[string]any{"code": wrong}), email)
		})
		if first == "" {
			first, firstCode, firstOps, firstCodeOps = got, gotCode, ops, codeOps
			if !strings.HasPrefix(got, "200 ") || !strings.Contains(got, `"name":"code"`) || ops != [3]int{1, 1, 0} {
				t.Fatalf("known: %s %v", got, ops)
			}
			if !strings.HasPrefix(gotCode, "400 ") || !strings.Contains(gotCode, "error.code_invalid") {
				t.Fatalf("known code: %s", gotCode)
			}
			continue
		}
		if got != first || ops != firstOps {
			t.Fatalf("%s: identifier step %v\n%s\nwant %v\n%s", email, ops, got, firstOps, first)
		}
		if gotCode != firstCode || codeOps != firstCodeOps {
			t.Fatalf("%s: code step %v\n%s\nwant %v\n%s", email, codeOps, gotCode, firstCodeOps, firstCode)
		}
	}
	if n := h.identityCount(); n != identities {
		t.Fatalf("the sign_in flow registered: %d identities, want %d", n, identities)
	}
	// The decoy entries are delivered from the insert, and hold no address.
	rows, err := h.s.Pool().Query(context.Background(), `SELECT kind, payload::text, delivered_at IS NOT NULL FROM outbox WHERE tenant_id = $1`, h.ten.ID)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for rows.Next() {
		var kind, payload string
		var delivered bool
		if err := rows.Scan(&kind, &payload, &delivered); err != nil {
			t.Fatal(err)
		}
		kinds[kind]++
		if kind == store.OutboxDecoy && (!delivered || strings.Contains(payload, "@")) {
			t.Fatalf("decoy entry %s delivered %v", payload, delivered)
		}
		if strings.Contains(payload, "unknown@example.com") || strings.Contains(payload, "disabled@example.com") {
			t.Fatalf("an outbox entry for an address without a code: %s", payload)
		}
	}
	rows.Close()
	if kinds[store.OutboxEmail] != 1 || kinds[store.OutboxDecoy] != 2 {
		t.Fatalf("outbox kinds %v", kinds)
	}

	// A resend writes one outbox entry for a known and an unknown address.
	for _, email := range []string{"known@example.com", "unknown@example.com"} {
		b := h.browser()
		res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
		flowID := res.body["id"].(string)
		expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": email, "method": "email_code"}), http.StatusOK, "")
		h.ageCode(flowID, resendInterval)
		var got string
		ops := c.delta(func() { got = uniformShape(t, b.submit(flowID, "code", map[string]any{"action": "resend"}), email) })
		if !strings.HasPrefix(got, "200 ") || ops != [3]int{1, 1, 0} {
			t.Fatalf("%s: resend %v %s", email, ops, got)
		}
	}
}

// TestUniformSignInPassword is the acceptance criterion for the password of the
// sign_in flow: with registration_enabled, an unknown identifier also gets the
// password step. Each password submit does a check of one hash, and the responses
// are the same.
func TestUniformSignInPassword(t *testing.T) {
	h := newHarness(t)
	h.useUniform()
	h.enablePasswords(true)
	const correct = "the correct password"
	h.createWithPassword("known@example.com", correct)
	h.createIdentity("nopassword@example.com")
	h.disable(h.createWithPassword("disabled@example.com", correct).ID)
	c := countOps(h)
	identities := h.identityCount()

	var first, firstPw string
	var firstOps, firstPwOps [3]int
	for _, cs := range []struct{ email, pw string }{
		{"known@example.com", "an incorrect password"},
		{"nopassword@example.com", correct},
		{"disabled@example.com", correct},
		{"unknown@example.com", correct},
	} {
		b := h.browser()
		res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
		flowID := res.body["id"].(string)
		var got, gotPw string
		ops := c.delta(func() {
			got = uniformShape(t, b.submit(flowID, "identifier", map[string]any{"identifier": cs.email, "method": "password"}), cs.email)
		})
		pwOps := c.delta(func() {
			gotPw = uniformShape(t, b.submit(flowID, "password", map[string]any{"password": cs.pw}), cs.email)
		})
		if first == "" {
			first, firstPw, firstOps, firstPwOps = got, gotPw, ops, pwOps
			if !strings.Contains(got, `"name":"password"`) || ops != [3]int{0, 0, 0} || pwOps != [3]int{0, 0, 1} ||
				!strings.HasPrefix(gotPw, "400 ") || !strings.Contains(gotPw, "error.password_invalid") {
				t.Fatalf("known: %s %v / %s %v", got, ops, gotPw, pwOps)
			}
			continue
		}
		if got != first || ops != firstOps {
			t.Fatalf("%s: identifier step %v\n%s\nwant %v\n%s", cs.email, ops, got, firstOps, first)
		}
		if gotPw != firstPw || pwOps != firstPwOps {
			t.Fatalf("%s: password step %v\n%s\nwant %v\n%s", cs.email, pwOps, gotPw, firstPwOps, firstPw)
		}
	}
	if n := h.identityCount(); n != identities {
		t.Fatalf("the sign_in flow registered: %d identities, want %d", n, identities)
	}
	// The correct password signs in.
	_, res := signInPassword(t, h.browser(), "known@example.com", correct)
	if res.body["state"] != "completed" {
		t.Fatalf("sign-in: %s", res.raw)
	}
}

// TestUniformRegistration is the acceptance criterion for the registration flow. A
// known address gets the email account_exists in place of a code. It gets the same
// code step, and each code is incorrect for it. An unknown address registers. The two identifier
// submits render one template and write one outbox entry.
func TestUniformRegistration(t *testing.T) {
	h := newHarness(t)
	h.useUniform()
	h.enablePasswords(true)
	h.createIdentity("known@example.com")
	c := countOps(h)

	for _, method := range []string{"email_code", "password"} {
		var first string
		var firstOps [3]int
		flows := map[string]string{}
		browsers := map[string]*browser{}
		for _, email := range []string{"known@example.com", "new-" + method + "@example.com"} {
			b := h.browser()
			res := b.start(map[string]any{"type": "registration", "client_id": "cli_app"})
			expectStatus(t, res, http.StatusCreated, "")
			flowID := res.body["id"].(string)
			flows[email], browsers[email] = flowID, b
			var got string
			ops := c.delta(func() {
				got = uniformShape(t, b.submit(flowID, "identifier", map[string]any{"identifier": email, "name": "Ada", "method": method}), email)
			})
			m := h.newestEmail()
			if m.To != email {
				t.Fatalf("%s %s: email to %s", method, email, m.To)
			}
			if first == "" {
				first, firstOps = got, ops
				if !strings.HasPrefix(got, "200 ") || !strings.Contains(got, `"name":"code"`) || ops != [3]int{1, 1, 0} {
					t.Fatalf("%s known: %s %v", method, got, ops)
				}
				if m.Code != "" || m.Subject != "Your OathID account" ||
					m.Text != "Someone tried to register with your email address. You have an account: sign in or recover the account." {
					t.Fatalf("%s: account_exists email %+v", method, m)
				}
				continue
			}
			if got != first || ops != firstOps {
				t.Fatalf("%s %s: identifier step %v\n%s\nwant %v\n%s", method, email, ops, got, firstOps, first)
			}
			if len(m.Code) != 6 {
				t.Fatalf("%s: no code to the new address: %+v", method, m)
			}
		}
		// Each code is incorrect for the known address, also a code of a different
		// flow. The resend sends the email account_exists again.
		kb, kf := browsers["known@example.com"], flows["known@example.com"]
		res := kb.submit(kf, "code", map[string]any{"code": h.lastCode()})
		expectStatus(t, res, http.StatusBadRequest, "")
		if _, nodes := stepOf(t, res); nodeMessageKey(nodes, "input", "code") != "error.code_invalid" {
			t.Fatalf("%s known code: %s", method, res.raw)
		}
		h.ageCode(kf, resendInterval)
		ops := c.delta(func() { expectStatus(t, kb.submit(kf, "code", map[string]any{"action": "resend"}), http.StatusOK, "") })
		if m := h.newestEmail(); ops != [3]int{1, 1, 0} || m.To != "known@example.com" || m.Code != "" {
			t.Fatalf("%s known resend %v %+v", method, ops, m)
		}
		// The new address registers with its code.
		email := "new-" + method + "@example.com"
		nb, nf := browsers[email], flows[email]
		var code string
		es, err := h.s.Q().ListOutbox(context.Background(), h.ten.ID, store.OutboxEmail, 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range es {
			var m outboxEmail
			if err := json.Unmarshal(e.Payload, &m); err == nil && m.To == email {
				code = m.Code
			}
		}
		res = nb.submit(nf, "code", map[string]any{"code": code})
		expectStatus(t, res, http.StatusOK, "")
		if method == "password" {
			res = nb.submit(nf, "password_create", map[string]any{"password": "a new long password"})
			expectStatus(t, res, http.StatusOK, "")
		}
		if id := identityIDOf(t, nb); id == "" {
			t.Fatalf("%s: no registration", method)
		}
	}
}

// TestUniformAccountExistsLocale makes sure that the email account_exists has the
// locale of the flow.
func TestUniformAccountExistsLocale(t *testing.T) {
	h := newHarness(t)
	h.useUniform()
	known := h.createIdentity("known@example.com")
	b := h.browser()
	res := b.start(map[string]any{"type": "registration", "client_id": "cli_app", "locale": "de"})
	expectStatus(t, res, http.StatusCreated, "")
	expectStatus(t, b.submit(res.body["id"].(string), "identifier", map[string]any{"identifier": "known@example.com"}), http.StatusOK, "")
	if m := h.newestEmail(); m.Subject != "Ihr OathID-Konto" || !strings.HasPrefix(m.Text, "Jemand hat versucht") {
		t.Fatalf("email %+v", m)
	}
	// The email has the identity, thus the erasure of the identity removes it.
	es, err := h.s.Q().ListOutbox(context.Background(), h.ten.ID, store.OutboxEmail, 1)
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		IdentityID string `json:"identity_id"`
		Kind       string `json:"kind"`
	}
	if err := json.Unmarshal(es[0].Payload, &p); err != nil || p.IdentityID != known.ID || p.Kind != i18n.KindAccountExists {
		t.Fatalf("payload %s %v", es[0].Payload, err)
	}
}

// TestUniformRateLimits is the acceptance criterion "the rate limits apply also with
// the form uniform". These rules apply:
//
//   - Incorrect codes for an unknown address block the source after the same number
//     of guesses as for a known address.
//   - The code-send wait applies to an unknown address.
//   - Incorrect passwords for unknown identifiers block the source with the cause
//     code password_spraying.
func TestUniformRateLimits(t *testing.T) {
	h := newHarness(t)
	h.withDefaultRisk()
	h.useUniform()
	h.enablePasswords(true)
	h.createIdentity("known@example.com")
	known := h.browser()
	known.ip = "198.51.100.1"
	unknown := h.browser()
	unknown.ip = "198.51.101.1"
	a := h.guessCodes(known, "known@example.com", 20).trace
	g := h.guessCodes(unknown, "nobody@example.com", 20)
	if !slices.Equal(a, g.trace) || a[len(a)-1] != "code:429:<nil>" {
		t.Fatalf("known %v\nunknown %v", a, g.trace)
	}
	if ds := h.riskDecisions(unknown.ip); !hasDecision(ds, "block", "code_guessing") {
		t.Fatalf("decisions %v", ds)
	}

	// The code-send wait: the 4th code for an unknown address in a short time waits.
	waiter := h.browser()
	waiter.ip = "198.51.102.1"
	var res result
	for n := 1; n <= 4; n++ {
		res = waiter.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
		res = waiter.submit(res.body["id"].(string), "identifier", map[string]any{"identifier": "wait@example.com", "method": "email_code"})
	}
	expectStatus(t, res, http.StatusBadRequest, "")
	if key, _ := stepMessage(t, res); key != "error.code_wait" {
		t.Fatalf("4th code: %s", res.raw)
	}

	// Password spraying on unknown identifiers.
	sprayer := h.browser()
	sprayer.ip = "203.0.113.9"
	k := 0
	for i := 1; i <= 8; i++ {
		k = i
		_, res = signInPassword(t, sprayer, "ghost"+strconv.Itoa(i)+"@example.com", "Winter2026!Winter")
		if res.status != http.StatusBadRequest {
			break
		}
	}
	expectStatus(t, res, http.StatusTooManyRequests, "rate_limited")
	if ds := h.riskDecisions(sprayer.ip); k != 5 || !hasDecision(ds, "block", "password_spraying") {
		t.Fatalf("block at %d, decisions %v", k, ds)
	}
}

// TestUniformRegistrationDisabled: the address of a disabled identity gets no email in
// the registration flow. It gets the same response and the same operations as a known
// address: one render and one outbox write (a decoy entry).
func TestUniformRegistrationDisabled(t *testing.T) {
	h := newHarness(t)
	h.useUniform()
	h.createIdentity("known@example.com")
	h.disable(h.createIdentity("disabled@example.com").ID)
	c := countOps(h)
	var first string
	var firstOps [3]int
	for _, email := range []string{"known@example.com", "disabled@example.com"} {
		b := h.browser()
		res := b.start(map[string]any{"type": "registration", "client_id": "cli_app"})
		flowID := res.body["id"].(string)
		var got string
		ops := c.delta(func() {
			got = uniformShape(t, b.submit(flowID, "identifier", map[string]any{"identifier": email}), email)
		})
		if first == "" {
			first, firstOps = got, ops
			continue
		}
		if got != first || ops != firstOps || ops != [3]int{1, 1, 0} {
			t.Fatalf("%s: %v %s\nwant %v %s", email, ops, got, firstOps, first)
		}
	}
	if m := h.newestEmail(); m.To != "known@example.com" {
		t.Fatalf("an email to %s", m.To)
	}
}
