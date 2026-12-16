package flow

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/hooks"
	"github.com/oathid/oathid/internal/password"
	"github.com/oathid/oathid/internal/risk"
	"github.com/oathid/oathid/internal/store"
)

// legacyHook is a test migrate_credential hook: an earlier store with accounts and
// their passwords.
type legacyHook struct {
	*httptest.Server
	t     *testing.T
	calls atomic.Int32
	// mode selects the response: "" for the earlier store, "slow" for no response,
	// "500" for the status 500, else the response body.
	mode atomic.Value

	mu       sync.Mutex
	accounts map[string]string
	bodies   []map[string]any
	// identity returns the identity of the action migrate for an email address.
	identity func(email string) string
	// onCall, if not nil, runs at the start of each call, with the email address.
	onCall func(email string)
}

// legacyIdentity is the identity of a migrate result: the email address with the
// verified state, and the name "Legacy Person".
func legacyIdentity(email string) string {
	return `{"traits":{"email":"` + email + `","name":"Legacy Person"},"identifiers":[{"type":"email","value":"` + email + `","verified":true}]}`
}

// useMigrateHook gives the tenant of the harness a migrate_credential hook with the
// failure policy. The hook client gets the dev role, thus it accepts the http URL of
// the test server.
func (h *harness) useMigrateHook(policy string, accounts map[string]string) *legacyHook {
	h.t.Helper()
	lh := &legacyHook{t: h.t, accounts: accounts, identity: legacyIdentity}
	lh.mode.Store("")
	lh.Server = httptest.NewServer(http.HandlerFunc(lh.serve))
	h.t.Cleanup(lh.Close)
	h.ten.Settings.Hooks.MigrateCredential = &store.HookConfig{URL: lh.URL, TimeoutMS: 2000, FailurePolicy: policy,
		Secret: "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"}
	h.eng.d.Hooks.SetDev(true)
	return lh
}

// serve records the request, and sends the response of the mode. In the mode "", the
// response comes from the accounts: not_found for an unknown identifier, reject for an
// incorrect password, else migrate with the identity of the identifier.
func (lh *legacyHook) serve(w http.ResponseWriter, r *http.Request) {
	lh.calls.Add(1)
	data, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(data, &body)
	lh.mu.Lock()
	lh.bodies = append(lh.bodies, body)
	lh.mu.Unlock()
	idf, _ := body["identifier"].(map[string]any)
	email, _ := idf["value"].(string)
	if lh.onCall != nil {
		lh.onCall(email)
	}
	w.Header().Set("Content-Type", "application/json")
	switch m := lh.mode.Load().(string); m {
	case "slow":
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
		return
	case "500":
		w.WriteHeader(http.StatusInternalServerError)
		return
	case "":
	default:
		_, _ = w.Write([]byte(m))
		return
	}
	pw, _ := body["password"].(string)
	lh.mu.Lock()
	want, known := lh.accounts[email]
	lh.mu.Unlock()
	switch {
	case !known:
		_, _ = w.Write([]byte(`{"action":"not_found"}`))
	case pw != want:
		_, _ = w.Write([]byte(`{"action":"reject"}`))
	default:
		_, _ = w.Write([]byte(`{"action":"migrate","identity":` + lh.identity(email) + `}`))
	}
}

// lastBody returns the body of the last request.
func (lh *legacyHook) lastBody() map[string]any {
	lh.mu.Lock()
	defer lh.mu.Unlock()
	if len(lh.bodies) == 0 {
		lh.t.Fatal("the hook got no request")
	}
	return lh.bodies[len(lh.bodies)-1]
}

// passwordFailures returns the number of incorrect passwords that the risk engine
// recorded for the flow.
func (h *harness) passwordFailures(flowID string) int {
	h.t.Helper()
	var n int
	if err := h.s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM risk_signals WHERE tenant_id = $1 AND kind = 'password_failure' AND value = $2`,
		h.ten.ID, flowID).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

// legacyPassword is the password of the accounts of the earlier store.
const legacyPassword = "Legacy-Password-2019"

// TestMigrateCredentialSignIn is the acceptance criterion "an unknown identifier with
// the correct password makes the identity and signs in". The tenant has the form
// combined with registration: without the hook, an unknown identifier with the
// password method registers. With the hook, it gets the password step. The hook
// gets the identifier, the password and the context. OathID makes the identity with
// the traits of the result and an Argon2id hash of the password. The next sign-in uses
// the identity and does not call the hook. An identifier in the store (also of a
// disabled identity) never goes to the hook.
func TestMigrateCredentialSignIn(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(true)
	lh := h.useMigrateHook("fail_closed", map[string]string{"legacy@example.com": legacyPassword})
	ctx := context.Background()

	b := h.browser()
	flowID, _ := startPassword(t, b, "Legacy@Example.com")
	res := b.submit(flowID, "password", map[string]any{"password": legacyPassword, "action": "submit"})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" {
		t.Fatalf("sign-in: %s", res.raw)
	}
	if n := lh.calls.Load(); n != 1 {
		t.Fatalf("the hook got %d calls, want 1", n)
	}
	body := lh.lastBody()
	idf, _ := body["identifier"].(map[string]any)
	hctx, _ := body["context"].(map[string]any)
	if body["hook"] != "migrate_credential" || body["password"] != legacyPassword || idf["type"] != "email" ||
		idf["value"] != "legacy@example.com" || hctx["flow_id"] != flowID || hctx["flow_type"] != "sign_in" || hctx["client_id"] != "cli_app" {
		t.Fatalf("request body %v", body)
	}
	got, err := h.s.Q().FindIdentifier(ctx, h.ten.ID, "email", "legacy@example.com")
	if err != nil || !got.Verified {
		t.Fatalf("identifier %+v %v", got, err)
	}
	ident, err := h.s.Q().GetIdentity(ctx, h.ten.ID, got.IdentityID)
	if err != nil {
		t.Fatal(err)
	}
	var traits map[string]any
	if err := json.Unmarshal(ident.Traits, &traits); err != nil || traits["name"] != "Legacy Person" || traits["email"] != "legacy@example.com" {
		t.Fatalf("traits %s", ident.Traits)
	}
	_, hashes := h.passwordCreds(ident.ID)
	if len(hashes) != 1 || !strings.HasPrefix(hashes[0], "$argon2id$") || password.NeedsRehash(hashes[0]) {
		t.Fatalf("hashes %v", hashes)
	}
	if ok, err := password.Verify(ctx, legacyPassword, hashes[0]); err != nil || !ok {
		t.Fatalf("the hash does not verify the password: %v", err)
	}
	f, err := h.s.Q().GetFlow(ctx, h.ten.ID, flowID)
	if err != nil {
		t.Fatal(err)
	}
	d, err := decodeData(f)
	if err != nil || !d.Registered || d.IdentityID != ident.ID {
		t.Fatalf("flow data %+v %v", d, err)
	}
	s, err := h.s.Q().GetSession(ctx, h.ten.ID, d.SessionID)
	if err != nil || !slices.Equal(s.AMR, []string{"pwd"}) || s.IdentityID != ident.ID {
		t.Fatalf("session %+v %v", s, err)
	}
	if strings.Contains(string(f.Data), legacyPassword) {
		t.Fatal("the flow data contains the password")
	}

	// The next sign-in uses the identity, without the hook.
	_, res = signInPassword(t, h.browser(), "legacy@example.com", legacyPassword)
	if res.body["state"] != "completed" || lh.calls.Load() != 1 {
		t.Fatalf("second sign-in: %d calls: %s", lh.calls.Load(), res.raw)
	}
	_, res = signInPassword(t, h.browser(), "legacy@example.com", "an incorrect password")
	expectStatus(t, res, http.StatusBadRequest, "")
	// A disabled identity is in the store: no hook call.
	h.disable(ident.ID)
	_, res = signInPassword(t, h.browser(), "legacy@example.com", legacyPassword)
	expectStatus(t, res, http.StatusBadRequest, "")
	if keys := stepMessageKeys(t, res); !slices.Equal(keys, []string{"error.password_invalid"}) || lh.calls.Load() != 1 {
		t.Fatalf("disabled identity: %d calls: %s", lh.calls.Load(), res.raw)
	}
	if n := h.identityCount(); n != 1 {
		t.Fatalf("%d identities, want 1", n)
	}
	if n := h.emailCount(); n != 0 {
		t.Fatalf("%d emails, want 0", n)
	}
}

// TestMigrateCredentialReject is the acceptance criterion "an incorrect password
// fails as a normal failed sign-in". The response is the response of an incorrect
// password of a known identity, and the risk engine counts the incorrect password.
// OathID makes no identity.
func TestMigrateCredentialReject(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(true)
	h.createWithPassword("known@example.com", legacyPassword)
	lh := h.useMigrateHook("fail_closed", map[string]string{"legacy@example.com": legacyPassword})

	b := h.browser()
	knownFlow, _ := startPassword(t, b, "known@example.com")
	want := shape(t, b.submit(knownFlow, "password", map[string]any{"password": "an incorrect password"}), "known@example.com")
	flowID, _ := startPassword(t, b, "legacy@example.com")
	res := b.submit(flowID, "password", map[string]any{"password": "an incorrect password"})
	if got := shape(t, res, "legacy@example.com"); got != want {
		t.Fatalf("reject:\n%s\nwant\n%s", got, want)
	}
	if lh.calls.Load() != 1 || h.passwordFailures(flowID) != 1 || h.identityCount() != 1 {
		t.Fatalf("%d calls, %d password failures, %d identities", lh.calls.Load(), h.passwordFailures(flowID), h.identityCount())
	}
	// The flow stays at the password step: the correct password then signs in.
	res = b.submit(flowID, "password", map[string]any{"password": legacyPassword})
	if res.body["state"] != "completed" {
		t.Fatalf("correct password: %s", res.raw)
	}
}

// With not_found, the form combined with registration continues as a registration:
// the code to the address, then the password_create step. The form uniform and the
// sign_in flow without registration give error.password_invalid, as for an unknown
// identifier.
func TestMigrateCredentialNotFound(t *testing.T) {
	t.Run("combined", func(t *testing.T) {
		h := newHarness(t)
		h.enablePasswords(true)
		lh := h.useMigrateHook("fail_closed", map[string]string{})
		b := h.browser()
		flowID, _ := startPassword(t, b, "new@example.com")
		res := b.submit(flowID, "password", map[string]any{"password": legacyPassword})
		expectStatus(t, res, http.StatusOK, "")
		if name, _ := stepOf(t, res); name != stepCode || lh.calls.Load() != 1 || h.emailCount() != 1 {
			t.Fatalf("step %s, %d calls, %d emails: %s", name, lh.calls.Load(), h.emailCount(), res.raw)
		}
		res = b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
		if name, _ := stepOf(t, res); name != stepPasswordCreate {
			t.Fatalf("after the code: %s", res.raw)
		}
		// The registration makes the identity, and offers a passkey.
		res = b.submit(flowID, "password_create", map[string]any{"password": "a new password of the person"})
		expectStatus(t, res, http.StatusOK, "")
		if name, _ := stepOf(t, res); name != stepPasskeyEnroll || h.identityCount() != 1 || h.passwordFailures(flowID) != 0 {
			t.Fatalf("registration: %s", res.raw)
		}
	})
	for _, c := range []struct {
		name         string
		uniform      bool
		registration bool
	}{{"uniform", true, true}, {"no registration", false, false}} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			h.enablePasswords(c.registration)
			if c.uniform {
				h.useUniform()
			}
			lh := h.useMigrateHook("fail_closed", map[string]string{})
			b := h.browser()
			flowID, _ := startPassword(t, b, "new@example.com")
			res := b.submit(flowID, "password", map[string]any{"password": legacyPassword})
			expectStatus(t, res, http.StatusBadRequest, "")
			if keys := stepMessageKeys(t, res); !slices.Equal(keys, []string{"error.password_invalid"}) {
				t.Fatalf("messages %v: %s", keys, res.raw)
			}
			if lh.calls.Load() != 1 || h.emailCount() != 0 || h.identityCount() != 0 || h.passwordFailures(flowID) != 1 {
				t.Fatalf("%d calls, %d emails, %d identities, %d failures", lh.calls.Load(), h.emailCount(), h.identityCount(), h.passwordFailures(flowID))
			}
		})
	}
}

// TestMigrateCredentialFailurePolicy is the acceptance criterion "if the hook does not
// send a response, the failure policy of the hook applies":
//
//   - fail_open is not_found. The form combined continues as a registration. The
//     form uniform gives error.password_invalid.
//   - fail_closed gives the step message error.sign_in_unavailable. The flow stays at
//     the password step, and the risk engine counts no incorrect password.
func TestMigrateCredentialFailurePolicy(t *testing.T) {
	for _, c := range []struct {
		policy, mode string
		uniform      bool
		step, key    string
		status       int
	}{
		{"fail_open", "slow", false, stepCode, "", http.StatusOK},
		{"fail_open", "500", true, stepPassword, "error.password_invalid", http.StatusBadRequest},
		{"fail_closed", "slow", false, stepPassword, "error.sign_in_unavailable", http.StatusBadRequest},
		{"fail_closed", "500", true, stepPassword, "error.sign_in_unavailable", http.StatusBadRequest},
	} {
		t.Run(c.policy+" "+c.mode+" uniform="+strconv.FormatBool(c.uniform), func(t *testing.T) {
			h := newHarness(t)
			h.enablePasswords(true)
			if c.uniform {
				h.useUniform()
			}
			lh := h.useMigrateHook(c.policy, map[string]string{"legacy@example.com": legacyPassword})
			lh.mode.Store(c.mode)
			h.ten.Settings.Hooks.MigrateCredential.TimeoutMS = 300
			b := h.browser()
			flowID, _ := startPassword(t, b, "legacy@example.com")
			start := time.Now()
			res := b.submit(flowID, "password", map[string]any{"password": legacyPassword})
			if c.mode == "slow" && time.Since(start) > 3*time.Second {
				t.Fatalf("the submit waited %v: the timeout of the hook did not apply", time.Since(start))
			}
			expectStatus(t, res, c.status, "")
			name, _ := stepOf(t, res)
			if name != c.step || lh.calls.Load() != 1 || h.identityCount() != 0 {
				t.Fatalf("step %s, %d calls, %d identities: %s", name, lh.calls.Load(), h.identityCount(), res.raw)
			}
			if c.key != "" {
				if keys := stepMessageKeys(t, res); !slices.Equal(keys, []string{c.key}) {
					t.Fatalf("messages %v", keys)
				}
			}
			if c.key == "error.sign_in_unavailable" {
				if !strings.Contains(string(res.raw), "You cannot sign in at this time. Try again later.") || h.passwordFailures(flowID) != 0 {
					t.Fatalf("unavailable: %d failures: %s", h.passwordFailures(flowID), res.raw)
				}
				// The hook operates again: the same flow signs in.
				lh.mode.Store("")
				if res := b.submit(flowID, "password", map[string]any{"password": legacyPassword}); res.body["state"] != "completed" {
					t.Fatalf("after the failure: %s", res.raw)
				}
			}
		})
	}
}

// The risk engine evaluates the password submit before the hook call. The incorrect
// passwords of the hook count as password spraying: the 5th identifier gets 429, and
// after the block, the hook gets no call. A velocity block also stops the submit
// before the hook.
func TestMigrateCredentialRiskBeforeHook(t *testing.T) {
	h := newHarness(t)
	h.withDefaultRisk()
	h.enablePasswords(false)
	accounts := map[string]string{}
	for i := 1; i <= 8; i++ {
		accounts["user"+strconv.Itoa(i)+"@example.com"] = "the password of user " + strconv.Itoa(i)
	}
	lh := h.useMigrateHook("fail_closed", accounts)
	attacker := h.browser()
	attacker.ip = "203.0.113.9"
	k := 0
	var res result
	for i := 1; i <= 8; i++ {
		k = i
		_, res = signInPassword(t, attacker, "user"+strconv.Itoa(i)+"@example.com", "Winter2026!Winter")
		if res.status != http.StatusBadRequest {
			break
		}
	}
	expectStatus(t, res, http.StatusTooManyRequests, "rate_limited")
	if k != 5 || lh.calls.Load() != 5 {
		t.Fatalf("block at the identifier %d after %d calls, want 5 and 5", k, lh.calls.Load())
	}
	if !hasDecision(h.riskDecisions(attacker.ip), "block", "password_spraying") {
		t.Fatalf("decisions %v", h.riskDecisions(attacker.ip))
	}
	// The source is blocked: the correct password of an account in the earlier store
	// gets 429, and the hook gets no call.
	_, res = signInPassword(t, attacker, "user6@example.com", "the password of user 6")
	expectStatus(t, res, http.StatusTooManyRequests, "rate_limited")
	if n := lh.calls.Load(); n != 5 || h.identityCount() != 0 {
		t.Fatalf("the hook got %d calls during the block, %d identities", n, h.identityCount())
	}

	// A velocity block of a different source.
	other := h.browser()
	other.ip = "198.51.100.30"
	flowID, _ := startPassword(t, other, "user7@example.com")
	ctx := context.Background()
	pol, err := h.s.Q().GetRiskPolicy(ctx, h.ten.ID)
	if err != nil {
		t.Fatal(err)
	}
	pol.Policy.IPVelocity = store.VelocityRule{WindowSeconds: 300, DelayThreshold: 0, BlockThreshold: 1}
	if err := h.s.Q().PutRiskPolicy(ctx, pol, pol.Version); err != nil {
		t.Fatal(err)
	}
	expectStatus(t, other.submit(flowID, "password", map[string]any{"password": "the password of user 7"}), http.StatusTooManyRequests, "rate_limited")
	if n := lh.calls.Load(); n != 5 {
		t.Fatalf("the hook got %d calls during the velocity block", n)
	}
}

// The check of a block of the source comes before the hook call. This is also true
// when the block starts after the risk engine evaluated the submit, here during the
// delay of the submit. The hook gets no call, and OathID makes no identity.
func TestMigrateCredentialBlockDuringDelay(t *testing.T) {
	h := newHarness(t)
	h.withDefaultRisk()
	h.enablePasswords(false)
	lh := h.useMigrateHook("fail_closed", map[string]string{"legacy@example.com": legacyPassword})
	ctx := context.Background()
	pol, err := h.s.Q().GetRiskPolicy(ctx, h.ten.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Each submit gets a delay.
	pol.Policy.IPVelocity = store.VelocityRule{WindowSeconds: 300, DelayThreshold: 1}
	if err := h.s.Q().PutRiskPolicy(ctx, pol, pol.Version); err != nil {
		t.Fatal(err)
	}
	b := h.browser()
	b.ip = "203.0.113.60"
	var spray atomic.Bool
	h.eng.wait = func(ctx context.Context, _ time.Duration) bool {
		if !spray.Load() {
			return true
		}
		// Incorrect passwords of the source for 5 identifiers: a block.
		for i := range 5 {
			if err := h.s.Tx(ctx, func(q *store.Q) error {
				_, err := h.eng.d.Risk.PasswordFailure(ctx, q, h.ten, risk.Input{IP: b.ip, Identifier: "spray" + strconv.Itoa(i) + "@example.com"})
				return err
			}); err != nil {
				t.Error(err)
			}
		}
		return true
	}
	flowID, _ := startPassword(t, b, "legacy@example.com")
	spray.Store(true)
	expectStatus(t, b.submit(flowID, "password", map[string]any{"password": legacyPassword}), http.StatusTooManyRequests, "rate_limited")
	if n := lh.calls.Load(); n != 0 || h.identityCount() != 0 {
		t.Fatalf("the hook got %d calls, %d identities", n, h.identityCount())
	}
}

// The hook call occurs before the transaction of the submit: during the call, the
// submit holds no transaction and no lock of the flow. Thus a slow hook does not keep
// a database connection.
func TestMigrateCredentialOutsideTransaction(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(false)
	lh := h.useMigrateHook("fail_closed", map[string]string{"legacy@example.com": legacyPassword})
	open := -1
	lh.onCall = func(string) {
		if err := h.s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND pid <> pg_backend_pid() AND xact_start IS NOT NULL`).Scan(&open); err != nil {
			t.Error(err)
		}
	}
	if _, res := signInPassword(t, h.browser(), "legacy@example.com", legacyPassword); res.body["state"] != "completed" {
		t.Fatalf("sign-in: %s", res.raw)
	}
	if open != 0 {
		t.Fatalf("%d transactions were open during the hook call, want 0", open)
	}
}

// A different flow can add the identifier during the hook call. Then OathID makes no
// second identity: the check of the password uses the identity of the store.
func TestMigrateCredentialIdentifierAddedDuringCall(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(false)
	lh := h.useMigrateHook("fail_closed", map[string]string{"legacy@example.com": legacyPassword})
	var other *store.Identity
	lh.onCall = func(email string) { other = h.createWithPassword(email, legacyPassword) }
	flowID, res := signInPassword(t, h.browser(), "legacy@example.com", legacyPassword)
	if res.body["state"] != "completed" || h.identityCount() != 1 {
		t.Fatalf("%d identities: %s", h.identityCount(), res.raw)
	}
	f, err := h.s.Q().GetFlow(context.Background(), h.ten.ID, flowID)
	if err != nil {
		t.Fatal(err)
	}
	if d, err := decodeData(f); err != nil || d.IdentityID != other.ID || d.Registered {
		t.Fatalf("flow data %+v %v", d, err)
	}
}

// Two first sign-ins of one account at the same time, in two flows: the two hook calls
// give migrate. The two sign-ins complete, and OathID makes one identity.
func TestMigrateCredentialConcurrentFirstSignIn(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(false)
	lh := h.useMigrateHook("fail_closed", map[string]string{"legacy@example.com": legacyPassword})
	// The two calls wait for each other. Then the two submits continue at the same
	// time.
	var arrived sync.WaitGroup
	arrived.Add(2)
	lh.onCall = func(string) {
		arrived.Done()
		arrived.Wait()
	}
	browsers := []*browser{h.browser(), h.browser()}
	flows := make([]string, 2)
	for i, b := range browsers {
		flows[i], _ = startPassword(t, b, "legacy@example.com")
	}
	results := make([]result, 2)
	var wg sync.WaitGroup
	for i, b := range browsers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = b.submit(flows[i], "password", map[string]any{"password": legacyPassword})
		}()
	}
	wg.Wait()
	for i, res := range results {
		if res.status != http.StatusOK || res.body["state"] != "completed" {
			t.Errorf("sign-in %d: %d %s", i, res.status, res.raw)
		}
	}
	if n := h.identityCount(); n != 1 || lh.calls.Load() != 2 {
		t.Fatalf("%d identities, %d calls", n, lh.calls.Load())
	}
}

// The circuit breaker of the hook opens after 5 failures in a row. Then the failure
// policy applies without a call.
func TestMigrateCredentialBreaker(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(false)
	lh := h.useMigrateHook("fail_closed", map[string]string{})
	lh.mode.Store("500")
	b := h.browser()
	flowID, _ := startPassword(t, b, "legacy@example.com")
	for i := range 8 {
		res := b.submit(flowID, "password", map[string]any{"password": legacyPassword})
		expectStatus(t, res, http.StatusBadRequest, "")
		if keys := stepMessageKeys(t, res); !slices.Equal(keys, []string{"error.sign_in_unavailable"}) {
			t.Fatalf("submit %d: %v", i, keys)
		}
	}
	if n := lh.calls.Load(); n != 5 {
		t.Fatalf("the hook got %d calls, want 5", n)
	}
}

// twoEmailSchema adds an identity schema with two email identifiers, and selects it
// for the sign_in flow.
func (h *harness) twoEmailSchema() {
	h.t.Helper()
	ctx := context.Background()
	if err := h.s.Q().CreateSchema(ctx, &store.IdentitySchema{TenantID: h.ten.ID, ID: "sch_two", Name: "Two", Schema: json.RawMessage(`{
		"type": "object",
		"properties": {
			"email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email", "verifiable": true}},
			"backup_email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email", "verifiable": true}},
			"name": {"type": "string"}
		},
		"required": ["email"],
		"additionalProperties": false
	}`)}); err != nil {
		h.t.Fatal(err)
	}
	def, err := h.s.Q().GetFlowDefinition(ctx, h.ten.ID, typeSignIn)
	if err != nil {
		h.t.Fatal(err)
	}
	def.Definition.SchemaID = "sch_two"
	if err := h.s.Q().PutFlowDefinition(ctx, def, def.Version); err != nil {
		h.t.Fatal(err)
	}
}

// identifierState returns the verified state and the source of each identifier of the
// identity of the identifier (typ, value), by the value of the identifier.
func (h *harness) identifierState(typ, value string) map[string]string {
	h.t.Helper()
	ctx := context.Background()
	idf, err := h.s.Q().FindIdentifier(ctx, h.ten.ID, typ, value)
	if err != nil {
		h.t.Fatal(err)
	}
	rows, err := h.s.Pool().Query(ctx, `SELECT value, CASE WHEN verified THEN 'verified' ELSE 'unverified' END || ' ' || COALESCE(source, '')
		FROM identifiers WHERE tenant_id = $1 AND identity_id = $2`, h.ten.ID, idf.IdentityID)
	if err != nil {
		h.t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var v, state string
		if err := rows.Scan(&v, &state); err != nil {
			h.t.Fatal(err)
		}
		out[v] = state
	}
	if err := rows.Err(); err != nil {
		h.t.Fatal(err)
	}
	return out
}

// The identity of a migrate result is an account of the earlier store (record 0032,
// item 12). The identifier of the request gets the source import, and it gets the
// verified state only if the result gives it that state. It then gives a sign-in. Each
// other identifier of the traits gets the source hook and stays unverified, also if
// the result marks it as verified: it gives no sign-in. With the source import for
// each identifier, the test gives a failure.
func TestMigrateCredentialVerifiedState(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(false)
	h.twoEmailSchema()
	lh := h.useMigrateHook("fail_closed", map[string]string{"one@example.com": legacyPassword, "two@example.com": legacyPassword})
	lh.identity = func(email string) string {
		verified := strconv.FormatBool(email == "two@example.com")
		backup := "backup-" + email
		return `{"traits":{"email":"` + email + `","backup_email":"` + backup + `"},"identifiers":[` +
			`{"type":"email","value":"` + email + `","verified":` + verified + `},{"type":"email","value":"` + backup + `","verified":true}]}`
	}
	for _, email := range []string{"one@example.com", "two@example.com"} {
		if _, res := signInPassword(t, h.browser(), email, legacyPassword); res.body["state"] != "completed" {
			t.Fatalf("%s: %s", email, res.raw)
		}
	}
	want := map[string]map[string]string{
		"one@example.com": {"one@example.com": "unverified import", "backup-one@example.com": "unverified hook"},
		"two@example.com": {"two@example.com": "verified import", "backup-two@example.com": "unverified hook"},
	}
	for email, w := range want {
		if got := h.identifierState("email", email); !maps.Equal(got, w) {
			t.Fatalf("%s: %v, want %v", email, got, w)
		}
	}
	// The unverified identifier of the request signs in with the password, without a
	// hook call.
	if _, res := signInPassword(t, h.browser(), "one@example.com", legacyPassword); res.body["state"] != "completed" || lh.calls.Load() != 2 {
		t.Fatalf("one: %d calls: %s", lh.calls.Load(), res.raw)
	}
	// The other identifiers give no sign-in: they are unknown, and the earlier store
	// does not have them.
	for _, email := range []string{"backup-one@example.com", "backup-two@example.com"} {
		b := h.browser()
		_, res := signInPassword(t, b, email, legacyPassword)
		expectStatus(t, res, http.StatusBadRequest, "")
		if keys := stepMessageKeys(t, res); !slices.Equal(keys, []string{"error.password_invalid"}) {
			t.Fatalf("%s: %s", email, res.raw)
		}
		if res := b.do("GET", "/v1/session", nil, nil); res.status == http.StatusOK {
			t.Fatalf("%s gave a session: %s", email, res.raw)
		}
	}
	if n := h.identityCount(); n != 2 {
		t.Fatalf("%d identities", n)
	}
}

// legacyWithAddress is a tenant with the hook and an earlier store with one account,
// legacy@example.com. The traits of the result add a second address,
// other.person@example.com, and the result marks it as verified. The sign_in flow
// has registration.
func legacyWithAddress(t *testing.T) (*harness, *legacyHook) {
	t.Helper()
	h := newHarness(t)
	h.enablePasswords(true)
	h.twoEmailSchema()
	lh := h.useMigrateHook("fail_closed", map[string]string{"legacy@example.com": legacyPassword})
	lh.identity = func(email string) string {
		return `{"traits":{"email":"` + email + `","backup_email":"other.person@example.com"},"identifiers":[` +
			`{"type":"email","value":"` + email + `","verified":true},{"type":"email","value":"other.person@example.com","verified":true}]}`
	}
	return h, lh
}

// The traits of a migrate result can contain an address that the earlier store did
// not prove. That address gets the source hook and stays unverified (record 0032,
// item 12). An email-code sign-in to the address does not reach the migrated identity:
// it registers a new identity, and the code moves the address to it. The migrated
// identity loses the address and its trait. With the source import for the address,
// the code sign-in reaches the migrated identity, and the test gives a failure.
func TestMigrateCredentialOtherAddressUnproved(t *testing.T) {
	h, _ := legacyWithAddress(t)
	b := h.browser()
	if _, res := signInPassword(t, b, "legacy@example.com", legacyPassword); res.body["state"] != "completed" {
		t.Fatalf("sign-in: %s", res.raw)
	}
	migrated := identityIDOf(t, b)
	if got := h.identifierState("email", "legacy@example.com"); got["other.person@example.com"] != "unverified hook" {
		t.Fatalf("identifiers %v", got)
	}

	owner := h.browser()
	signInEmail(t, h, owner, "other.person@example.com")
	if h.newestEmail().To != "other.person@example.com" {
		t.Fatalf("the code went to %s", h.newestEmail().To)
	}
	id := identityIDOf(t, owner)
	if id == migrated {
		t.Fatal("the code sign-in reached the migrated identity")
	}
	idf, err := h.s.Q().FindIdentifier(context.Background(), h.ten.ID, "email", "other.person@example.com")
	if err != nil || idf.IdentityID != id || !idf.Verified {
		t.Fatalf("identifier %+v %v", idf, err)
	}
	if got := h.identifierState("email", "legacy@example.com"); !maps.Equal(got, map[string]string{"legacy@example.com": "verified import"}) {
		t.Fatalf("the migrated identity: %v", got)
	}
	if _, ok := h.traitsOf(migrated)["backup_email"]; ok {
		t.Fatalf("the migrated identity keeps the trait: %v", h.traitsOf(migrated))
	}
}

// A different identity can have the identifier of the request as an unverified
// identifier from a hook: the address is unknown for a sign-in, thus the hook gets the
// call (record 0032, item 12).
//
//   - The result marks the identifier as verified: OathID removes it from the other
//     identity, with its trait and the audit event identifier.removed, and makes the
//     identity, in one savepoint.
//   - The result does not mark it as verified: OathID uses the result as not_found,
//     not as a failure of the hook. The form combined then continues as a
//     registration, and the code moves the address.
func TestMigrateCredentialRequestIdentifierOfOtherIdentity(t *testing.T) {
	for _, verified := range []bool{true, false} {
		t.Run("verified="+strconv.FormatBool(verified), func(t *testing.T) {
			hi := newHookIdentifiers(t)
			h := hi.h
			attacker := hi.attack(t, h.browser())
			h.enablePasswords(true)
			lh := h.useMigrateHook("fail_closed", map[string]string{"victim@example.com": legacyPassword})
			lh.identity = func(email string) string {
				return `{"traits":{"email":"` + email + `"},"identifiers":[{"type":"email","value":"` + email + `","verified":` +
					strconv.FormatBool(verified) + `}]}`
			}
			b := h.browser()
			flowID, res := signInPassword(t, b, "victim@example.com", legacyPassword)
			if n := lh.calls.Load(); n != 1 {
				t.Fatalf("the hook got %d calls, want 1", n)
			}
			if !verified {
				expectStatus(t, res, http.StatusOK, "")
				if name, _ := stepOf(t, res); name != stepCode || h.newestEmail().To != "victim@example.com" {
					t.Fatalf("step %s: %s", name, res.raw)
				}
				if got := h.identifierState("email", "victim@example.com"); got["victim@example.com"] != "unverified hook" {
					t.Fatalf("before the code: %v", got)
				}
				expectStatus(t, b.submit(flowID, "code", map[string]any{"code": h.lastCode()}), http.StatusOK, "")
				res = b.submit(flowID, "password_create", map[string]any{"password": "a new password of the victim"})
				expectStatus(t, res, http.StatusOK, "")
			} else if res.body["state"] != "completed" {
				t.Fatalf("sign-in: %s", res.raw)
			}
			victim := identityIDOf(t, b)
			want := "verified person"
			if verified {
				want = "verified import"
			}
			if got := h.identifierState("email", "victim@example.com"); victim == attacker || !maps.Equal(got, map[string]string{"victim@example.com": want}) {
				t.Fatalf("the identifier of the victim: %v", got)
			}
			if _, ok := h.traitsOf(attacker)["backup_email"]; ok {
				t.Fatalf("the other identity keeps the trait: %v", h.traitsOf(attacker))
			}
			evs := h.auditEvents("identifier.removed", attacker)
			if len(evs) != 1 || !strings.Contains(string(evs[0].Details), flowID) {
				t.Fatalf("audit events %+v", evs)
			}
		})
	}
}

// A migrated identity gets the after_registration hook, as a registration does. The
// hook gets the identity ID, the traits and the context of the flow.
func TestMigrateCredentialAfterRegistration(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(false)
	lh := h.useMigrateHook("fail_closed", map[string]string{"legacy@example.com": legacyPassword})
	got := make(chan map[string]any, 4)
	after := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		got <- body
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(after.Close)
	h.ten.Settings.Hooks.AfterRegistration = &store.HookConfig{URL: after.URL, TimeoutMS: 2000, Secret: "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"}
	b := h.browser()
	flowID, res := signInPassword(t, b, "legacy@example.com", legacyPassword)
	if res.body["state"] != "completed" || lh.calls.Load() != 1 {
		t.Fatalf("sign-in: %s", res.raw)
	}
	var body map[string]any
	select {
	case body = <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("the after_registration hook got no call")
	}
	ident, _ := body["identity"].(map[string]any)
	traits, _ := ident["traits"].(map[string]any)
	hctx, _ := body["context"].(map[string]any)
	if body["hook"] != "after_registration" || ident["id"] != identityIDOf(t, b) || traits["email"] != "legacy@example.com" ||
		hctx["flow_id"] != flowID || hctx["flow_type"] != "sign_in" {
		t.Fatalf("request body %v", body)
	}
	// The next sign-in is not a registration: no call.
	if _, res := signInPassword(t, h.browser(), "legacy@example.com", legacyPassword); res.body["state"] != "completed" {
		t.Fatalf("second sign-in: %s", res.raw)
	}
	select {
	case body = <-got:
		t.Fatalf("a second call: %v", body)
	case <-time.After(300 * time.Millisecond):
	}
}

// The sign_in flow with the methods sms_code and password accepts a phone number. An
// unknown phone number with the hook gets the password step. The hook gets the type
// phone and the number in the E.164 format. The result can give the number in a
// different format: OathID compares the normalized values. The identity gets the
// number from the traits, verified and with the source import. A number of a region
// that is not in sms_countries also gets the password step. With not_found, the
// registration then sends no SMS: the input identifier of the password step gets
// error.phone_country.
func TestMigrateCredentialPhone(t *testing.T) {
	h := newHarness(t)
	h.enableSMS([]string{"GB"}, true, methodSMSCode, methodPassword)
	lh := h.useMigrateHook("fail_closed", map[string]string{phoneGB: legacyPassword})
	lh.identity = func(string) string {
		return `{"traits":{"mobile":"+44 20 7946 0000","name":"Legacy Person"},"identifiers":[{"type":"phone","value":"+44 (20) 7946-0000","verified":true}]}`
	}
	if _, res := signInPassword(t, h.browser(), "+44 20 7946 0000", legacyPassword); res.body["state"] != "completed" {
		t.Fatalf("sign-in: %s", res.raw)
	}
	idf, _ := lh.lastBody()["identifier"].(map[string]any)
	if idf["type"] != "phone" || idf["value"] != phoneGB {
		t.Fatalf("request identifier %v", idf)
	}
	if got := h.identifierState("phone", phoneGB); !maps.Equal(got, map[string]string{phoneGB: "verified import"}) {
		t.Fatalf("identifiers %v", got)
	}
	// The next sign-in uses the identity, without the hook.
	if _, res := signInPassword(t, h.browser(), phoneGB, legacyPassword); res.body["state"] != "completed" || lh.calls.Load() != 1 {
		t.Fatalf("second sign-in: %d calls: %s", lh.calls.Load(), res.raw)
	}
	_, res := signInPassword(t, h.browser(), phoneFR, legacyPassword)
	expectStatus(t, res, http.StatusBadRequest, "")
	name, nodes := stepOf(t, res)
	if name != stepPassword || nodeMessageKey(nodes, "input", "identifier") != "error.phone_country" || lh.calls.Load() != 2 {
		t.Fatalf("%d calls: %s", lh.calls.Load(), res.raw)
	}
	if n := len(h.smsMessages()); n != 0 || h.identityCount() != 1 {
		t.Fatalf("%d SMS, %d identities", n, h.identityCount())
	}
}

// A result with the action migrate that OathID cannot use is a failure of the hook.
// The failure policy applies, and OathID makes no identity. The causes:
//
//   - The identity schema does not accept the traits.
//   - The traits do not contain the identifier of the request.
//   - An identifier of the result is not in the traits.
//   - An identifier of the result belongs to a different identity.
//   - The identifiers do not contain the identifier of the request.
func TestMigrateCredentialResultNotUsable(t *testing.T) {
	results := map[string]string{
		"traits not valid":       `{"traits":{"email":"legacy@example.com","age":7},"identifiers":[{"type":"email","value":"legacy@example.com","verified":true}]}`,
		"traits without request": `{"traits":{"email":"other@example.com"},"identifiers":[{"type":"email","value":"legacy@example.com","verified":true}]}`,
		"identifier not in traits": `{"traits":{"email":"legacy@example.com"},"identifiers":[{"type":"email","value":"legacy@example.com","verified":true},` +
			`{"type":"phone","value":"+442079460000","verified":false}]}`,
		"identifier of a different identity": `{"traits":{"email":"legacy@example.com","backup_email":"known@example.com"},` +
			`"identifiers":[{"type":"email","value":"legacy@example.com","verified":true}]}`,
		"request identifier not in identifiers": `{"traits":{"email":"legacy@example.com"},"identifiers":[{"type":"email","value":"other@example.com","verified":true}]}`,
	}
	for name, ident := range results {
		for _, policy := range []string{"fail_open", "fail_closed"} {
			t.Run(name+" "+policy, func(t *testing.T) {
				h := newHarness(t)
				h.enablePasswords(false)
				h.twoEmailSchema()
				h.createIdentity("known@example.com")
				lh := h.useMigrateHook(policy, map[string]string{"legacy@example.com": legacyPassword})
				lh.identity = func(string) string { return ident }
				_, res := signInPassword(t, h.browser(), "legacy@example.com", legacyPassword)
				expectStatus(t, res, http.StatusBadRequest, "")
				want := "error.sign_in_unavailable"
				if policy == "fail_open" {
					want = "error.password_invalid"
				}
				if keys := stepMessageKeys(t, res); !slices.Equal(keys, []string{want}) {
					t.Fatalf("messages %v: %s", keys, res.raw)
				}
				if h.identityCount() != 1 || lh.calls.Load() != 1 {
					t.Fatalf("%d identities, %d calls", h.identityCount(), lh.calls.Load())
				}
				if _, err := h.s.Q().FindIdentifier(context.Background(), h.ten.ID, "email", "legacy@example.com"); !errors.Is(err, store.ErrNotFound) {
					t.Fatalf("the identifier exists: %v", err)
				}
			})
		}
	}
}

// The request contains a password: outside the dev role, the hook client does not
// send it to an http URL. The failure policy applies.
func TestMigrateCredentialHTTPOutsideDev(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(false)
	lh := h.useMigrateHook("fail_closed", map[string]string{"legacy@example.com": legacyPassword})
	h.eng.d.Hooks = hooks.New(nil, loopbackPolicy)
	_, res := signInPassword(t, h.browser(), "legacy@example.com", legacyPassword)
	expectStatus(t, res, http.StatusBadRequest, "")
	if keys := stepMessageKeys(t, res); !slices.Equal(keys, []string{"error.sign_in_unavailable"}) || lh.calls.Load() != 0 {
		t.Fatalf("%d calls, messages %v", lh.calls.Load(), keys)
	}
}

// Only the sign_in flow calls the hook. The registration flow with the password
// method registers an unknown identifier as before.
func TestMigrateCredentialOnlySignIn(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(true)
	lh := h.useMigrateHook("fail_closed", map[string]string{"legacy@example.com": legacyPassword})
	b := h.browser()
	res := b.start(map[string]any{"type": "registration", "client_id": "cli_app"})
	flowID := res.body["id"].(string)
	res = b.submit(flowID, "identifier", map[string]any{"identifier": "legacy@example.com", "method": "password"})
	if name, _ := stepOf(t, res); name != stepCode || lh.calls.Load() != 0 {
		t.Fatalf("registration: step %s, %d calls", name, lh.calls.Load())
	}
}
