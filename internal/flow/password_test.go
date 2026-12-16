package flow

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/password"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

// enablePasswords sets the methods of the sign_in and the registration flows to the
// passkey, the email code and the password. registration is the value of
// registration_enabled of the sign_in flow.
func (h *harness) enablePasswords(registration bool, methods ...string) {
	h.t.Helper()
	if len(methods) == 0 {
		methods = []string{methodPasskey, methodEmailCode, methodPassword}
	}
	ctx := context.Background()
	for _, typ := range []string{typeSignIn, typeRegistration} {
		def, err := h.s.Q().GetFlowDefinition(ctx, h.ten.ID, typ)
		if err != nil {
			h.t.Fatal(err)
		}
		def.Definition.Methods = methods
		if typ == typeSignIn {
			def.Definition.RegistrationEnabled = registration
		}
		if err := h.s.Q().PutFlowDefinition(ctx, def, def.Version); err != nil {
			h.t.Fatal(err)
		}
	}
}

// addPasswordHash adds a password credential with the hash to the identity.
func (h *harness) addPasswordHash(identityID, hash string) {
	h.t.Helper()
	data, err := json.Marshal(store.PasswordData{Hash: hash})
	if err != nil {
		h.t.Fatal(err)
	}
	if err := h.s.Q().CreateCredential(context.Background(), &store.Credential{
		TenantID: h.ten.ID, ID: id.New(id.Credential), IdentityID: identityID, Type: store.CredentialPassword, Data: data,
	}); err != nil {
		h.t.Fatal(err)
	}
}

// createWithPassword makes an identity with a verified email address and a password.
func (h *harness) createWithPassword(email, pw string) *store.Identity {
	h.t.Helper()
	ident := h.createIdentity(email)
	hash, err := password.Hash(context.Background(), pw)
	if err != nil {
		h.t.Fatal(err)
	}
	h.addPasswordHash(ident.ID, hash)
	return ident
}

// passwordCreds returns the password credentials of the identity and their hashes.
func (h *harness) passwordCreds(identityID string) ([]*store.Credential, []string) {
	h.t.Helper()
	creds, err := h.s.Q().ListCredentials(context.Background(), h.ten.ID, identityID)
	if err != nil {
		h.t.Fatal(err)
	}
	var out []*store.Credential
	var hashes []string
	for _, c := range creds {
		if c.Type != store.CredentialPassword {
			continue
		}
		var pd store.PasswordData
		if err := json.Unmarshal(c.Data, &pd); err != nil {
			h.t.Fatal(err)
		}
		out, hashes = append(out, c), append(hashes, pd.Hash)
	}
	return out, hashes
}

// startPassword starts a sign-in and submits the identifier with the password method.
// It expects the password step.
func startPassword(t *testing.T, b *browser, email string) (string, result) {
	t.Helper()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	res = b.submit(flowID, "identifier", map[string]any{"identifier": email, "method": "password"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepPassword {
		t.Fatalf("step %s: %s", name, res.raw)
	}
	return flowID, res
}

// signInPassword starts a sign-in with the password method and submits the password.
func signInPassword(t *testing.T, b *browser, email, pw string) (string, result) {
	t.Helper()
	flowID, _ := startPassword(t, b, email)
	return flowID, b.submit(flowID, "password", map[string]any{"password": pw, "action": "submit"})
}

// stepMessageKeys returns the keys of the step messages of a response.
func stepMessageKeys(t *testing.T, res result) []string {
	t.Helper()
	st, ok := res.body["step"].(map[string]any)
	if !ok {
		t.Fatalf("no step: %s", res.raw)
	}
	var keys []string
	for _, m := range st["messages"].([]any) {
		keys = append(keys, m.(map[string]any)["key"].(string))
	}
	return keys
}

// hasPasswordNode tells if a node of the nodes is about passwords: a button with the
// value password, set_password or change_password, an input of the type password,
// or a node of the group password.
func hasPasswordNode(nodes []any) bool {
	for _, n := range nodes {
		m := n.(map[string]any)
		if m["input_type"] == "password" || m["group"] == "password" || m["value"] == "password" ||
			m["value"] == "set_password" || m["value"] == "change_password" {
			return true
		}
	}
	return false
}

// TestPasswordsOffByDefault is the acceptance criterion "a tenant without passwords
// shows no password field": the default flow definitions have no password method.
func TestPasswordsOffByDefault(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	b := h.browser()
	for _, typ := range []string{typeSignIn, typeRegistration} {
		res := b.start(map[string]any{"type": typ, "client_id": "cli_app"})
		expectStatus(t, res, http.StatusCreated, "")
		if _, nodes := stepOf(t, res); hasPasswordNode(nodes) {
			t.Fatalf("%s: a password node: %s", typ, res.raw)
		}
		// The method password is not valid.
		res = b.submit(res.body["id"].(string), "identifier", map[string]any{"identifier": "ada@example.com", "method": "password"})
		expectStatus(t, res, http.StatusBadRequest, "validation_failed")
	}

	// The settings flow has no password group and refuses set_password.
	signInEmail(t, h, b, "ada@example.com")
	flowID, res := startSettings(t, b)
	if _, nodes := stepOf(t, res); hasPasswordNode(nodes) {
		t.Fatalf("settings: a password node: %s", res.raw)
	}
	expectStatus(t, b.submit(flowID, "settings", map[string]any{"action": "set_password"}), http.StatusBadRequest, "validation_failed")

	// The recovery flow does not show the password_create step.
	r := h.browser()
	flowID, _ = startRecovery(t, r, nil)
	expectStatus(t, r.submit(flowID, "identifier", map[string]any{"identifier": "ada@example.com", "method": "email_code"}), http.StatusOK, "")
	expectPasskeyEnroll(t, r.submit(flowID, "code", map[string]any{"code": h.newestEmail().Code}))
}

// TestPasswordRegistrationAndSignIn registers a person with a password through the
// sign_in flow, and signs in with the password. The password has different NFC and
// NFKC forms.
func TestPasswordRegistrationAndSignIn(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(true)
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	_, nodes := stepOf(t, res)
	if buttonKey(nodes, "method", "password") != "button.password" || buttonKey(nodes, "method", "email_code") != "button.email_code" {
		t.Fatalf("identifier nodes: %s", res.raw)
	}

	// An unknown identifier registers: first the code to the new address.
	res = b.submit(flowID, "identifier", map[string]any{"identifier": " New@Example.com ", "method": "password"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepCode {
		t.Fatalf("step %s: %s", name, res.raw)
	}
	res = b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusOK, "")
	name, nodes := stepOf(t, res)
	if name != stepPasswordCreate || len(nodes) != 3 {
		t.Fatalf("password_create: %s", res.raw)
	}
	hidden := nodeByName(nodes, "input", "identifier")
	if hidden["input_type"] != "hidden" || hidden["value"] != "new@example.com" || hidden["required"] != false ||
		hidden["attributes"].(map[string]any)["autocomplete"] != "username" || hidden["label"].(map[string]any)["key"] != "field.identifier" {
		t.Fatalf("hidden identifier: %v", hidden)
	}
	in := nodeByName(nodes, "input", "password")
	attrs := in["attributes"].(map[string]any)
	hint := in["hint"].(map[string]any)
	if in["input_type"] != "password" || in["required"] != true || in["label"].(map[string]any)["key"] != "field.new_password" ||
		attrs["autocomplete"] != "new-password" || attrs["minlength"] != "15" || attrs["maxlength"] != "128" ||
		hint["key"] != "hint.password_length" || hint["text"] != "Use 15 to 128 characters." ||
		!reflect.DeepEqual(hint["context"], map[string]any{"min": float64(15), "max": float64(128)}) {
		t.Fatalf("password input: %v", in)
	}
	if buttonKey(nodes, "action", "submit") != "button.continue" {
		t.Fatalf("buttons: %s", res.raw)
	}
	// The registration has no session before the password.
	expectStatus(t, b.do("GET", "/v1/session", nil, nil), http.StatusUnauthorized, "unauthenticated")

	for pw, key := range map[string]string{
		"short password":                     "error.password_length",
		strings.Repeat("a", 129):             "error.password_length",
		"NEW@EXAMPLE.COM is my password":     "error.password_identifier",
		"my address new@example.com and xyz": "error.password_identifier",
	} {
		res = b.submit(flowID, "password_create", map[string]any{"password": pw})
		expectStatus(t, res, http.StatusBadRequest, "")
		_, nodes := stepOf(t, res)
		if got := nodeMessageKey(nodes, "input", "password"); got != key {
			t.Fatalf("password %q: message %q, want %q: %s", pw, got, key, res.raw)
		}
		if key == "error.password_length" {
			msg := nodeByName(nodes, "input", "password")["messages"].([]any)[0].(map[string]any)
			if !reflect.DeepEqual(msg["context"], map[string]any{"min": float64(15), "max": float64(128)}) {
				t.Fatalf("length context: %v", msg)
			}
		}
	}
	expectStatus(t, b.submit(flowID, "password_create", map[string]any{"action": "skip"}), http.StatusBadRequest, "validation_failed")
	expectStatus(t, b.submit(flowID, "password_create", map[string]any{"action": "submit"}), http.StatusBadRequest, "validation_failed")

	// 14 code points in the NFC form, 16 after NFKC: the length counts after NFKC.
	typed := "ﬁｎｅ ｐａｓｓｗｏｒｄ ﬁ"
	res = b.submit(flowID, "password_create", map[string]any{"password": typed, "action": "submit"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepPasskeyEnroll {
		t.Fatalf("after the password: %s", res.raw)
	}
	identityID := identityIDOf(t, b)
	creds, hashes := h.passwordCreds(identityID)
	if len(creds) != 1 || !strings.HasPrefix(hashes[0], "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("password credentials %v", hashes)
	}
	if ok, err := password.Verify(context.Background(), "fine password fi", hashes[0]); err != nil || !ok {
		t.Fatalf("the hash is not of the NFKC form: %v %v", ok, err)
	}
	if evs := h.auditEvents("credential.added", creds[0].ID); len(evs) != 1 {
		t.Fatalf("audit events %v", evs)
	}
	if amr, _ := amrSet(t, b); len(amr) != 1 || !amr["otp"] {
		t.Fatalf("registration amr %v", amr)
	}
	expectStatus(t, b.submit(flowID, "passkey_enroll", map[string]any{"action": "skip"}), http.StatusOK, "")

	// The sign-in with the password, in the NFKC form.
	b2 := h.browser()
	flowID, res = startPassword(t, b2, "NEW@example.com")
	_, nodes = stepOf(t, res)
	if len(nodes) != 4 || nodeByName(nodes, "input", "identifier")["value"] != "new@example.com" ||
		nodeByName(nodes, "input", "password")["attributes"].(map[string]any)["autocomplete"] != "current-password" ||
		buttonKey(nodes, "action", "submit") != "button.sign_in" || buttonKey(nodes, "action", "back") != "button.use_other_method" {
		t.Fatalf("password step: %s", res.raw)
	}
	res = b2.submit(flowID, "password", map[string]any{"password": "fine password fj"})
	expectStatus(t, res, http.StatusBadRequest, "")
	if keys := stepMessageKeys(t, res); !slices.Equal(keys, []string{"error.password_invalid"}) {
		t.Fatalf("messages %v: %s", keys, res.raw)
	}
	expectStatus(t, b2.submit(flowID, "password", map[string]any{}), http.StatusBadRequest, "validation_failed")
	res = b2.submit(flowID, "password", map[string]any{"password": "fine password fi", "action": "submit"})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" || res.body["result"].(map[string]any)["type"] != "session" || identityIDOf(t, b2) != identityID {
		t.Fatalf("sign-in: %s", res.raw)
	}
	if amr, _ := amrSet(t, b2); len(amr) != 1 || !amr["pwd"] {
		t.Fatalf("sign-in amr %v", amr)
	}
	if creds, _ := h.passwordCreds(identityID); creds[0].LastUsedAt == nil {
		t.Fatal("no last_used_at")
	}

	// The back action returns to the identifier step with new passkey options.
	b3 := h.browser()
	flowID, _ = startPassword(t, b3, "new@example.com")
	res = b3.submit(flowID, "password", map[string]any{"action": "back"})
	expectStatus(t, res, http.StatusOK, "")
	if name, nodes := stepOf(t, res); name != stepIdentifier || nodeByName(nodes, "passkey", "passkey") == nil {
		t.Fatalf("back: %s", res.raw)
	}
}

// TestPasswordRegistrationFlow registers through the registration flow, and makes sure
// that the tenant setting password_min_length gives the length.
func TestPasswordRegistrationFlow(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(true)
	h.ten.Settings.PasswordMinLength = 8
	b := h.browser()
	res := b.start(map[string]any{"type": "registration", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	if _, nodes := stepOf(t, res); buttonKey(nodes, "method", "password") != "button.password_register" {
		t.Fatalf("identifier nodes: %s", res.raw)
	}
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "grace@example.com", "name": "Grace", "method": "password"}), http.StatusOK, "")
	res = b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	_, nodes := stepOf(t, res)
	if nodeByName(nodes, "input", "password")["attributes"].(map[string]any)["minlength"] != "8" {
		t.Fatalf("minlength: %s", res.raw)
	}
	res = b.submit(flowID, "password_create", map[string]any{"password": "seven77"})
	if _, nodes := stepOf(t, res); nodeMessageKey(nodes, "input", "password") != "error.password_length" {
		t.Fatalf("7 characters: %s", res.raw)
	}
	res = b.submit(flowID, "password_create", map[string]any{"password": "eight888"})
	expectStatus(t, res, http.StatusOK, "")
	identityID := identityIDOf(t, b)
	if h.traitsOf(identityID)["name"] != "Grace" {
		t.Fatalf("traits %v", h.traitsOf(identityID))
	}
	if creds, _ := h.passwordCreds(identityID); len(creds) != 1 {
		t.Fatalf("%d password credentials", len(creds))
	}
	// A known address in the registration flow gets the code and signs in, as with the
	// email code. The response is the same as for a new address.
	b2 := h.browser()
	res = b2.start(map[string]any{"type": "registration", "client_id": "cli_app"})
	flowID = res.body["id"].(string)
	expectStatus(t, b2.submit(flowID, "identifier", map[string]any{"identifier": "grace@example.com", "method": "password"}), http.StatusOK, "")
	res = b2.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" || identityIDOf(t, b2) != identityID {
		t.Fatalf("known address: %s", res.raw)
	}
}

// fakeBreached is a list of breached passwords for the tests. It keeps the arguments
// of its calls: the typed form, then the normalized form.
type fakeBreached struct {
	mu   sync.Mutex
	list map[string]bool
	got  []string
}

func (f *fakeBreached) Breached(_ context.Context, typed, normalized string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, typed, normalized)
	return f.list[typed] || f.list[normalized], nil
}

// TestPasswordBreached is the acceptance criterion "a registration with a password
// from the list fails with a message key". The list is a test implementation.
func TestPasswordBreached(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(true)
	list := &fakeBreached{list: map[string]bool{"fine password fi": true}}
	h.eng.d.Breached = list
	b := h.browser()
	res := b.start(map[string]any{"type": "registration", "client_id": "cli_app"})
	flowID := res.body["id"].(string)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "new@example.com", "method": "password"}), http.StatusOK, "")
	expectStatus(t, b.submit(flowID, "code", map[string]any{"code": h.lastCode()}), http.StatusOK, "")
	// The check gets the typed form and the NFKC form.
	res = b.submit(flowID, "password_create", map[string]any{"password": "ﬁｎｅ ｐａｓｓｗｏｒｄ ﬁ"})
	expectStatus(t, res, http.StatusBadRequest, "")
	_, nodes := stepOf(t, res)
	if nodeMessageKey(nodes, "input", "password") != "error.password_breached" ||
		!slices.Equal(list.got, []string{"ﬁｎｅ ｐａｓｓｗｏｒｄ ﬁ", "fine password fi"}) {
		t.Fatalf("breached: %v %s", list.got, res.raw)
	}
	expectStatus(t, b.do("GET", "/v1/session", nil, nil), http.StatusUnauthorized, "unauthenticated")
	res = b.submit(flowID, "password_create", map[string]any{"password": "a different long password"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepPasskeyEnroll {
		t.Fatalf("after a good password: %s", res.raw)
	}
}

// shape returns the response without the values of the flow (ID, tokens and
// times) and with the identifier replaced.
func shape(t *testing.T, res result, identifier string) string {
	t.Helper()
	body := map[string]any{}
	if err := json.Unmarshal([]byte(strings.ReplaceAll(string(res.raw), identifier, "IDENTIFIER")), &body); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"id", "csrf_token", "issued_at", "expires_at"} {
		delete(body, k)
	}
	out, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return strconv.Itoa(res.status) + " " + string(out)
}

// TestPasswordSameResponseForEachCase makes sure that a known identifier with an
// incorrect password, an identity without a password, a disabled identity and an
// unknown identifier get the same status and body, and that each one verifies a hash.
func TestPasswordSameResponseForEachCase(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(false)
	const correct = "the correct password"
	h.createWithPassword("known@example.com", correct)
	h.createIdentity("nopassword@example.com")
	disabled := h.createWithPassword("disabled@example.com", correct)
	if _, err := h.s.Pool().Exec(context.Background(), `UPDATE identities SET state = 'disabled' WHERE id = $1`, disabled.ID); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var verified []string
	verifyPassword = func(ctx context.Context, p, hash string) (bool, error) {
		mu.Lock()
		verified = append(verified, hash)
		mu.Unlock()
		return password.Verify(ctx, p, hash)
	}
	t.Cleanup(func() { verifyPassword = password.Verify })

	var first, firstPw string
	for _, c := range []struct{ email, pw string }{
		{"known@example.com", "an incorrect password"},
		{"nopassword@example.com", correct},
		{"disabled@example.com", correct},
		{"unknown@example.com", correct},
	} {
		b := h.browser()
		res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
		flowID := res.body["id"].(string)
		res = b.submit(flowID, "identifier", map[string]any{"identifier": c.email, "method": "password"})
		got := shape(t, res, c.email)
		pwRes := b.submit(flowID, "password", map[string]any{"password": c.pw})
		gotPw := shape(t, pwRes, c.email)
		if first == "" {
			first, firstPw = got, gotPw
			if !strings.HasPrefix(gotPw, "400 ") || !strings.Contains(gotPw, "error.password_invalid") {
				t.Fatalf("known: %s", gotPw)
			}
			continue
		}
		if got != first {
			t.Fatalf("%s: identifier step\n%s\nwant\n%s", c.email, got, first)
		}
		if gotPw != firstPw {
			t.Fatalf("%s: password step\n%s\nwant\n%s", c.email, gotPw, firstPw)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(verified) != 4 {
		t.Fatalf("%d verifications, want 4", len(verified))
	}
	for i, hash := range verified {
		if (hash == password.Dummy()) != (i > 0) {
			t.Fatalf("verification %d: dummy %v", i, hash == password.Dummy())
		}
	}
}

// TestPasswordSprayingBlocksTheSource is the attack "password spraying" of the attack
// simulator: one source tries one password for many identifiers. The password submit
// for the 5th identifier gets 429 rate_limited, and the risk engine records a block
// with the cause code password_spraying. The block stops only the password submits
// of the source.
func TestPasswordSprayingBlocksTheSource(t *testing.T) {
	h := newHarness(t)
	h.withDefaultRisk()
	h.enablePasswords(false)
	// The submits and the risk engine use one constant clock. Thus Retry-After is the
	// window of the block on each run.
	h.setClock(time.Now().UTC().Truncate(time.Second))
	var idents []*store.Identity
	for i := 1; i <= 8; i++ {
		idents = append(idents, h.createWithPassword("user"+strconv.Itoa(i)+"@example.com", "the password of user "+strconv.Itoa(i)))
	}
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
		if keys := stepMessageKeys(t, res); !slices.Equal(keys, []string{"error.password_invalid"}) {
			t.Fatalf("guess %d: %s", i, res.raw)
		}
	}
	expectStatus(t, res, http.StatusTooManyRequests, "rate_limited")
	if k != 5 {
		t.Fatalf("block at the identifier %d, want 5", k)
	}
	if lock := store.DefaultRiskPolicy().CodeGuessing.LockSeconds; res.header.Get("Retry-After") != strconv.Itoa(lock) {
		t.Fatalf("Retry-After %q, want %d", res.header.Get("Retry-After"), lock)
	}
	if strings.Contains(string(res.raw), "password_spraying") {
		t.Fatal("the problem shows the cause code")
	}
	var block map[string]any
	for _, d := range h.riskDecisions(attacker.ip) {
		if d["action"] == "block" {
			block = d
			break
		}
	}
	if block == nil || !reflect.DeepEqual(block["cause_codes"], []string{"password_spraying"}) || block["blocked_until"] == nil {
		t.Fatalf("block decision %v", h.riskDecisions(attacker.ip))
	}

	// The next password submit of the source gets 429 also for a different identifier.
	_, res = signInPassword(t, attacker, "user6@example.com", "the password of user 6")
	expectStatus(t, res, http.StatusTooManyRequests, "rate_limited")
	// The email code of the source stays possible.
	_, res = signInEmail(t, h, attacker, "user7@example.com")
	if res.body["state"] != "completed" {
		t.Fatalf("email code: %s", res.raw)
	}
	// A different source signs in with the correct password.
	owner := h.browser()
	owner.ip = "198.51.100.20"
	_, res = signInPassword(t, owner, "user1@example.com", "the password of user 1")
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" {
		t.Fatalf("owner: %s", res.raw)
	}
	for _, ident := range idents {
		got, err := h.s.Q().GetIdentity(context.Background(), h.ten.ID, ident.ID)
		if err != nil || got.LockedUntil != nil {
			t.Fatalf("identity lock %+v %v", got, err)
		}
	}
}

// TestPasswordGuessing is the attack "guesses of a password": one source tries many
// passwords for one identifier. From the 4th guess, the submits get a delay with the
// cause code password_guessing, and the 10th incorrect password blocks the source. The
// owner signs in from a different source, with a delay only.
func TestPasswordGuessing(t *testing.T) {
	h := newHarness(t)
	h.withDefaultRisk()
	h.enablePasswords(false)
	ident := h.createWithPassword("known@example.com", "the correct password")
	attacker := h.browser()
	attacker.ip = "203.0.113.10"
	flowID, _ := startPassword(t, attacker, "known@example.com")
	var res result
	k := 0
	for k < 20 {
		k++
		res = attacker.submit(flowID, "password", map[string]any{"password": "guess number " + strconv.Itoa(k)})
		if res.status != http.StatusBadRequest {
			break
		}
	}
	expectStatus(t, res, http.StatusTooManyRequests, "rate_limited")
	if k != 10 {
		t.Fatalf("block after %d guesses, want 10", k)
	}
	ds := h.riskDecisions(attacker.ip)
	if !hasDecision(ds, "delay", "password_guessing") || !hasDecision(ds, "block", "password_guessing") || hasDecision(ds, "block", "password_spraying") {
		t.Fatalf("decisions %v", ds)
	}
	// The correct password from the blocked source also gets 429.
	expectStatus(t, attacker.submit(flowID, "password", map[string]any{"password": "the correct password"}), http.StatusTooManyRequests, "rate_limited")

	owner := h.browser()
	owner.ip = "198.51.100.21"
	_, res = signInPassword(t, owner, "known@example.com", "the correct password")
	expectStatus(t, res, http.StatusOK, "")
	ds = h.riskDecisions(owner.ip)
	if !hasDecision(ds, "delay", "password_guessing") {
		t.Fatalf("owner decisions %v", ds)
	}
	for _, d := range ds {
		if d["action"] != "delay" {
			t.Fatalf("owner decision %v", d)
		}
	}
	got, err := h.s.Q().GetIdentity(context.Background(), h.ten.ID, ident.ID)
	if err != nil || got.LockedUntil != nil {
		t.Fatalf("identity lock %+v %v", got, err)
	}
	// The unlock of the Admin API removes the delays of the identifier.
	ctx := context.Background()
	if err := h.s.Tx(ctx, func(q *store.Q) error { return h.eng.d.Risk.Unlock(ctx, q, h.ten.ID, ident.ID) }); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := h.s.Pool().QueryRow(ctx, `SELECT count(*) FROM risk_signals WHERE tenant_id = $1 AND kind = 'password_failure'`,
		h.ten.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d password failures after the unlock: %v", n, err)
	}
}

// TestPasswordRehash makes sure that a hash with earlier parameters stays valid and
// that the sign-in replaces it with a hash with the present parameters.
func TestPasswordRehash(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(false)
	ident := h.createIdentity("old@example.com")
	salt := []byte("0123456789abcdef")
	key := argon2.IDKey([]byte("an old password hash"), salt, 1, 8192, 1, 32)
	enc := base64.RawStdEncoding
	old := "$argon2id$v=19$m=8192,t=1,p=1$" + enc.EncodeToString(salt) + "$" + enc.EncodeToString(key)
	h.addPasswordHash(ident.ID, old)
	b := h.browser()
	_, res := signInPassword(t, b, "old@example.com", "an old password hash")
	expectStatus(t, res, http.StatusOK, "")
	_, hashes := h.passwordCreds(ident.ID)
	if len(hashes) != 1 || hashes[0] == old || !strings.HasPrefix(hashes[0], "$argon2id$v=19$m=19456,t=2,p=1$") || password.NeedsRehash(hashes[0]) {
		t.Fatalf("hash after the sign-in %v", hashes)
	}
	_, res = signInPassword(t, h.browser(), "old@example.com", "an old password hash")
	expectStatus(t, res, http.StatusOK, "")

	// A hash that is not valid fails as an incorrect password.
	bad := h.createIdentity("bad@example.com")
	h.addPasswordHash(bad.ID, "$argon2id$v=19$m=999999999,t=2,p=1$"+enc.EncodeToString(salt)+"$"+enc.EncodeToString(key))
	_, res = signInPassword(t, h.browser(), "bad@example.com", "an old password hash")
	expectStatus(t, res, http.StatusBadRequest, "")
}

// TestPasswordReset makes sure that the recovery flow shows the password_create step
// when the sign_in flow has the password method.
func TestPasswordReset(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(true)
	ident := h.createWithPassword("ada@example.com", "the old password value")
	b := h.browser()
	flowID, _ := startRecovery(t, b, nil)
	expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "ada@example.com", "method": "email_code"}), http.StatusOK, "")
	res := b.submit(flowID, "code", map[string]any{"code": h.newestEmail().Code})
	expectStatus(t, res, http.StatusOK, "")
	name, nodes := stepOf(t, res)
	if name != stepPasswordCreate || buttonKey(nodes, "action", "skip") != "button.skip" || buttonKey(nodes, "action", "cancel") != "" ||
		nodeByName(nodes, "input", "identifier")["value"] != "ada@example.com" {
		t.Fatalf("password_create: %s", res.raw)
	}
	res = b.submit(flowID, "password_create", map[string]any{"password": "my address ada@example.com"})
	if _, nodes := stepOf(t, res); nodeMessageKey(nodes, "input", "password") != "error.password_identifier" {
		t.Fatalf("identifier: %s", res.raw)
	}
	res = b.submit(flowID, "password_create", map[string]any{"password": "the new password value"})
	expectStatus(t, res, http.StatusOK, "")
	if name, nodes := stepOf(t, res); name != stepPasskeyEnroll || nodeByName(nodes, "text", "passkey_offer")["text"].(map[string]any)["key"] != "info.recovery_passkey_offer" {
		t.Fatalf("after the new password: %s", res.raw)
	}
	if keys := stepMessageKeys(t, res); !slices.Equal(keys, []string{"success.password_saved"}) {
		t.Fatalf("messages %v", keys)
	}
	creds, _ := h.passwordCreds(ident.ID)
	if len(creds) != 1 {
		t.Fatalf("%d password credentials", len(creds))
	}
	_, res = signInPassword(t, h.browser(), "ada@example.com", "the old password value")
	expectStatus(t, res, http.StatusBadRequest, "")
	_, res = signInPassword(t, h.browser(), "ada@example.com", "the new password value")
	expectStatus(t, res, http.StatusOK, "")

	// The skip action keeps the password.
	b2 := h.browser()
	flowID, _ = startRecovery(t, b2, nil)
	expectStatus(t, b2.submit(flowID, "identifier", map[string]any{"identifier": "ada@example.com", "method": "email_code"}), http.StatusOK, "")
	expectStatus(t, b2.submit(flowID, "code", map[string]any{"code": h.newestEmail().Code}), http.StatusOK, "")
	res = b2.submit(flowID, "password_create", map[string]any{"action": "skip"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepPasskeyEnroll {
		t.Fatalf("after skip: %s", res.raw)
	}
	if keys := stepMessageKeys(t, res); len(keys) != 0 {
		t.Fatalf("messages %v", keys)
	}
	if after, _ := h.passwordCreds(ident.ID); len(after) != 1 || after[0].ID != creds[0].ID {
		t.Fatalf("password after skip: %v", after)
	}
}

// TestSettingsPassword sets, changes and removes a password in the settings flow. The
// recent sign-in rule applies.
func TestSettingsPassword(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(true)
	ident := h.createIdentity("ada@example.com")
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	flowID, res := startSettings(t, b)
	_, nodes := stepOf(t, res)
	if buttonKey(nodes, "action", "set_password") != "button.password_set" || buttonKey(nodes, "action", "change_password") != "" {
		t.Fatalf("settings: %s", res.raw)
	}
	res = b.submit(flowID, "settings", map[string]any{"action": "set_password"})
	expectStatus(t, res, http.StatusOK, "")
	name, nodes := stepOf(t, res)
	if name != stepPasswordCreate || buttonKey(nodes, "action", "cancel") != "button.cancel" || buttonKey(nodes, "action", "skip") != "" {
		t.Fatalf("password_create: %s", res.raw)
	}
	res = b.submit(flowID, "password_create", map[string]any{"action": "cancel"})
	if name, _ := stepOf(t, res); name != stepSettings {
		t.Fatalf("cancel: %s", res.raw)
	}
	expectStatus(t, b.submit(flowID, "settings", map[string]any{"action": "set_password"}), http.StatusOK, "")
	res = b.submit(flowID, "password_create", map[string]any{"password": "the first password"})
	expectStatus(t, res, http.StatusOK, "")
	name, nodes = stepOf(t, res)
	if name != stepSettings || !slices.Equal(stepMessageKeys(t, res), []string{"success.password_saved"}) ||
		buttonKey(nodes, "action", "change_password") != "button.password_change" {
		t.Fatalf("after set_password: %s", res.raw)
	}
	creds, _ := h.passwordCreds(ident.ID)
	if len(creds) != 1 {
		t.Fatalf("%d password credentials", len(creds))
	}
	text := nodeByName(nodes, "text", "credential."+creds[0].ID)
	if text == nil || text["group"] != "password" || text["text"].(map[string]any)["context"].(map[string]any)["name"] != "Password" {
		t.Fatalf("credential node: %s", res.raw)
	}

	// A stale session goes to step_up before the change.
	makeStale(t, h, b)
	res = b.submit(flowID, "settings", map[string]any{"action": "change_password"})
	if name, _ := stepOf(t, res); name != stepStepUp {
		t.Fatalf("stale session: %s", res.raw)
	}
	expectStatus(t, b.submit(flowID, "step_up", map[string]any{"method": "email_code"}), http.StatusOK, "")
	res = b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	if name, _ := stepOf(t, res); name != stepPasswordCreate {
		t.Fatalf("after the step-up: %s", res.raw)
	}
	expectStatus(t, b.submit(flowID, "password_create", map[string]any{"password": "the second password"}), http.StatusOK, "")
	after, _ := h.passwordCreds(ident.ID)
	if len(after) != 1 || after[0].ID == creds[0].ID {
		t.Fatalf("password after the change: %v", after)
	}
	_, res = signInPassword(t, h.browser(), "ada@example.com", "the first password")
	expectStatus(t, res, http.StatusBadRequest, "")
	_, res = signInPassword(t, h.browser(), "ada@example.com", "the second password")
	expectStatus(t, res, http.StatusOK, "")

	// Without the email code in the sign_in flow, the password is the last sign-in
	// method: the removal fails.
	h.enablePasswords(true, methodPasskey, methodPassword)
	res = b.submit(flowID, "settings", map[string]any{"remove_credential": after[0].ID})
	expectStatus(t, res, http.StatusBadRequest, "")
	if !slices.Equal(stepMessageKeys(t, res), []string{"error.last_method"}) {
		t.Fatalf("last method: %s", res.raw)
	}
	h.enablePasswords(true)
	res = b.submit(flowID, "settings", map[string]any{"remove_credential": after[0].ID})
	expectStatus(t, res, http.StatusOK, "")
	if creds, _ := h.passwordCreds(ident.ID); len(creds) != 0 {
		t.Fatalf("%d password credentials after the removal", len(creds))
	}
	if _, nodes := stepOf(t, res); buttonKey(nodes, "action", "set_password") != "button.password_set" {
		t.Fatalf("after the removal: %s", res.raw)
	}
}

// TestPasswordSecondFactor makes sure that after a password, an identity with a second
// factor must use that factor: the second_factor step does not offer the email code.
func TestPasswordSecondFactor(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(true)
	h.createWithPassword("ada@example.com", "the correct password")
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	secret := enrollTOTP(t, h, b)

	b2 := h.browser()
	flowID, res := signInPassword(t, b2, "ada@example.com", "the correct password")
	expectStatus(t, res, http.StatusOK, "")
	name, nodes := stepOf(t, res)
	if name != stepSecondFactor || nodeByName(nodes, "input", "totp_code") == nil || buttonKey(nodes, "method", "email_code") != "" {
		t.Fatalf("second_factor after a password: %s", res.raw)
	}
	expectStatus(t, b2.submit(flowID, "second_factor", map[string]any{"method": "email_code"}), http.StatusBadRequest, "validation_failed")
	res = b2.submit(flowID, "second_factor", map[string]any{"method": "totp", "totp_code": totpCode(t, secret, time.Now().Add(totpPeriod*time.Second))})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" {
		t.Fatalf("totp: %s", res.raw)
	}
	if amr, acr := amrSet(t, b2); !amr["pwd"] || !amr["otp"] || !amr["mfa"] || acr != session.AAL2 {
		t.Fatalf("amr %v acr %s", amr, acr)
	}
}

// TestSettingsPasswordStaleAtSubmit makes sure that the password_create step of the
// settings flow examines the recent sign-in again at the submit.
func TestSettingsPasswordStaleAtSubmit(t *testing.T) {
	h := newHarness(t)
	h.enablePasswords(true)
	ident := h.createIdentity("ada@example.com")
	b := h.browser()
	signInEmail(t, h, b, "ada@example.com")
	flowID, _ := startSettings(t, b)
	expectStatus(t, b.submit(flowID, "settings", map[string]any{"action": "set_password"}), http.StatusOK, "")
	makeStale(t, h, b)
	res := b.submit(flowID, "password_create", map[string]any{"password": "the first password"})
	expectStatus(t, res, http.StatusOK, "")
	if name, _ := stepOf(t, res); name != stepStepUp {
		t.Fatalf("stale session at the submit: %s", res.raw)
	}
	if creds, _ := h.passwordCreds(ident.ID); len(creds) != 0 {
		t.Fatal("the password is saved without a recent sign-in")
	}
	expectStatus(t, b.submit(flowID, "step_up", map[string]any{"method": "email_code"}), http.StatusOK, "")
	res = b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	if name, _ := stepOf(t, res); name != stepPasswordCreate {
		t.Fatalf("after the step-up: %s", res.raw)
	}
	expectStatus(t, b.submit(flowID, "password_create", map[string]any{"password": "the first password"}), http.StatusOK, "")
	if creds, _ := h.passwordCreds(ident.ID); len(creds) != 1 {
		t.Fatalf("%d password credentials", len(creds))
	}
}
