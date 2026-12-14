package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/tenant"
)

// passkey is a minimal software passkey authenticator: ES256 credentials with the
// attestation format "none", and assertions with user verification. It is a copy
// of the authenticator of the flow tests, because test code of a different package
// is not available here.
type passkey struct {
	key        *ecdsa.PrivateKey
	credID     []byte
	userHandle []byte
	count      uint32
}

var b64 = base64.RawURLEncoding

func cborBytes(b []byte) []byte {
	switch {
	case len(b) < 24:
		return append([]byte{0x40 | byte(len(b))}, b...)
	case len(b) < 256:
		return append([]byte{0x58, byte(len(b))}, b...)
	default:
		return append([]byte{0x59, byte(len(b) >> 8), byte(len(b))}, b...)
	}
}

func cborText(s string) []byte { return append([]byte{0x60 | byte(len(s))}, s...) }

func (p *passkey) authData(flags byte, attested bool) []byte {
	h := sha256.Sum256([]byte("localhost"))
	out := append([]byte{}, h[:]...)
	out = append(out, flags)
	out = binary.BigEndian.AppendUint32(out, p.count)
	if attested {
		x := p.key.X.FillBytes(make([]byte, 32))
		y := p.key.Y.FillBytes(make([]byte, 32))
		out = append(out, make([]byte, 16)...)
		out = binary.BigEndian.AppendUint16(out, uint16(len(p.credID)))
		out = append(out, p.credID...)
		out = append(out, 0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21)
		out = append(out, cborBytes(x)...)
		out = append(out, 0x22)
		out = append(out, cborBytes(y)...)
	}
	return out
}

func clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": tenant.DevIssuer, "crossOrigin": false})
	return b
}

// create answers creation options with a new credential.
func (p *passkey) create(t *testing.T, opts map[string]any) map[string]any {
	t.Helper()
	var err error
	if p.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	p.credID = make([]byte, 16)
	_, _ = rand.Read(p.credID)
	if p.userHandle, err = b64.DecodeString(opts["user"].(map[string]any)["id"].(string)); err != nil {
		t.Fatal(err)
	}
	att := []byte{0xa3}
	att = append(att, cborText("fmt")...)
	att = append(att, cborText("none")...)
	att = append(att, cborText("attStmt")...)
	att = append(att, 0xa0)
	att = append(att, cborText("authData")...)
	att = append(att, cborBytes(p.authData(0x45, true))...)
	return map[string]any{
		"id": b64.EncodeToString(p.credID), "rawId": b64.EncodeToString(p.credID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(clientData("webauthn.create", opts["challenge"].(string))),
			"attestationObject": b64.EncodeToString(att),
			"transports":        []string{"internal"},
		},
		"clientExtensionResults": map[string]any{},
	}
}

// get answers request options with an assertion with user verification.
func (p *passkey) get(t *testing.T, opts map[string]any) map[string]any {
	t.Helper()
	p.count++
	ad := p.authData(0x05, false)
	cd := clientData("webauthn.get", opts["challenge"].(string))
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, p.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"id": b64.EncodeToString(p.credID), "rawId": b64.EncodeToString(p.credID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(cd),
			"authenticatorData": b64.EncodeToString(ad),
			"signature":         b64.EncodeToString(sig),
			"userHandle":        b64.EncodeToString(p.userHandle),
		},
		"clientExtensionResults": map[string]any{},
	}
}

// uiFlow is a flow that the authorize endpoint started, as the UI sees it.
type uiFlow struct {
	e    *e2e
	path string // The UI path: /sign-in or /step-up.
	id   string
	csrf string
}

// authorizeQuery returns the parameters of an authorization request of the sample
// client, with the extra parameters.
func authorizeQuery(challenge string, extra url.Values) url.Values {
	q := url.Values{
		"client_id": {tenant.DevClientID}, "redirect_uri": {tenant.DevSampleRedirct}, "response_type": {"code"},
		"scope": {"openid email"}, "state": {"st-up"}, "nonce": {"n-up"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}
	for k, v := range extra {
		q[k] = v
	}
	return q
}

// startUI sends an authorization request that starts a flow, and reads the flow.
func (e *e2e) startUI(q url.Values) (*uiFlow, map[string]any) {
	e.t.Helper()
	resp, body := e.do("GET", e.pub.URL+"/oauth2/authorize?"+q.Encode(), nil, nil)
	loc := resp.Header.Get("Location")
	m := regexp.MustCompile(`^` + regexp.QuoteMeta(tenant.DevUIURL) + `(/[a-z-]+)\?flow=(flw_[0-9A-Za-z]+)$`).FindStringSubmatch(loc)
	if resp.StatusCode != http.StatusFound || m == nil {
		e.t.Fatalf("authorize: status %d location %q: %s", resp.StatusCode, loc, body)
	}
	f := &uiFlow{e: e, path: m[1], id: m[2]}
	var out map[string]any
	if st := e.jsonDo("GET", e.pub.URL+"/v1/flows/"+f.id, nil, nil, &out); st != http.StatusOK {
		e.t.Fatalf("get flow: status %d: %v", st, out)
	}
	f.csrf, _ = out["csrf_token"].(string)
	return f, out
}

// submit sends the values of a step.
func (f *uiFlow) submit(step string, values map[string]any) (int, map[string]any) {
	f.e.t.Helper()
	var out map[string]any
	st := f.e.jsonDo("POST", f.e.pub.URL+"/v1/flows/"+f.id+"/submit", map[string]any{"step": step, "values": values},
		map[string]string{"X-OathID-CSRF": f.csrf}, &out)
	return st, out
}

// stepOf returns the name and the nodes of the step of a flow response.
func stepOf(t *testing.T, flow map[string]any) (string, []map[string]any) {
	t.Helper()
	s, ok := flow["step"].(map[string]any)
	if !ok {
		t.Fatalf("the flow has no step: %v", flow)
	}
	var nodes []map[string]any
	for _, n := range s["nodes"].([]any) {
		nodes = append(nodes, n.(map[string]any))
	}
	return s["name"].(string), nodes
}

// node returns the node with the type, the name and, if value is not empty, the
// value.
func node(nodes []map[string]any, typ, name, value string) map[string]any {
	for _, n := range nodes {
		if n["type"] == typ && n["name"] == name && (value == "" || n["value"] == value) {
			return n
		}
	}
	return nil
}

// redirectOf returns the redirect_to value of a flow with the result "redirect".
func redirectOf(t *testing.T, flow map[string]any) string {
	t.Helper()
	res, _ := flow["result"].(map[string]any)
	to, _ := res["redirect_to"].(string)
	if res == nil || res["type"] != "redirect" || to == "" {
		t.Fatalf("the flow has no redirect result: %v", flow)
	}
	return to
}

// callback follows the result of a flow to the authorize endpoint and returns the
// query of the redirect to the client.
func (e *e2e) callback(redirectTo string) url.Values {
	e.t.Helper()
	resp, body := e.do("GET", e.local(redirectTo), nil, nil)
	cb, err := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || err != nil || !strings.HasPrefix(cb.String(), tenant.DevSampleRedirct+"?") {
		e.t.Fatalf("authorize with the session: status %d location %q: %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	return cb.Query()
}

// exchange gets the tokens of an authorization code.
func (e *e2e) exchange(code, verifier string) map[string]any {
	e.t.Helper()
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {tenant.DevSampleRedirct},
		"client_id": {tenant.DevClientID}, "code_verifier": {verifier},
	}
	resp, body := e.do("POST", e.pub.URL+"/oauth2/token", strings.NewReader(form.Encode()),
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	var tok map[string]any
	_ = json.Unmarshal(body, &tok)
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("token: status %d: %s", resp.StatusCode, body)
	}
	return tok
}

// signUpWithEmail signs up a new person through the authorize endpoint with an
// email code. If pk is not nil, the person adds it as a passkey. The session has
// the email code only.
func (e *e2e) signUpWithEmail(email string, pk *passkey) {
	e.t.Helper()
	_, challenge := pkce()
	f, _ := e.startUI(authorizeQuery(challenge, nil))
	if st, out := f.submit("identifier", map[string]any{"identifier": email, "method": "email_code"}); st != http.StatusOK {
		e.t.Fatalf("identifier: %d %v", st, out)
	}
	st, out := f.submit("code", map[string]any{"code": e.latestCode()})
	if st != http.StatusOK {
		e.t.Fatalf("code: %d %v", st, out)
	}
	name, nodes := stepOf(e.t, out)
	if name != "passkey_enroll" {
		e.t.Fatalf("after the code: %v", out)
	}
	values := map[string]any{"action": "skip"}
	if pk != nil {
		values = map[string]any{"passkey": pk.create(e.t, node(nodes, "passkey", "passkey", "")["options"].(map[string]any))}
	}
	if st, out = f.submit("passkey_enroll", values); st != http.StatusOK || out["state"] != "completed" {
		e.t.Fatalf("passkey_enroll: %d %v", st, out)
	}
}

// browser returns a copy of e with an empty cookie jar: a different browser. It
// reports to t.
func (e *e2e) browser(t *testing.T) *e2e {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := *e.client
	c.Jar = jar
	b := e.with(t)
	b.client = &c
	return b
}

// challengeParam returns a parameter of a WWW-Authenticate header.
func challengeParam(header, name string) string {
	m := regexp.MustCompile(name + `="([^"]*)"`).FindStringSubmatch(header)
	if m == nil {
		return ""
	}
	return m[1]
}

// TestStepUpEndToEnd: a session at AAL1 (email code) gets a request for AAL2 from an
// API (RFC 9470). The app sends the person to the authorize endpoint with the
// acr_values of the challenge. The person completes a passkey step in a step_up
// flow, and the new tokens have AAL2 and the two methods.
func TestStepUpEndToEnd(t *testing.T) {
	e := newE2E(t)
	pk := &passkey{}
	e.signUpWithEmail("ada@example.com", pk)
	verifier, challenge := pkce()
	cb := e.callback(e.pub.URL + "/oauth2/authorize?" + authorizeQuery(challenge, nil).Encode())
	tok := e.exchange(cb.Get("code"), verifier)
	at := jwtPart(t, tok["access_token"].(string), 1)
	if at["acr"] != session.AAL1 || jsonText(at["amr"]) != `["otp"]` {
		t.Fatalf("access token before the step-up: %v", at)
	}

	// The API needs AAL2: 401 with insufficient_user_authentication and acr_values.
	api := newSampleAPI(tenant.DevIssuer, tenant.DevIssuer, e.pub.URL+"/oauth2/jwks", http.DefaultClient)
	api.acr = session.AAL2
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	call := func(token string) (int, string) {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/orders", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("WWW-Authenticate")
	}
	st, hdr := call(tok["access_token"].(string))
	if st != http.StatusUnauthorized || challengeParam(hdr, "error") != "insufficient_user_authentication" ||
		challengeParam(hdr, "acr_values") != session.AAL2 {
		t.Fatalf("API with the AAL1 token: %d %q", st, hdr)
	}

	// The app sends the person to the authorize endpoint with the acr_values of the
	// challenge. The session does not satisfy them: a step_up flow.
	before := time.Now().Add(-time.Second)
	verifier, challenge = pkce()
	f, out := e.startUI(authorizeQuery(challenge, url.Values{"acr_values": {challengeParam(hdr, "acr_values")}}))
	name, nodes := stepOf(t, out)
	if f.path != "/step-up" || out["type"] != "step_up" || name != "step_up" || node(nodes, "text", "step_up_intro", "") == nil ||
		node(nodes, "button", "action", "cancel") == nil || node(nodes, "passkey", "passkey", "") == nil {
		t.Fatalf("step_up flow at %s: %v", f.path, out)
	}
	opts := node(nodes, "passkey", "passkey", "")["options"].(map[string]any)
	if allow, _ := opts["allowCredentials"].([]any); len(allow) != 1 {
		t.Fatalf("passkey options: %v", opts)
	}
	st, out = f.submit("step_up", map[string]any{"passkey": pk.get(t, opts)})
	if st != http.StatusOK || out["state"] != "completed" {
		t.Fatalf("passkey: %d %v", st, out)
	}
	cb = e.callback(redirectOf(t, out))
	if cb.Get("state") != "st-up" || cb.Get("iss") != tenant.DevIssuer {
		t.Fatalf("callback: %v", cb)
	}
	tok = e.exchange(cb.Get("code"), verifier)
	idt := jwtPart(t, tok["id_token"].(string), 1)
	at = jwtPart(t, tok["access_token"].(string), 1)
	for name, claims := range map[string]map[string]any{"ID token": idt, "access token": at} {
		var amr []string
		for _, v := range claims["amr"].([]any) {
			amr = append(amr, v.(string))
		}
		if claims["acr"] != session.AAL2 || !slices.Contains(amr, "otp") || !slices.Contains(amr, "hwk") ||
			!slices.Contains(amr, "mfa") {
			t.Errorf("%s after the step-up: acr %v amr %v", name, claims["acr"], amr)
		}
		if authTime, _ := claims["auth_time"].(float64); time.Unix(int64(authTime), 0).Before(before) {
			t.Errorf("%s after the step-up: auth_time %v is not the time of the step-up", name, claims["auth_time"])
		}
	}
	if st, hdr := call(tok["access_token"].(string)); st != http.StatusOK {
		t.Fatalf("API with the AAL2 token: %d %q", st, hdr)
	}
}

// TestStepUpUnmetRequirements: a request for an acr value that the person cannot get
// returns the OAuth error unmet_authentication_requirements to the client. The step
// gives the next action: the cancel button with the text step_up_unavailable. A
// cancel when the person has methods returns access_denied.
func TestStepUpUnmetRequirements(t *testing.T) {
	e := newE2E(t)
	aal2 := url.Values{"acr_values": {session.AAL2}}
	expectError := func(t *testing.T, flow map[string]any, code string) {
		t.Helper()
		to, err := url.Parse(redirectOf(t, flow))
		if err != nil || !strings.HasPrefix(to.String(), tenant.DevSampleRedirct+"?") || to.Query().Get("error") != code ||
			to.Query().Get("state") != "st-up" || to.Query().Get("iss") != tenant.DevIssuer || to.Query().Has("code") {
			t.Fatalf("redirect_to %q, want the error %s", to, code)
		}
		if flow["state"] != "failed" {
			t.Fatalf("flow state %v, want failed", flow["state"])
		}
	}
	expectUnavailable := func(t *testing.T, f *uiFlow, flow map[string]any, step string) {
		t.Helper()
		name, nodes := stepOf(t, flow)
		text := node(nodes, "text", "step_up_unavailable", "")
		if name != step || len(nodes) != 2 || text == nil || node(nodes, "button", "action", "cancel") == nil ||
			text["text"].(map[string]any)["key"] != "error.acr_unavailable" {
			t.Fatalf("%s: %v", step, flow)
		}
		st, out := f.submit(step, map[string]any{"action": "cancel"})
		if st != http.StatusOK {
			t.Fatalf("cancel: %d %v", st, out)
		}
		expectError(t, out, "unmet_authentication_requirements")
		// The flow keeps its end state.
		var got map[string]any
		if f.e.jsonDo("GET", e.pub.URL+"/v1/flows/"+f.id, nil, nil, &got); got["state"] != "failed" || got["result"] == nil {
			t.Fatalf("flow after the cancel: %v", got)
		}
	}

	// A session with the email code only, and no other method: no step can give AAL2.
	e.signUpWithEmail("bob@example.com", nil)
	_, challenge := pkce()
	f, out := e.startUI(authorizeQuery(challenge, aal2))
	if f.path != "/step-up" {
		t.Fatalf("path %s", f.path)
	}
	expectUnavailable(t, f, out, "step_up")
	// With AAL1 as the second preference, the session satisfies the request.
	cb := e.callback(e.pub.URL + "/oauth2/authorize?" +
		authorizeQuery(challenge, url.Values{"acr_values": {session.AAL2 + " " + session.AAL1}}).Encode())
	if cb.Get("code") == "" || cb.Get("state") != "st-up" {
		t.Fatalf("aal2, then aal1: %v", cb)
	}

	// Without a session, the sign_in flow adds second_factor after the email code.
	// It has the same text and button.
	f, _ = e.browser(t).startUI(authorizeQuery(challenge, aal2))
	if f.path != "/sign-in" {
		t.Fatalf("path %s", f.path)
	}
	if st, out := f.submit("identifier", map[string]any{"identifier": "bob@example.com", "method": "email_code"}); st != http.StatusOK {
		t.Fatalf("identifier: %d %v", st, out)
	}
	st, out := f.submit("code", map[string]any{"code": e.latestCode()})
	if st != http.StatusOK {
		t.Fatalf("code: %d %v", st, out)
	}
	expectUnavailable(t, f, out, "second_factor")

	// A person with methods who cancels: access_denied.
	pk := &passkey{}
	cy := e.browser(t)
	cy.signUpWithEmail("cy@example.com", pk)
	f, out = cy.startUI(authorizeQuery(challenge, aal2))
	name, nodes := stepOf(t, out)
	if name != "step_up" || node(nodes, "passkey", "passkey", "") == nil {
		t.Fatalf("step_up with a passkey: %v", out)
	}
	// A person who can get AAL2 gets the step_up flow for "aal2 aal1" too.
	if g, _ := cy.startUI(authorizeQuery(challenge, url.Values{"acr_values": {session.AAL2 + " " + session.AAL1}})); g.path != "/step-up" {
		t.Fatalf("aal2, then aal1 with a passkey: path %s", g.path)
	}
	st, out = f.submit("step_up", map[string]any{"action": "cancel"})
	if st != http.StatusOK {
		t.Fatalf("cancel: %d %v", st, out)
	}
	expectError(t, out, "access_denied")
}
