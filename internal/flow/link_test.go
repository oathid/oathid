package flow

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/i18n"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/store"
)

// enableLinks sets the methods of the sign_in and registration flows of the tenant.
func (h *harness) enableLinks(registration bool, methods ...string) {
	h.t.Helper()
	ctx := context.Background()
	if len(methods) == 0 {
		methods = []string{methodPasskey, methodEmailCode, methodMagicLink}
	}
	for _, typ := range []string{typeSignIn, typeRegistration} {
		def, err := h.s.Q().GetFlowDefinition(ctx, h.ten.ID, typ)
		if err != nil {
			h.t.Fatal(err)
		}
		def.Definition.Methods = methods
		def.Definition.RegistrationEnabled = registration
		if err := h.s.Q().PutFlowDefinition(ctx, def, def.Version); err != nil {
			h.t.Fatal(err)
		}
	}
}

// linkEmail is the last email of the outbox.
type linkEmail struct {
	To   string `json:"to"`
	Kind string `json:"kind"`
	Code string `json:"code"`
	Text string `json:"text"`
}

func (h *harness) lastLinkEmail() linkEmail {
	h.t.Helper()
	es, err := h.s.Q().ListOutbox(context.Background(), h.ten.ID, store.OutboxEmail, 1)
	if err != nil || len(es) == 0 {
		h.t.Fatalf("no email in the outbox: %v", err)
	}
	var m linkEmail
	if err := json.Unmarshal(es[0].Payload, &m); err != nil {
		h.t.Fatal(err)
	}
	return m
}

var linkInText = regexp.MustCompile(`http://localhost:8000/v1/links/(\S+)`)

// lastLink returns the token of the link of the last email, and its code.
func (h *harness) lastLink() (token, code string) {
	h.t.Helper()
	m := h.lastLinkEmail()
	got := linkInText.FindStringSubmatch(m.Text)
	if m.Kind != i18n.KindMagicLink || got == nil || len(m.Code) != 6 || !strings.Contains(m.Text, m.Code) {
		h.t.Fatalf("email %+v", m)
	}
	return got[1], m.Code
}

// editFlow changes the stored flow.
func (h *harness) editFlow(flowID string, fn func(f *store.Flow, d *flowData)) {
	h.t.Helper()
	ctx := context.Background()
	err := h.s.Tx(ctx, func(q *store.Q) error {
		f, err := q.GetFlowForUpdate(ctx, h.ten.ID, flowID)
		if err != nil {
			return err
		}
		d, err := decodeData(f)
		if err != nil {
			return err
		}
		fn(f, d)
		if f.Data, err = json.Marshal(d); err != nil {
			return err
		}
		return q.UpdateFlow(ctx, f)
	})
	if err != nil {
		h.t.Fatal(err)
	}
}

// readFlow returns the stored flow and its data.
func (h *harness) readFlow(flowID string) (*store.Flow, *flowData) {
	h.t.Helper()
	f, err := h.s.Q().GetFlow(context.Background(), h.ten.ID, flowID)
	if err != nil {
		h.t.Fatal(err)
	}
	d, err := decodeData(f)
	if err != nil {
		h.t.Fatal(err)
	}
	return f, d
}

// preview and confirm send POST /v1/links from the browser.
func (b *browser) preview(token string) result {
	b.h.t.Helper()
	return b.do("POST", "/v1/links", map[string]any{"token": token}, nil)
}

func (b *browser) confirm(token string) result {
	b.h.t.Helper()
	return b.do("POST", "/v1/links", map[string]any{"token": token, "confirm": true}, nil)
}

// startLink starts a sign_in flow and submits the identifier with the method
// magic_link. It returns the flow ID and the response of the submit.
func startLink(t *testing.T, b *browser, email string) (string, result) {
	t.Helper()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app", "return_to": "http://localhost:3001/home"})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	res = b.submit(flowID, "identifier", map[string]any{"identifier": email, "method": "magic_link"})
	expectStatus(t, res, http.StatusOK, "")
	return flowID, res
}

// expectGone makes sure that the response is 410 flow_expired. If known is true,
// the problem has client_id and return_to of the flow, else it has neither.
func expectGone(t *testing.T, res result, known bool) {
	t.Helper()
	expectStatus(t, res, http.StatusGone, "flow_expired")
	_, hasClient := res.body["client_id"]
	_, hasReturn := res.body["return_to"]
	switch {
	case known && (res.body["client_id"] != "cli_app" || res.body["return_to"] != "http://localhost:3001/home"):
		t.Fatalf("the problem has no flow members: %s", res.raw)
	case !known && (hasClient || hasReturn):
		t.Fatalf("the problem has flow members: %s", res.raw)
	}
}

// TestMagicLinkSteps: the method is off by default. With the method, the identifier
// step has the button magic_link in the two modes, and the code step of a browser
// flow uses info.link_sent. The email has the link and the code.
func TestMagicLinkSteps(t *testing.T) {
	h := newHarness(t)
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	_, nodes := stepOf(t, res)
	for _, n := range nodes {
		if m := n.(map[string]any); m["value"] == "magic_link" {
			t.Fatalf("the default flow has the button magic_link: %s", res.raw)
		}
	}
	expectStatus(t, b.submit(res.body["id"].(string), "identifier", map[string]any{"identifier": "ada@example.com", "method": "magic_link"}),
		http.StatusBadRequest, "validation_failed")

	h.enableLinks(true)
	for _, typ := range []string{typeSignIn, typeRegistration} {
		for _, mode := range []string{modeBrowser, modeNative} {
			start := map[string]any{"type": typ, "client_id": "cli_app", "mode": mode}
			if mode == modeNative {
				start["code_challenge"] = strings.Repeat("a", 43)
			}
			res := h.browser().start(start)
			expectStatus(t, res, http.StatusCreated, "")
			_, nodes := stepOf(t, res)
			var found map[string]any
			for _, n := range nodes {
				if m := n.(map[string]any); m["type"] == "button" && m["value"] == "magic_link" {
					found = m
				}
			}
			if found == nil || found["label"].(map[string]any)["key"] != "button.magic_link" ||
				found["label"].(map[string]any)["text"] != "Email me a sign-in link" {
				t.Fatalf("%s %s: no button magic_link: %s", typ, mode, res.raw)
			}
		}
	}

	h.createIdentity("ada.lovelace@example.com")
	b = h.browser()
	flowID, res := startLink(t, b, "ada.lovelace@example.com")
	name, nodes := stepOf(t, res)
	text := nodeByName(nodes, "text", "code_sent")
	if name != "code" || text == nil {
		t.Fatalf("code step: %s", res.raw)
	}
	msg := text["text"].(map[string]any)
	if msg["key"] != "info.link_sent" || msg["text"] != "We sent a sign-in link and a code to {address}." ||
		msg["context"].(map[string]any)["address"] != identity.MaskEmail("ada.lovelace@example.com") {
		t.Fatalf("text node: %v", msg)
	}
	token, _ := h.lastLink()
	if !strings.HasPrefix(token, flowID+".") || len(token) != len(flowID)+1+43 {
		t.Fatalf("token form: %d characters", len(token))
	}
	// The flow keeps only the hash of the token.
	f, d := h.readFlow(flowID)
	if strings.Contains(string(f.Data), token) || strings.Contains(string(f.Data), strings.TrimPrefix(token, flowID+".")) ||
		len(d.LinkHashes) != 1 || string(d.LinkHashes[0]) != string(id.Hash(token)) {
		t.Fatal("the flow does not keep only the hash of the token")
	}
}

// TestMagicLinkOtherDevice is the primary path: the first browser requests the link,
// a second browser opens it. The GET does not use the token. The preview shows the
// masked address, and client_id and return_to of the flow. It does not use the token.
// The confirm gives the flow to the second browser, which gets the session. The first
// browser loses the flow. The link works one time only, and the code after the link
// fails.
func TestMagicLinkOtherDevice(t *testing.T) {
	h := newHarness(t)
	h.enableLinks(false)
	ident := h.createIdentity("ada.lovelace@example.com")
	first := h.browser()
	flowID, _ := startLink(t, first, "ada.lovelace@example.com")
	token, code := h.lastLink()

	second := h.browser()
	second.c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for _, method := range []string{"HEAD", "GET", "GET"} {
		// A mail scanner and the person open the link: the token stays valid.
		res := second.do(method, "/v1/links/"+token, nil, nil)
		if res.status != http.StatusSeeOther || res.header.Get("Location") != "http://localhost:8000/link#token="+token ||
			res.header.Get("Cache-Control") != "no-store" || res.header.Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("%s: %d %v", method, res.status, res.header)
		}
	}
	for i := 0; i < 2; i++ {
		res := second.preview(token)
		expectStatus(t, res, http.StatusOK, "")
		if res.body["address"] != "ad•••e@example.com" || res.body["flow_type"] != "sign_in" ||
			res.body["client_id"] != "cli_app" || res.body["return_to"] != "http://localhost:3001/home" || len(res.body) != 4 {
			t.Fatalf("preview: %s", res.raw)
		}
		if res.header.Get("Set-Cookie") != "" {
			t.Fatalf("the preview sets a cookie: %v", res.header)
		}
	}
	_, d := h.readFlow(flowID)
	if len(d.CodeHash) == 0 || len(d.Auth.Factors) != 0 {
		t.Fatal("the GET or the preview used the token")
	}

	res := second.confirm(token)
	expectStatus(t, res, http.StatusOK, "")
	if res.body["flow_id"] != flowID || res.body["flow_type"] != "sign_in" || len(res.body) != 2 {
		t.Fatalf("confirm: %s", res.raw)
	}
	cookies := strings.Join(res.header.Values("Set-Cookie"), "\n")
	if !strings.Contains(cookies, "oathid_flow=") || !strings.Contains(cookies, "oathid_session=") {
		t.Fatalf("confirm cookies: %s", cookies)
	}
	got := second.do("GET", "/v1/flows/"+flowID, nil, nil)
	expectStatus(t, got, http.StatusOK, "")
	result, _ := got.body["result"].(map[string]any)
	if got.body["state"] != "completed" || result["type"] != "session" || result["redirect_to"] != "http://localhost:3001/home" {
		t.Fatalf("flow after the link: %s", got.raw)
	}
	// The session of the second browser has the method magic_link.
	s, err := h.s.Q().GetSession(context.Background(), h.ten.ID, result["session_id"].(string))
	if err != nil || s.IdentityID != ident.ID || !slices.Equal(s.Methods, []string{"magic_link"}) || !slices.Equal(s.AMR, []string{"otp"}) {
		t.Fatalf("session %+v: %v", s, err)
	}
	if res := second.do("GET", "/v1/session", nil, nil); res.status != http.StatusOK {
		t.Fatalf("the second browser has no session: %s", res.raw)
	}

	// The first browser has no binding to the flow, and its code stops.
	expectStatus(t, first.do("GET", "/v1/flows/"+flowID, nil, nil), http.StatusForbidden, "forbidden")
	expectStatus(t, first.submit(flowID, "code", map[string]any{"code": code}), http.StatusForbidden, "forbidden")
	if res := first.do("GET", "/v1/session", nil, nil); res.status == http.StatusOK {
		t.Fatal("the first browser has a session")
	}

	// The link works one time only.
	expectGone(t, second.confirm(token), true)
	expectGone(t, second.preview(token), true)
	expectGone(t, h.browser().confirm(token), true)
}

// TestMagicLinkSameBrowser: the browser of the flow opens the link. The flow does not
// move: the CSRF token stays, and the code of the email then fails.
func TestMagicLinkSameBrowser(t *testing.T) {
	h := newHarness(t)
	h.enableLinks(false)
	h.createIdentity("ada@example.com")
	b := h.browser()
	flowID, _ := startLink(t, b, "ada@example.com")
	token, code := h.lastLink()
	if res := b.preview(token); res.body["address"] != "a•••@example.com" {
		t.Fatalf("preview of a short address: %s", res.raw)
	}
	csrf := b.csrf
	expectStatus(t, b.confirm(token), http.StatusOK, "")
	got := b.do("GET", "/v1/flows/"+flowID, nil, nil)
	if got.body["state"] != "completed" || got.body["csrf_token"] != csrf {
		t.Fatalf("flow: %s", got.raw)
	}
	expectStatus(t, b.submit(flowID, "code", map[string]any{"code": code}), http.StatusConflict, "flow_not_active")
}

// TestMagicLinkPreviewWithoutReturnTo: the preview of a flow without return_to has
// return_to = null, as the problem flow_expired (record 0032, item 77).
func TestMagicLinkPreviewWithoutReturnTo(t *testing.T) {
	h := newHarness(t)
	h.enableLinks(false)
	h.createIdentity("ada@example.com")
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusCreated, "")
	expectStatus(t, b.submit(res.body["id"].(string), "identifier", map[string]any{"identifier": "ada@example.com", "method": "magic_link"}),
		http.StatusOK, "")
	token, _ := h.lastLink()
	res = b.preview(token)
	returnTo, has := res.body["return_to"]
	if res.status != http.StatusOK || res.body["client_id"] != "cli_app" || !has || returnTo != nil || len(res.body) != 4 {
		t.Fatalf("preview: %s", res.raw)
	}
}

// TestMagicLinkAfterCode: the code of the email stops the link. A resend makes a new
// link, and the previous link stops.
func TestMagicLinkAfterCode(t *testing.T) {
	h := newHarness(t)
	h.enableLinks(false)
	h.createIdentity("ada@example.com")
	b := h.browser()
	flowID, _ := startLink(t, b, "ada@example.com")
	old, _ := h.lastLink()
	h.ageCode(flowID, resendInterval)
	expectStatus(t, b.submit(flowID, "code", map[string]any{"action": "resend"}), http.StatusOK, "")
	token, code := h.lastLink()
	if token == old {
		t.Fatal("the resend did not make a new link")
	}
	expectGone(t, b.preview(old), true)
	expectGone(t, b.confirm(old), true)
	expectStatus(t, b.preview(token), http.StatusOK, "")

	res := b.submit(flowID, "code", map[string]any{"code": code})
	if res.status != http.StatusOK || res.body["state"] != "completed" {
		t.Fatalf("code: %s", res.raw)
	}
	expectGone(t, b.preview(token), true)
	expectGone(t, b.confirm(token), true)
}

// TestMagicLinkExpired is the acceptance criterion "an expired link shows a next
// action": an expired link, and a link of an expired flow, give 410 flow_expired with
// client_id and return_to of the flow. An unknown token gives the same status and
// code, without the members.
func TestMagicLinkExpired(t *testing.T) {
	h := newHarness(t)
	h.enableLinks(false)
	h.createIdentity("ada@example.com")
	b := h.browser()
	flowID, _ := startLink(t, b, "ada@example.com")
	token, _ := h.lastLink()
	h.editFlow(flowID, func(_ *store.Flow, d *flowData) {
		past := time.Now().Add(-time.Second)
		d.CodeExpires = &past
	})
	expectGone(t, b.preview(token), true)
	expectGone(t, b.confirm(token), true)

	// A link of an expired flow. The confirm sets the state expired.
	flowID, _ = startLink(t, h.browser(), "ada@example.com")
	token, _ = h.lastLink()
	if _, err := h.s.Pool().Exec(context.Background(), `UPDATE flows SET expires_at = now() - interval '1 second' WHERE id = $1`, flowID); err != nil {
		t.Fatal(err)
	}
	expectGone(t, b.preview(token), true)
	expectGone(t, b.confirm(token), true)
	if f, _ := h.readFlow(flowID); f.State != stateExpired {
		t.Fatalf("state %s", f.State)
	}

	// Unknown tokens: a different random value, a flow that does not exist, a
	// malformed token.
	other := flowID + "." + id.Secret(32)
	for _, tok := range []string{other, "flw_00000000000000000000000000." + id.Secret(32), "not a token"} {
		expectGone(t, b.preview(tok), false)
		expectGone(t, b.confirm(tok), false)
	}
	expectStatus(t, b.do("POST", "/v1/links", map[string]any{"confirm": true}, nil), http.StatusBadRequest, "validation_failed")
}

// TestMagicLinkJSONOnly: POST /v1/links accepts only application/json, thus the
// CORS preflight protection applies. A form of a different site gets 415.
func TestMagicLinkJSONOnly(t *testing.T) {
	h := newHarness(t)
	h.enableLinks(false)
	h.createIdentity("ada@example.com")
	b := h.browser()
	flowID, _ := startLink(t, b, "ada@example.com")
	token, _ := h.lastLink()
	body := `{"token":"` + token + `","confirm":true}`
	for _, ct := range []string{"", "text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", "application/merge-patch+json"} {
		req, _ := http.NewRequest("POST", h.srv.URL+"/v1/links", strings.NewReader(body))
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		resp, err := b.c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnsupportedMediaType {
			t.Fatalf("%q: status %d", ct, resp.StatusCode)
		}
	}
	if _, d := h.readFlow(flowID); len(d.CodeHash) == 0 {
		t.Fatal("a request without JSON used the token")
	}
	expectStatus(t, b.do("POST", "/v1/links", map[string]any{"token": token, "confirm": true}, map[string]string{"Content-Type": "application/json; charset=utf-8"}),
		http.StatusOK, "")
}

// TestMagicLinkNative: a native flow shows the button, but the email has the code
// only and the code step uses info.code_sent.
func TestMagicLinkNative(t *testing.T) {
	h := newHarness(t)
	h.enableLinks(false)
	h.createIdentity("ada@example.com")
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app", "mode": "native", "code_challenge": strings.Repeat("a", 43)})
	expectStatus(t, res, http.StatusCreated, "")
	flowID := res.body["id"].(string)
	res = b.submit(flowID, "identifier", map[string]any{"identifier": "ada@example.com", "method": "magic_link"})
	expectStatus(t, res, http.StatusOK, "")
	_, nodes := stepOf(t, res)
	if key := nodeByName(nodes, "text", "code_sent")["text"].(map[string]any)["key"]; key != "info.code_sent" {
		t.Fatalf("text key %v", key)
	}
	m := h.lastLinkEmail()
	if m.Kind != i18n.KindCode || strings.Contains(m.Text, "/v1/links/") {
		t.Fatalf("native email: %+v", m)
	}
	if _, d := h.readFlow(flowID); d.LinkChosen || len(d.LinkHashes) != 0 {
		t.Fatal("the native flow has a link")
	}
	res = b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
	if res.status != http.StatusOK || res.body["state"] != "completed" {
		t.Fatalf("code: %s", res.raw)
	}
}

// TestMagicLinkSecondFactor: after the link, an identity with a second factor gets
// the step second_factor in the second browser. The step does not offer the email
// code: the link and the code prove the same email address.
func TestMagicLinkSecondFactor(t *testing.T) {
	h := newHarness(t)
	h.enableLinks(false)
	ident := h.createIdentity("ada@example.com")
	if err := h.s.Q().CreateCredential(context.Background(), &store.Credential{TenantID: h.ten.ID, ID: id.New(id.Credential),
		IdentityID: ident.ID, Type: store.CredentialTOTP, Data: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	flowID, _ := startLink(t, h.browser(), "ada@example.com")
	token, _ := h.lastLink()
	second := h.browser()
	res := second.confirm(token)
	expectStatus(t, res, http.StatusOK, "")
	if strings.Contains(strings.Join(res.header.Values("Set-Cookie"), "\n"), "oathid_session=") {
		t.Fatal("the confirm set a session before the second factor")
	}
	got := second.do("GET", "/v1/flows/"+flowID, nil, nil)
	name, nodes := stepOf(t, got)
	if name != "second_factor" || nodeByName(nodes, "input", "totp_code") == nil {
		t.Fatalf("step after the link: %s", got.raw)
	}
	for _, n := range nodes {
		if m := n.(map[string]any); m["value"] == "email_code" {
			t.Fatalf("the step offers the email code: %s", got.raw)
		}
	}
	if _, d := h.readFlow(flowID); d.Auth.multiFactor() || !d.Auth.didEmail() {
		t.Fatalf("factors %+v", d.Auth.Factors)
	}
}

// TestMagicLinkFactors: a sign-in link counts as an email code. With a password, it
// is one factor level. With TOTP, it is two factors.
func TestMagicLinkFactors(t *testing.T) {
	for _, c := range []struct {
		methods []string
		mfa     bool
	}{
		{[]string{methodMagicLink}, false},
		{[]string{methodMagicLink, methodPassword}, false},
		{[]string{methodPassword, methodMagicLink}, false},
		{[]string{methodMagicLink, methodEmailCode}, false},
		{[]string{methodMagicLink, methodTOTP}, true},
	} {
		var a authState
		for _, m := range c.methods {
			a.add(factor{Method: m, AMR: []string{"otp"}})
		}
		if a.multiFactor() != c.mfa || !a.didEmail() {
			t.Errorf("%v: multiFactor %v, didEmail %v", c.methods, a.multiFactor(), a.didEmail())
		}
	}
	m := &identityMethods{password: true}
	o := &op{f: &store.Flow{Type: typeSettings}, d: &flowData{Auth: authState{Factors: []factor{{Method: methodMagicLink}, {Method: methodPassword}}}}}
	m.totp = []*store.Credential{{Type: store.CredentialTOTP}}
	if settingsSatisfied(o, m) {
		t.Error("a link and a password satisfy the settings rule for an identity with TOTP")
	}
}

// TestMagicLinkRegistration: an unknown address registers through the link. The
// identity gets the verified address, and the session the method magic_link. The
// flow continues with the offer of a passkey in the second browser.
func TestMagicLinkRegistration(t *testing.T) {
	h := newHarness(t)
	h.enableLinks(true)
	flowID, _ := startLink(t, h.browser(), "new@example.com")
	token, _ := h.lastLink()
	second := h.browser()
	res := second.confirm(token)
	expectStatus(t, res, http.StatusOK, "")
	if !strings.Contains(strings.Join(res.header.Values("Set-Cookie"), "\n"), "oathid_session=") {
		t.Fatalf("no session cookie: %v", res.header)
	}
	got := second.do("GET", "/v1/flows/"+flowID, nil, nil)
	if name, _ := stepOf(t, got); name != "passkey_enroll" {
		t.Fatalf("flow: %s", got.raw)
	}
	second.csrf = got.body["csrf_token"].(string)
	if res := second.submit(flowID, "passkey_enroll", map[string]any{"action": "skip"}); res.body["state"] != "completed" {
		t.Fatalf("skip: %s", res.raw)
	}
	idf, err := h.s.Q().FindIdentifier(context.Background(), h.ten.ID, "email", "new@example.com")
	if err != nil || !idf.Verified {
		t.Fatalf("identifier %+v: %v", idf, err)
	}
	if _, d := h.readFlow(flowID); !d.Registered || !slices.Equal(d.Auth.methods(), []string{methodMagicLink}) {
		t.Fatalf("flow data: registered %v methods %v", d.Registered, d.Auth.methods())
	}
}

// TestMagicLinkRegistrationRefused: the hook before_registration refuses the
// registration after the link. The confirm moves the flow, the flow stays at the code
// step, and each read shows the message of the hook until the next submit. The code
// of the email stops.
func TestMagicLinkRegistrationRefused(t *testing.T) {
	h := newHarness(t)
	h.enableLinks(true)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"action":"deny","message":{"key":"error.domain_not_allowed","text":"Use your work email address."}}`))
	}))
	defer hook.Close()
	h.ten.Settings.Hooks.BeforeRegistration = &store.HookConfig{URL: hook.URL, TimeoutMS: 2000}
	flowID, _ := startLink(t, h.browser(), "deny@example.com")
	token, code := h.lastLink()
	second := h.browser()
	expectStatus(t, second.confirm(token), http.StatusOK, "")
	for i := 0; i < 2; i++ {
		got := second.do("GET", "/v1/flows/"+flowID, nil, nil)
		if name, _ := stepOf(t, got); name != "code" {
			t.Fatalf("step: %s", got.raw)
		}
		if key, _ := stepMessage(t, got); key != "error.domain_not_allowed" {
			t.Fatalf("message: %s", got.raw)
		}
	}
	csrf := second.do("GET", "/v1/flows/"+flowID, nil, nil).body["csrf_token"].(string)
	second.csrf = csrf
	res := second.submit(flowID, "code", map[string]any{"code": code})
	expectStatus(t, res, http.StatusBadRequest, "")
	_, nodes := stepOf(t, res)
	if nodeMessageKey(nodes, "input", "code") != "error.code_expired" {
		t.Fatalf("the code after the link: %s", res.raw)
	}
	got := second.do("GET", "/v1/flows/"+flowID, nil, nil)
	if msgs := got.body["step"].(map[string]any)["messages"].([]any); len(msgs) != 0 {
		t.Fatalf("the message stays after a submit: %s", got.raw)
	}
	if _, err := h.s.Q().FindIdentifier(context.Background(), h.ten.ID, "email", "deny@example.com"); err == nil {
		t.Fatal("the identity exists")
	}
}

// TestMagicLinkDisabledIdentity: the identity is disabled, or the address leaves the
// identity, after the email. The link gives 410 with the members of the flow, the
// flow fails, and the code stops.
func TestMagicLinkDisabledIdentity(t *testing.T) {
	h := newHarness(t)
	h.enableLinks(false)
	removeEmail := func(identityID string) {
		if _, err := h.s.Pool().Exec(context.Background(), `DELETE FROM identifiers WHERE identity_id = $1 AND type = 'email'`, identityID); err != nil {
			t.Fatal(err)
		}
	}
	for email, change := range map[string]func(string){"ada@example.com": h.disable, "bob@example.com": removeEmail} {
		ident := h.createIdentity(email)
		flowID, _ := startLink(t, h.browser(), email)
		token, _ := h.lastLink()
		change(ident.ID)
		expectGone(t, h.browser().confirm(token), true)
		if f, d := h.readFlow(flowID); f.State != stateFailed || len(d.CodeHash) != 0 || len(d.Auth.Factors) != 0 || d.LinkFeedback != nil {
			t.Fatalf("%s: flow after the link: state %s", email, f.State)
		}
	}
}

// TestMagicLinkDefaultMethod: without the value method, a flow without email_code
// and sms_code uses the method magic_link.
func TestMagicLinkDefaultMethod(t *testing.T) {
	h := newHarness(t)
	h.createIdentity("ada@example.com")
	for _, methods := range [][]string{{methodPasskey, methodMagicLink}, {methodPassword, methodMagicLink}} {
		h.enableLinks(false, methods...)
		b := h.browser()
		res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
		expectStatus(t, res, http.StatusCreated, "")
		res = b.submit(res.body["id"].(string), "identifier", map[string]any{"identifier": "ada@example.com"})
		expectStatus(t, res, http.StatusOK, "")
		if _, nodes := stepOf(t, res); nodeByName(nodes, "text", "code_sent")["text"].(map[string]any)["key"] != "info.link_sent" {
			t.Fatalf("%v: %s", methods, res.raw)
		}
		h.lastLink()
	}
}

// TestMagicLinkChoiceEmail: the email of a choice step has the code only, also in a
// flow that sent a link before. A tenant with the method magic_link and without
// email_code offers the email code in the choice steps: the method also sends codes.
func TestMagicLinkChoiceEmail(t *testing.T) {
	h := newHarness(t)
	h.enableLinks(false)
	h.createIdentity("ada@example.com")
	b := h.browser()
	flowID, _ := startLink(t, b, "ada@example.com")
	h.editFlow(flowID, func(f *store.Flow, d *flowData) {
		step := stepSecondFactor
		f.Step = &step
		d.Offer, d.CodeSentAt = []string{methodEmailCode}, nil
	})
	res := b.submit(flowID, "second_factor", map[string]any{"method": "email_code"})
	expectStatus(t, res, http.StatusOK, "")
	_, nodes := stepOf(t, res)
	if m := h.lastLinkEmail(); m.Kind != i18n.KindCode || strings.Contains(m.Text, "/v1/links/") ||
		nodeByName(nodes, "text", "code_sent")["text"].(map[string]any)["key"] != "info.code_sent" {
		t.Fatalf("email of the choice step: %+v", m)
	}

	for _, c := range []struct {
		methods []string
		email   bool
	}{
		{[]string{methodPasskey, methodMagicLink}, true},
		{[]string{methodPasskey, methodEmailCode}, true},
		{[]string{methodPasskey}, false},
	} {
		o := &op{f: &store.Flow{Type: typeSignIn}, d: &flowData{Def: store.FlowDefinitionDoc{Methods: c.methods}}}
		offer, _, err := o.offerFor(&identityMethods{email: true})
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(offer, methodEmailCode) != c.email {
			t.Errorf("%v: offer %v", c.methods, offer)
		}
	}
}

// TestMagicLinkUniform: with the sign-in form uniform, a known and an unknown address
// get the same response, one render of the template magic_link and one outbox entry.
// The unknown address gets a decoy entry, with no link.
func TestMagicLinkUniform(t *testing.T) {
	h := newHarness(t)
	h.useUniform()
	h.enableLinks(true)
	h.createIdentity("known@example.com")
	c := countOps(h)
	var kinds []string
	renderEmail = func(channel, kind, locale string, data any) (i18n.Message, error) {
		kinds = append(kinds, kind)
		c.mu.Lock()
		c.renders++
		c.mu.Unlock()
		return i18n.Render(channel, kind, locale, data)
	}
	var first string
	var firstOps [3]int
	for _, email := range []string{"known@example.com", "unknown@example.com"} {
		b := h.browser()
		res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
		flowID := res.body["id"].(string)
		var got string
		ops := c.delta(func() {
			got = uniformShape(t, b.submit(flowID, "identifier", map[string]any{"identifier": email, "method": "magic_link"}), email)
		})
		if first == "" {
			first, firstOps = got, ops
			continue
		}
		if got != first || ops != firstOps {
			t.Fatalf("%s: response or operations differ:\n%s %v\n%s %v", email, got, ops, first, firstOps)
		}
	}
	if firstOps != [3]int{1, 1, 0} || !slices.Equal(kinds, []string{i18n.KindMagicLink, i18n.KindMagicLink}) {
		t.Fatalf("operations %v, kinds %v", firstOps, kinds)
	}
	if n := h.emailCount(); n != 1 {
		t.Fatalf("%d emails, want 1", n)
	}
}

// TestMagicLinkRisk: the risk engine evaluates the confirm as a code submit. An
// unknown token counts as an incorrect code of the source, and a source with a block
// after incorrect codes gets 429 for a confirm.
func TestMagicLinkRisk(t *testing.T) {
	h := newHarness(t)
	h.enableLinks(false)
	h.withDefaultRisk()
	h.createIdentity("ada@example.com")
	owner := h.browser()
	owner.ip = "198.51.100.7"
	_, _ = startLink(t, owner, "ada@example.com")
	token, _ := h.lastLink()

	attacker := h.browser()
	attacker.ip = "203.0.113.9"
	pol, err := h.s.Q().GetRiskPolicy(context.Background(), h.ten.ID)
	if err != nil {
		t.Fatal(err)
	}
	var last result
	for i := 0; i <= pol.Policy.CodeGuessing.MaxFailures; i++ {
		last = attacker.confirm(strings.SplitN(token, ".", 2)[0] + "." + id.Secret(32))
		if last.status == http.StatusTooManyRequests {
			break
		}
		expectGone(t, last, false)
	}
	expectStatus(t, last, http.StatusTooManyRequests, "rate_limited")
	if !hasDecision(h.riskDecisions("203.0.113.9"), "block", "code_guessing") {
		t.Fatal("no block decision for the source")
	}
	// The blocked source cannot use the valid token. The owner can.
	expectStatus(t, attacker.confirm(token), http.StatusTooManyRequests, "rate_limited")
	expectStatus(t, owner.confirm(token), http.StatusOK, "")
}

// TestMagicLinkOpenWithoutToken: a malformed token gives the link page without a
// token. The GET reads nothing.
func TestMagicLinkOpenWithoutToken(t *testing.T) {
	h := newHarness(t)
	b := h.browser()
	b.c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res := b.do("GET", "/v1/links/"+url.PathEscape("<script>"), nil, nil)
	if res.status != http.StatusSeeOther || res.header.Get("Location") != "http://localhost:8000/link#token=" {
		t.Fatalf("GET: %d %v", res.status, res.header)
	}
}

// TestMagicLinkWithSMS: the method magic_link is an email method. With sms_code, the
// input accepts an email address and a phone number, and the type of the identifier
// selects the code method: a phone number gets an SMS code, also after the button
// magic_link. An email address with the button magic_link gets the sign-in link, also
// in a flow with email_code. In a flow without email_code, an email address with the
// value of the SMS button (a UI sends the first button for the Enter key) or without
// the value method gets the sign-in link.
func TestMagicLinkWithSMS(t *testing.T) {
	h := newHarness(t)
	linkOnly := []string{methodSMSCode, methodMagicLink}
	all := []string{methodEmailCode, methodSMSCode, methodMagicLink}
	h.enableSMS([]string{"GB"}, false, linkOnly...)
	h.createPhoneIdentity(map[string]any{"email": "ada@example.com", "mobile": phoneGB}, true)
	for _, c := range []struct {
		methods []string
		values  map[string]any
		link    bool
	}{
		{linkOnly, map[string]any{"identifier": "ada@example.com", "method": "magic_link"}, true},
		{linkOnly, map[string]any{"identifier": "ada@example.com", "method": "sms_code"}, true},
		{linkOnly, map[string]any{"identifier": "ada@example.com"}, true},
		{linkOnly, map[string]any{"identifier": phoneGB, "method": "magic_link"}, false},
		{all, map[string]any{"identifier": "ada@example.com", "method": "magic_link"}, true},
		{all, map[string]any{"identifier": phoneGB, "method": "magic_link"}, false},
	} {
		h.enableSMS([]string{"GB"}, false, c.methods...)
		b := h.browser()
		res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
		expectStatus(t, res, http.StatusCreated, "")
		_, nodes := stepOf(t, res)
		if in := nodeByName(nodes, "input", "identifier"); in["label"].(map[string]any)["key"] != "field.identifier_any" ||
			buttonWith(nodes, "method", "magic_link") == nil {
			t.Fatalf("%v: identifier step %s", c.methods, res.raw)
		}
		emails, sms := h.emailCount(), len(h.smsMessages())
		res = b.submit(res.body["id"].(string), "identifier", c.values)
		expectStatus(t, res, http.StatusOK, "")
		name, nodes := stepOf(t, res)
		key := nodeByName(nodes, "text", "code_sent")["text"].(map[string]any)["key"]
		switch {
		case name != stepCode:
			t.Fatalf("%v %v: step %s", c.methods, c.values, res.raw)
		case c.link && (key != "info.link_sent" || h.emailCount() != emails+1 || len(h.smsMessages()) != sms):
			t.Fatalf("%v %v: no sign-in link: %s", c.methods, c.values, res.raw)
		case !c.link && (key != "info.code_sent" || h.emailCount() != emails || len(h.smsMessages()) != sms+1):
			t.Fatalf("%v %v: no SMS code: %s", c.methods, c.values, res.raw)
		}
		if c.link {
			h.lastLink()
		} else {
			h.lastSMSCode(phoneGB)
		}
	}
}
