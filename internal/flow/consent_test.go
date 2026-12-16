package flow

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
)

// setSessionCookie sets the session cookie with the token in the browser.
func (b *browser) setSessionCookie(token string) {
	u, _ := url.Parse(b.h.srv.URL)
	b.c.Jar.SetCookies(u, []*http.Cookie{{Name: session.CookieBase, Value: token, Path: "/"}})
}

// bindFlowCookie copies the flow cookie of a start response into the browser.
func (b *browser) bindFlowCookie(rec *httptest.ResponseRecorder) {
	b.h.t.Helper()
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == flowCookieBase {
			u, _ := url.Parse(b.h.srv.URL)
			b.c.Jar.SetCookies(u, []*http.Cookie{{Name: ck.Name, Value: ck.Value, Path: "/"}})
			return
		}
	}
	b.h.t.Fatal("no flow cookie")
}

// startConsent starts a consent flow for the session s of the client cli_third, with
// the scopes. It returns the browser with the cookie token of the session and the
// flow ID.
func (h *harness) startConsent(s *store.Session, token string, scopes ...string) (*browser, string) {
	h.t.Helper()
	c, err := h.s.Q().GetClient(context.Background(), h.ten.ID, "cli_third")
	if err != nil {
		h.t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/oauth2/authorize?client_id=cli_third", nil)
	flowID, err := h.eng.StartConsentFlow(rec, req, h.ten, c, s, "http://localhost:8000/oauth2/authorize?client_id=cli_third",
		ConsentRequest{ClientName: c.Name, PolicyVersion: c.ConsentPolicyVersion, Scopes: scopes,
			RedirectURI: "http://localhost:4000/callback", State: "s1"})
	if err != nil {
		h.t.Fatal(err)
	}
	b := h.browser()
	b.bindFlowCookie(rec)
	b.setSessionCookie(token)
	got := b.do("GET", "/v1/flows/"+flowID, nil, nil)
	expectStatus(h.t, got, http.StatusOK, "")
	b.csrf = got.body["csrf_token"].(string)
	return b, flowID
}

// TestConsentStepNodes makes sure that the consent step has the nodes of the flow
// contract. The nodes are the text consent_request, one text node for each requested
// scope and the buttons accept and deny. A scope of the tenant has the key
// scope.custom.
func TestConsentStepNodes(t *testing.T) {
	h := newHarness(t)
	ident := h.createIdentity("nodes@example.com")
	s, tok := h.newSession(ident.ID, "test", "192.0.2.1")
	// The step shows only the scopes that the client has. Thus the client gets the
	// requested scopes.
	ctx := context.Background()
	c, err := h.s.Q().GetClient(ctx, h.ten.ID, "cli_third")
	if err != nil {
		t.Fatal(err)
	}
	c.Scopes = []string{"openid", "profile", "phone", "orders:read"}
	if err := h.s.Q().UpdateClient(ctx, c, c.Version); err != nil {
		t.Fatal(err)
	}
	b, flowID := h.startConsent(s, tok, "openid", "profile", "phone", "orders:read")
	name, nodes := stepOf(t, b.do("GET", "/v1/flows/"+flowID, nil, nil))
	if name != "consent" || len(nodes) != 7 {
		t.Fatalf("step %s nodes %v", name, nodes)
	}
	want := []struct{ name, key, text string }{
		{"consent_request", "info.consent_request", "{client_name} wants access to your account."},
		{"scope.openid", "scope.openid", "Your account ID"},
		{"scope.profile", "scope.profile", "Your name and profile"},
		{"scope.phone", "scope.phone", "Your phone number"},
		{"scope.orders:read", "scope.custom", "Access to {scope}"},
	}
	for i, w := range want {
		n := nodes[i].(map[string]any)
		msg, _ := n["text"].(map[string]any)
		if n["type"] != "text" || n["name"] != w.name || msg["key"] != w.key || msg["text"] != w.text || msg["type"] != "info" {
			t.Errorf("node %d: %v, want %+v", i, n, w)
		}
	}
	if ctx := nodes[0].(map[string]any)["text"].(map[string]any)["context"].(map[string]any); ctx["client_name"] != "Third" ||
		ctx["client_id"] != "cli_third" {
		t.Errorf("consent_request context %v", ctx)
	}
	if ctx := nodes[4].(map[string]any)["text"].(map[string]any)["context"].(map[string]any); ctx["scope"] != "orders:read" {
		t.Errorf("scope.custom context %v", ctx)
	}
	for i, v := range []string{"accept", "deny"} {
		n := nodes[5+i].(map[string]any)
		if n["type"] != "button" || n["name"] != "action" || n["value"] != v {
			t.Errorf("button %d: %v", i, n)
		}
	}
}

// TestConsentNeedsActiveSession makes sure that accept stores no consent if the
// session of the flow ended. Then the flow has the state failed.
func TestConsentNeedsActiveSession(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	ident := h.createIdentity("ended@example.com")
	s, tok := h.newSession(ident.ID, "test", "192.0.2.1")
	b, flowID := h.startConsent(s, tok, "openid")
	if err := h.s.Tx(ctx, func(q *store.Q) error {
		return session.New(h.s).Revoke(ctx, q, h.ten.ID, s, session.CauseSignOut, nil)
	}); err != nil {
		t.Fatal(err)
	}
	res := b.submit(flowID, "consent", map[string]any{"action": "accept"})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "failed" || res.body["result"] != nil {
		t.Fatalf("flow %v", res.body)
	}
	if _, err := h.s.Q().GetConsent(ctx, h.ten.ID, ident.ID, "cli_third"); err != store.ErrNotFound {
		t.Fatalf("consent after accept without a session: %v", err)
	}
}

// TestConsentForceAsksAgain makes sure that prompt=consent (Force) shows the consent
// step also if a consent covers the scopes. A sign_in flow of the authorize endpoint
// without Force completes.
func TestConsentForceAsksAgain(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	ident := h.createIdentity("force@example.com")
	if err := h.s.Q().GrantConsent(ctx, &store.Consent{TenantID: h.ten.ID, IdentityID: ident.ID, ClientID: "cli_third",
		Purpose: store.ConsentPurposeClientAccess, PolicyVersion: "1", Scopes: []string{"openid"}}); err != nil {
		t.Fatal(err)
	}
	c, err := h.s.Q().GetClient(ctx, h.ten.ID, "cli_third")
	if err != nil {
		t.Fatal(err)
	}
	for _, force := range []bool{false, true} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/oauth2/authorize?client_id=cli_third", nil)
		flowID, err := h.eng.StartAuthorizeFlow(rec, req, h.ten, c, "http://localhost:8000/oauth2/authorize?client_id=cli_third",
			&ConsentRequest{ClientName: c.Name, Scopes: []string{"openid"}, RedirectURI: "http://localhost:4000/callback", Force: force})
		if err != nil {
			t.Fatal(err)
		}
		b := h.browser()
		b.bindFlowCookie(rec)
		got := b.do("GET", "/v1/flows/"+flowID, nil, nil)
		b.csrf = got.body["csrf_token"].(string)
		expectStatus(t, b.submit(flowID, "identifier", map[string]any{"identifier": "force@example.com", "method": "email_code"}), http.StatusOK, "")
		res := b.submit(flowID, "code", map[string]any{"code": h.lastCode()})
		expectStatus(t, res, http.StatusOK, "")
		if force {
			if name, _ := stepOf(t, res); name != "consent" {
				t.Fatalf("force: step %s", name)
			}
		} else if res.body["state"] != "completed" {
			t.Fatalf("without force: flow %v", res.body)
		}
	}
}

// TestConsentNeedsSessionOfFlow makes sure that accept stores no consent if the
// browser has a different session: a different person signed in in the same
// browser after the start of the flow.
func TestConsentNeedsSessionOfFlow(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	ada := h.createIdentity("ada@example.com")
	grace := h.createIdentity("grace@example.com")
	s, tok := h.newSession(ada.ID, "test", "192.0.2.1")
	b, flowID := h.startConsent(s, tok, "openid")
	_, other := h.newSession(grace.ID, "test", "192.0.2.1")
	b.setSessionCookie(other)
	res := b.submit(flowID, "consent", map[string]any{"action": "accept"})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "failed" {
		t.Fatalf("flow %v", res.body)
	}
	for _, idn := range []string{ada.ID, grace.ID} {
		if _, err := h.s.Q().GetConsent(ctx, h.ten.ID, idn, "cli_third"); err != store.ErrNotFound {
			t.Fatalf("consent of %s: %v", idn, err)
		}
	}
}

// TestConsentRecordsShownVersion makes sure that the consent records the policy
// version at the start of the flow: the version that the person saw. A change of the
// version during the flow does not go into the consent.
func TestConsentRecordsShownVersion(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	ident := h.createIdentity("version@example.com")
	s, tok := h.newSession(ident.ID, "test", "192.0.2.1")
	b, flowID := h.startConsent(s, tok, "openid")
	c, err := h.s.Q().GetClient(ctx, h.ten.ID, "cli_third")
	if err != nil {
		t.Fatal(err)
	}
	c.ConsentPolicyVersion = "2"
	if err := h.s.Q().UpdateClient(ctx, c, 0); err != nil {
		t.Fatal(err)
	}
	res := b.submit(flowID, "consent", map[string]any{"action": "accept"})
	expectStatus(t, res, http.StatusOK, "")
	if res.body["state"] != "completed" {
		t.Fatalf("flow %v", res.body)
	}
	cs, err := h.s.Q().GetConsent(ctx, h.ten.ID, ident.ID, "cli_third")
	if err != nil || cs.PolicyVersion != "1" {
		t.Fatalf("consent %+v %v", cs, err)
	}
	if covered, err := h.s.Q().ConsentCovers(ctx, h.ten.ID, ident.ID, c, []string{"openid"}); err != nil || covered {
		t.Fatalf("the consent of version 1 covers version 2: %v %v", covered, err)
	}
}

// TestConsentDenyChecks makes sure that deny sends no error to the client if the
// browser has a different session, or if the redirect URI is no longer a redirect URI
// of the client. Then the flow fails. Else the result is the redirect with
// access_denied.
func TestConsentDenyChecks(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	ada := h.createIdentity("ada@example.com")
	grace := h.createIdentity("grace@example.com")
	deny := func(b *browser, flowID string) map[string]any {
		t.Helper()
		res := b.submit(flowID, "consent", map[string]any{"action": "deny"})
		expectStatus(t, res, http.StatusOK, "")
		return res.body
	}

	s, tok := h.newSession(ada.ID, "test", "192.0.2.1")
	b, flowID := h.startConsent(s, tok, "openid")
	_, other := h.newSession(grace.ID, "test", "192.0.2.1")
	b.setSessionCookie(other)
	if f := deny(b, flowID); f["state"] != "failed" || f["result"] != nil {
		t.Fatalf("deny with a different session: %v", f)
	}

	b, flowID = h.startConsent(s, tok, "openid")
	f := deny(b, flowID)
	res, _ := f["result"].(map[string]any)
	to, _ := res["redirect_to"].(string)
	u, err := url.Parse(to)
	if f["state"] != "completed" || err != nil || u.Query().Get("error") != "access_denied" || u.Query().Get("state") != "s1" ||
		u.Query().Get("iss") != h.ten.Issuer || !strings.HasPrefix(to, "http://localhost:4000/callback?") {
		t.Fatalf("deny: %v", f)
	}

	b, flowID = h.startConsent(s, tok, "openid")
	c, err := h.s.Q().GetClient(ctx, h.ten.ID, "cli_third")
	if err != nil {
		t.Fatal(err)
	}
	c.RedirectURIs = []string{"http://localhost:4000/other"}
	if err := h.s.Q().UpdateClient(ctx, c, 0); err != nil {
		t.Fatal(err)
	}
	if f := deny(b, flowID); f["state"] != "failed" || f["result"] != nil {
		t.Fatalf("deny with a removed redirect URI: %v", f)
	}
}
