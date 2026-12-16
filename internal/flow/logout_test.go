package flow

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/device"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/session"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

const (
	logoutClientID = "cli_shop"
	logoutURI      = "http://localhost:3001/signed-out"
)

// logoutClient makes a client with a post-logout redirect URI.
func (h *harness) logoutClient() *store.Client {
	h.t.Helper()
	c := &store.Client{TenantID: h.ten.ID, ID: logoutClientID, Name: "Shop",
		RedirectURIs: []string{"http://localhost:3001/callback"}, PostLogoutRedirectURIs: []string{logoutURI},
		GrantTypes: []string{"authorization_code"}, Scopes: []string{"openid"},
		TokenEndpointAuthMethod: "none", IDTokenAlg: "RS256"}
	if err := h.s.Q().CreateClient(context.Background(), c); err != nil {
		h.t.Fatal(err)
	}
	return c
}

// setSession puts the session cookie in the cookie jar of b.
func (b *browser) setSession(tok string) {
	u, _ := url.Parse(b.h.srv.URL)
	b.c.Jar.SetCookies(u, []*http.Cookie{{Name: tenant.CookieName(b.h.ten, session.CookieBase), Value: tok, Path: "/"}})
}

// startLogout starts a logout flow with the cookies of b, as the end session endpoint
// does. It keeps the flow cookie in b, reads the flow and keeps its CSRF token.
func (b *browser) startLogout(c *store.Client, req LogoutRequest, hdr map[string]string) (string, result) {
	b.h.t.Helper()
	u, _ := url.Parse(b.h.srv.URL)
	r := httptest.NewRequest(http.MethodGet, b.h.srv.URL+"/oauth2/end_session", nil)
	for _, ck := range b.c.Jar.Cookies(u) {
		r.AddCookie(ck)
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	flowID, err := b.h.eng.StartLogoutFlow(rec, r, b.h.ten, c, req)
	if err != nil {
		b.h.t.Fatal(err)
	}
	var set []*http.Cookie
	for _, ck := range rec.Result().Cookies() {
		set = append(set, &http.Cookie{Name: ck.Name, Value: ck.Value, Path: "/"})
	}
	b.c.Jar.SetCookies(u, set)
	res := b.do(http.MethodGet, "/v1/flows/"+flowID, nil, nil)
	expectStatus(b.h.t, res, http.StatusOK, "")
	b.csrf, _ = res.body["csrf_token"].(string)
	return flowID, res
}

// setsDeviceCookie tells if the response sets or removes the device cookie.
func setsDeviceCookie(h *harness, res result) bool {
	for _, ck := range (&http.Response{Header: res.header}).Cookies() {
		if ck.Name == tenant.CookieName(h.ten, device.CookieBase) {
			return true
		}
	}
	return false
}

// clearsSession tells if the response removes the session cookie.
func clearsSession(h *harness, res result) bool {
	for _, ck := range (&http.Response{Header: res.header}).Cookies() {
		if ck.Name == tenant.CookieName(h.ten, session.CookieBase) && ck.MaxAge < 0 {
			return true
		}
	}
	return false
}

// resultOf returns the result of a flow response.
func resultOf(t *testing.T, res result) map[string]any {
	t.Helper()
	r, ok := res.body["result"].(map[string]any)
	if !ok {
		t.Fatalf("no result: %s", res.raw)
	}
	return r
}

// TestLogoutFlowSignsOut runs the logout flow with a session. It examines the nodes
// of the contract. A submit without the CSRF token or without the flow cookie gets an
// error. Then the sign-out gives the registered post-logout redirect URI.
func TestLogoutFlowSignsOut(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	c := h.logoutClient()
	ident := h.createIdentity("lo@example.com")
	s, tok := h.newSession(ident.ID, "", "")
	rt := &store.RefreshToken{TenantID: h.ten.ID, ID: id.New(id.Refresh), TokenHash: id.Hash(id.Secret(32)), SessionID: &s.ID,
		IdentityID: ident.ID, ClientID: c.ID, Scopes: []string{"openid"}, AuthTime: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	if err := h.s.Q().CreateRefreshToken(ctx, rt); err != nil {
		t.Fatal(err)
	}
	b := h.browser()
	b.setSession(tok)
	// A known device: the sign-out keeps its cookie.
	u, _ := url.Parse(h.srv.URL)
	b.c.Jar.SetCookies(u, []*http.Cookie{{Name: tenant.CookieName(h.ten, device.CookieBase), Value: "dev_x.secret", Path: "/"}})
	flowID, res := b.startLogout(c, LogoutRequest{PostLogoutRedirectURI: logoutURI, State: "st 1"}, nil)
	if res.body["type"] != "logout" || res.body["mode"] != "browser" || res.body["client_id"] != logoutClientID ||
		res.body["state"] != "active" || b.csrf == "" {
		t.Fatalf("flow: %s", res.raw)
	}
	name, nodes := stepOf(t, res)
	if name != "logout" || len(nodes) != 4 {
		t.Fatalf("step %s nodes %v", name, nodes)
	}
	for i, want := range []struct{ typ, name, value, key, text string }{
		{"text", "logout_request", "", "info.logout_request", "Do you want to sign out?"},
		{"text", "logout_client", "", "info.logout_client", "{client_name} asks to sign you out."},
		{"button", "action", "logout", "button.logout", "Sign out"},
		{"button", "action", "cancel", "button.cancel", "Cancel"},
	} {
		n := nodes[i].(map[string]any)
		var txt map[string]any
		if want.typ == "text" {
			txt, _ = n["text"].(map[string]any)
		} else {
			txt, _ = n["label"].(map[string]any)
		}
		if n["type"] != want.typ || n["name"] != want.name || (want.value != "" && n["value"] != want.value) ||
			txt["key"] != want.key || txt["text"] != want.text {
			t.Fatalf("node %d: %v", i, n)
		}
	}
	clientText := nodes[1].(map[string]any)["text"].(map[string]any)
	if ctxv, _ := clientText["context"].(map[string]any); ctxv["client_name"] != "Shop" {
		t.Fatalf("logout_client context: %v", clientText)
	}
	if !h.sessionActive(s.ID) {
		t.Fatal("the start of the flow ended the session")
	}

	// A submit without the CSRF token of the flow gets an error, and the session stays.
	res = b.do(http.MethodPost, "/v1/flows/"+flowID+"/submit", map[string]any{"step": "logout", "values": map[string]any{"action": "logout"}}, nil)
	expectStatus(t, res, http.StatusForbidden, "csrf_invalid")
	// A different browser with the session cookie and the CSRF token, but without the
	// flow cookie, gets an error.
	other := h.browser()
	other.setSession(tok)
	other.csrf = b.csrf
	expectStatus(t, other.submit(flowID, "logout", map[string]any{"action": "logout"}), http.StatusForbidden, "forbidden")
	if !h.sessionActive(s.ID) {
		t.Fatal("a refused submit ended the session")
	}

	res = b.submit(flowID, "logout", map[string]any{"action": "logout"})
	expectStatus(t, res, http.StatusOK, "")
	got := resultOf(t, res)
	if res.body["state"] != "completed" || res.body["step"] != nil || got["type"] != "signed_out" ||
		got["redirect_to"] != logoutURI+"?state=st+1" {
		t.Fatalf("result: %s", res.raw)
	}
	if !clearsSession(h, res) {
		t.Fatalf("the response does not remove the session cookie: %v", res.header.Values("Set-Cookie"))
	}
	if setsDeviceCookie(h, res) {
		t.Fatalf("the sign-out changed the device cookie: %v", res.header.Values("Set-Cookie"))
	}
	gs, err := h.s.Q().GetSession(ctx, h.ten.ID, s.ID)
	if err != nil || gs.RevokedAt == nil || gs.RevokeCause == nil || *gs.RevokeCause != session.CauseSignOut {
		t.Fatalf("session %+v %v", gs, err)
	}
	if grt, err := h.s.Q().GetRefreshToken(ctx, h.ten.ID, rt.ID); err != nil || grt.RevokedAt == nil {
		t.Fatalf("refresh token %+v %v", grt, err)
	}
	evs, _, err := h.s.Q().ListAuditEvents(ctx, h.ten.ID, store.AuditFilter{Action: "session.revoked"}, store.Page{Limit: 10})
	if err != nil || len(evs) != 1 || evs[0].ActorType != "identity" || evs[0].ActorID == nil || *evs[0].ActorID != ident.ID ||
		evs[0].TargetID == nil || *evs[0].TargetID != s.ID {
		t.Fatalf("audit events %+v %v", evs, err)
	}

	// The flow is completed: a second submit gets an error.
	expectStatus(t, b.submit(flowID, "logout", map[string]any{"action": "logout"}), http.StatusConflict, "flow_not_active")
}

// TestLogoutFlowCancel: after cancel, the result is a redirect to null, and the
// session stays.
func TestLogoutFlowCancel(t *testing.T) {
	h := newHarness(t)
	c := h.logoutClient()
	ident := h.createIdentity("stay@example.com")
	s, tok := h.newSession(ident.ID, "", "")
	b := h.browser()
	b.setSession(tok)
	flowID, _ := b.startLogout(c, LogoutRequest{PostLogoutRedirectURI: logoutURI, State: "st"}, nil)
	expectStatus(t, b.submit(flowID, "logout", map[string]any{"action": "maybe"}), http.StatusBadRequest, "validation_failed")
	res := b.submit(flowID, "logout", map[string]any{"action": "cancel"})
	expectStatus(t, res, http.StatusOK, "")
	got := resultOf(t, res)
	if res.body["state"] != "completed" || got["type"] != "redirect" || got["redirect_to"] != nil {
		t.Fatalf("result: %s", res.raw)
	}
	if v, found := got["redirect_to"]; !found || v != nil {
		t.Fatalf("redirect_to must be null: %s", res.raw)
	}
	if clearsSession(h, res) {
		t.Fatal("cancel removed the session cookie")
	}
	if !h.sessionActive(s.ID) {
		t.Fatal("cancel ended the session")
	}
}

// TestLogoutFlowWithoutSessionOrClient: without a client, the step has no
// logout_client node. Without a session, logout gives signed_out.
func TestLogoutFlowWithoutSessionOrClient(t *testing.T) {
	h := newHarness(t)
	b := h.browser()
	flowID, res := b.startLogout(nil, LogoutRequest{PostLogoutRedirectURI: logoutURI, State: "st"}, nil)
	if _, found := res.body["client_id"]; found {
		t.Fatalf("a flow without a client has client_id: %s", res.raw)
	}
	name, nodes := stepOf(t, res)
	if name != "logout" || len(nodes) != 3 || nodeByName(nodes, "text", "logout_client") != nil ||
		nodeByName(nodes, "text", "logout_request") == nil {
		t.Fatalf("step %s nodes %v", name, nodes)
	}
	res = b.submit(flowID, "logout", map[string]any{"action": "logout"})
	expectStatus(t, res, http.StatusOK, "")
	got := resultOf(t, res)
	if got["type"] != "signed_out" || got["redirect_to"] != nil {
		t.Fatalf("result: %s", res.raw)
	}
	if !clearsSession(h, res) {
		t.Fatal("the response does not remove the session cookie")
	}
}

// TestLogoutFlowDropsUnregisteredURI: a post-logout redirect URI that the client did
// not register is not in the result.
func TestLogoutFlowDropsUnregisteredURI(t *testing.T) {
	h := newHarness(t)
	c := h.logoutClient()
	b := h.browser()
	flowID, _ := b.startLogout(c, LogoutRequest{PostLogoutRedirectURI: "https://evil.example/", State: "st"}, nil)
	res := b.submit(flowID, "logout", map[string]any{"action": "logout"})
	expectStatus(t, res, http.StatusOK, "")
	if got := resultOf(t, res); got["type"] != "signed_out" || got["redirect_to"] != nil {
		t.Fatalf("result: %s", res.raw)
	}
}

// TestLogoutFlowLocale: ui_locales of the end session request selects the locale of
// the flow, before the Accept-Language header.
func TestLogoutFlowLocale(t *testing.T) {
	h := newHarness(t)
	for _, tc := range []struct{ uiLocales, want string }{{"fr", "fr"}, {"", "de"}} {
		_, res := h.browser().startLogout(nil, LogoutRequest{UILocales: tc.uiLocales}, map[string]string{"Accept-Language": "de"})
		if res.body["locale"] != tc.want {
			t.Fatalf("ui_locales %q: locale %v", tc.uiLocales, res.body["locale"])
		}
	}
}

// TestLogoutFlowNotBlocked: a risk block of the address stops a sign-in submit, but
// not the confirmation of a sign-out.
func TestLogoutFlowNotBlocked(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	pol, err := h.s.Q().GetRiskPolicy(ctx, h.ten.ID)
	if err != nil {
		t.Fatal(err)
	}
	pol.Policy.IPVelocity = store.VelocityRule{WindowSeconds: 300, DelayThreshold: 0, BlockThreshold: 1}
	if err := h.s.Q().PutRiskPolicy(ctx, pol, pol.Version); err != nil {
		t.Fatal(err)
	}
	b := h.browser()
	res := b.start(map[string]any{"type": "sign_in", "client_id": "cli_app"})
	signIn := res.body["id"].(string)
	b.submit(signIn, "identifier", map[string]any{"identifier": "bad", "method": "email_code"})
	expectStatus(t, b.submit(signIn, "identifier", map[string]any{"identifier": "x@example.com", "method": "email_code"}),
		http.StatusTooManyRequests, "rate_limited")

	ident := h.createIdentity("blocked@example.com")
	s, tok := h.newSession(ident.ID, "", "")
	b.setSession(tok)
	flowID, _ := b.startLogout(nil, LogoutRequest{}, nil)
	res = b.submit(flowID, "logout", map[string]any{"action": "logout"})
	expectStatus(t, res, http.StatusOK, "")
	if got := resultOf(t, res); got["type"] != "signed_out" || h.sessionActive(s.ID) {
		t.Fatalf("result: %s", res.raw)
	}
}

// TestStartRefusesLogoutFlow: only the end session endpoint starts a logout flow.
func TestStartRefusesLogoutFlow(t *testing.T) {
	h := newHarness(t)
	res := h.browser().start(map[string]any{"type": "logout", "client_id": "cli_app"})
	expectStatus(t, res, http.StatusBadRequest, "validation_failed")
	errs, _ := res.body["errors"].([]any)
	if len(errs) != 1 || errs[0].(map[string]any)["pointer"] != "/type" ||
		errs[0].(map[string]any)["detail"] != "use recovery, registration, settings, sign_in, step_up or verification" {
		t.Fatalf("errors: %s", res.raw)
	}
}

// TestLogoutFlowRemovedRedirectURI: the client loses the post-logout redirect URI
// after the start of the flow. The sign-out completes without the redirect URI.
func TestLogoutFlowRemovedRedirectURI(t *testing.T) {
	h := newHarness(t)
	c := h.logoutClient()
	ident := h.createIdentity("removed@example.com")
	_, tok := h.newSession(ident.ID, "", "")
	b := h.browser()
	b.setSession(tok)
	flowID, _ := b.startLogout(c, LogoutRequest{PostLogoutRedirectURI: logoutURI, State: "st"}, nil)
	c.PostLogoutRedirectURIs = []string{"http://localhost:3001/other"}
	if err := h.s.Q().UpdateClient(context.Background(), c, 0); err != nil {
		t.Fatal(err)
	}
	res := b.submit(flowID, "logout", map[string]any{"action": "logout"})
	expectStatus(t, res, http.StatusOK, "")
	got := resultOf(t, res)
	if v, found := got["redirect_to"]; got["type"] != "signed_out" || !found || v != nil {
		t.Fatalf("result: %s", res.raw)
	}
	if !clearsSession(h, res) {
		t.Fatal("the sign-out did not remove the session cookie")
	}
}
