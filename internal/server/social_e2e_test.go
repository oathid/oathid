package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/config"
	"github.com/oathid/oathid/internal/connectors/socialtest"
	"github.com/oathid/oathid/internal/outbound"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
	"github.com/oathid/oathid/internal/upstream"
)

// socialE2E is the e2e harness with a test OpenID Connect provider.
type socialE2E struct {
	*e2e
	p   *socialtest.Provider
	key map[string]string
	// provider is the browser at the provider: it trusts the test certificate and
	// does not follow redirects.
	provider *http.Client
}

func newSocialE2E(t *testing.T, trustProvider bool) *socialE2E {
	t.Helper()
	// The provider and the hook servers listen on the loopback address.
	e := newE2EConfig(t, config.Config{Role: config.RoleAll, SeedDev: true, OutboundAllowedNetworks: "127.0.0.1/32"})
	p := socialtest.New(t)
	if trustProvider {
		e.app.Flows.SetUpstreamClient(upstream.NewClient(upstream.Config{Policy: outbound.New(socialtest.Loopback), RootCAs: p.Pool}))
	}
	return &socialE2E{e2e: e, p: p, key: map[string]string{"Authorization": "Bearer " + devKey},
		provider: &http.Client{
			Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: p.Pool}},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}}
}

// connection makes a connection through the Admin API and returns the response.
func (s *socialE2E) connection(body map[string]any) map[string]any {
	s.t.Helper()
	var out map[string]any
	if st := s.jsonDo("POST", s.adm.URL+"/admin/v1/tenants/"+s.tn.ID+"/connections", body, s.key, &out); st != http.StatusCreated {
		s.t.Fatalf("create connection: status %d: %v", st, out)
	}
	return out
}

// oidcConnection makes a generic OpenID Connect connection to the test provider.
func (s *socialE2E) oidcConnection() string {
	s.t.Helper()
	c := s.connection(map[string]any{
		"type": "oidc", "name": "Test IdP", "enabled": true, "client_id": socialtest.ClientID,
		"client_secret": socialtest.ClientSecret, "issuer": s.p.URL(), "trust_email_verified": true,
	})
	return c["id"].(string)
}

type socialNode struct {
	Type     string          `json:"type"`
	Name     string          `json:"name"`
	Messages []socialMessage `json:"messages"`
	Value    string          `json:"value"`
	URL      string          `json:"url"`
	Provider string          `json:"provider"`
	Label    *struct {
		Key     string         `json:"key"`
		Text    string         `json:"text"`
		Context map[string]any `json:"context"`
	} `json:"label"`
}

type socialMessage struct {
	Key     string         `json:"key"`
	Text    string         `json:"text"`
	Context map[string]any `json:"context"`
}

type socialFlow struct {
	ID        string `json:"id"`
	State     string `json:"state"`
	CSRFToken string `json:"csrf_token"`
	Step      *struct {
		Name     string          `json:"name"`
		Nodes    []socialNode    `json:"nodes"`
		Messages []socialMessage `json:"messages"`
	} `json:"step"`
	Result *struct {
		Type      string `json:"type"`
		SessionID string `json:"session_id"`
	} `json:"result"`
}

// start starts a browser flow of the type with the client of the harness.
func (s *socialE2E) start(typ string) socialFlow {
	s.t.Helper()
	var f socialFlow
	if st := s.jsonDo("POST", s.pub.URL+"/v1/flows", map[string]any{"type": typ, "client_id": tenant.DevClientID}, nil, &f); st != 201 {
		s.t.Fatalf("start flow: status %d", st)
	}
	return f
}

func (s *socialE2E) flow(id string) socialFlow {
	s.t.Helper()
	var f socialFlow
	if st := s.jsonDo("GET", s.pub.URL+"/v1/flows/"+id, nil, nil, &f); st != 200 {
		s.t.Fatalf("get flow: status %d", st)
	}
	return f
}

// skipEnroll skips the step passkey_enroll after a registration.
func (s *socialE2E) skipEnroll(f socialFlow) socialFlow {
	s.t.Helper()
	if f.Step == nil || f.Step.Name != "passkey_enroll" {
		return f
	}
	var out socialFlow
	st := s.jsonDo("POST", s.pub.URL+"/v1/flows/"+f.ID+"/submit", map[string]any{"step": "passkey_enroll", "values": map[string]any{"action": "skip"}},
		map[string]string{"X-OathID-CSRF": f.CSRFToken}, &out)
	if st != 200 {
		s.t.Fatalf("skip: status %d", st)
	}
	return out
}

// redirectNode returns the redirect node of the connection in the flow.
func redirectNode(t *testing.T, f socialFlow, connectionID string) socialNode {
	t.Helper()
	if f.Step == nil {
		t.Fatalf("the flow has no step: %+v", f)
	}
	for _, n := range f.Step.Nodes {
		if n.Type == "redirect" && n.Value == connectionID {
			return n
		}
	}
	t.Fatalf("the step %s has no redirect node for %s: %+v", f.Step.Name, connectionID, f.Step.Nodes)
	return socialNode{}
}

// toProvider opens the start URL of the node with the browser of the harness, and
// returns the authorization URL of the provider.
func (s *socialE2E) toProvider(n socialNode) string {
	s.t.Helper()
	resp, body := s.do("GET", s.local(n.URL), nil, nil)
	if resp.StatusCode != http.StatusSeeOther {
		s.t.Fatalf("start: status %d: %s", resp.StatusCode, body)
	}
	return resp.Header.Get("Location")
}

// atProvider opens the authorization URL at the provider and returns the callback
// URL of the test server with the response of the provider.
func (s *socialE2E) atProvider(authURL string) string {
	s.t.Helper()
	if !strings.HasPrefix(authURL, s.p.URL()+"/authorize?") {
		s.t.Fatalf("the start sent the browser to %s", authURL)
	}
	resp, err := s.provider.Get(authURL)
	if err != nil {
		s.t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		s.t.Fatalf("provider: status %d", resp.StatusCode)
	}
	return s.local(resp.Header.Get("Location"))
}

// callback opens the callback URL with the browser of the harness, and returns the
// response.
func (s *socialE2E) callback(u string) *http.Response {
	s.t.Helper()
	resp, _ := s.do("GET", u, nil, nil)
	return resp
}

// signInWith runs a sign-in through the connection in a new flow of the type, and
// returns the flow after the return to the UI.
func (s *socialE2E) signInWith(typ, connectionID string) (socialFlow, *http.Response) {
	s.t.Helper()
	f := s.start(typ)
	resp := s.callback(s.atProvider(s.toProvider(redirectNode(s.t, f, connectionID))))
	ui := tenant.DevUIURL + "/sign-in?flow=" + f.ID
	if typ == "registration" {
		ui = tenant.DevUIURL + "/registration?flow=" + f.ID
	}
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != ui {
		s.t.Fatalf("callback: status %d, location %q, want 303 and %s", resp.StatusCode, resp.Header.Get("Location"), ui)
	}
	return s.flow(f.ID), resp
}

// stepMessage returns the step message of the flow with the key, or nil.
func stepMessage(f socialFlow, key string) *socialMessage {
	if f.Step == nil {
		return nil
	}
	for _, m := range f.Step.Messages {
		if m.Key == key {
			return &m
		}
	}
	return nil
}

func (s *socialE2E) identitiesWith(email string) []string {
	s.t.Helper()
	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	u := s.adm.URL + "/admin/v1/tenants/" + s.tn.ID + "/identities?identifier=" + url.QueryEscape(email)
	if st := s.jsonDo("GET", u, nil, s.key, &list); st != 200 {
		s.t.Fatalf("identities: status %d", st)
	}
	var ids []string
	for _, d := range list.Data {
		ids = append(ids, d.ID)
	}
	return ids
}

// The acceptance criterion of issue #35: with a test OIDC provider, the first
// sign-in makes an identity, and the second sign-in uses the same identity.
func TestSocialSignInEndToEnd(t *testing.T) {
	s := newSocialE2E(t, true)
	cid := s.oidcConnection()
	s.p.SetAccount(socialtest.Account{Subject: "upstream-sub-1", Claims: map[string]any{
		"email": "Ada.Social@example.com", "email_verified": true, "name": "Ada", "amr": []string{"pwd", "unknown-value"}}})

	// The identifier step has the redirect node of the connection.
	f := s.start("sign_in")
	n := redirectNode(t, f, cid)
	if n.Name != "connection" || n.Provider != "oidc" || n.URL != tenant.DevIssuer+"/v1/flows/"+f.ID+"/connections/"+cid ||
		n.Label == nil || n.Label.Key != "button.connection" || n.Label.Text != "Continue with Test IdP" || n.Label.Context["name"] != "Test IdP" {
		t.Fatalf("redirect node %+v", n)
	}

	// The start keeps the state, the nonce and the PKCE verifier, and sends the
	// browser to the provider.
	authURL := s.toProvider(n)
	q := s.p.LastAuthorization()
	_ = authURL
	cb := s.atProvider(authURL)
	q = s.p.LastAuthorization()
	if q.Get("redirect_uri") != tenant.DevIssuer+"/v1/connections/"+cid+"/callback" || q.Get("nonce") == "" ||
		q.Get("code_challenge_method") != "S256" || !strings.HasPrefix(q.Get("state"), f.ID+".") {
		t.Fatalf("authorization request %v", q)
	}
	resp := s.callback(cb)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != tenant.DevUIURL+"/sign-in?flow="+f.ID {
		t.Fatalf("callback: status %d, location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if !slices.ContainsFunc(resp.Cookies(), func(c *http.Cookie) bool { return c.Name == "oathid_session" && c.Value != "" }) {
		t.Fatalf("the callback did not set the session cookie: %v", resp.Header.Values("Set-Cookie"))
	}
	// After a registration, the flow offers a passkey, as after each registration.
	first := s.flow(f.ID)
	if first.Step == nil || first.Step.Name != "passkey_enroll" {
		t.Fatalf("first flow %+v", first)
	}
	first = s.skipEnroll(first)
	if first.State != "completed" || first.Result == nil || first.Result.Type != "session" {
		t.Fatalf("first flow %+v", first)
	}
	ids := s.identitiesWith("ada.social@example.com")
	if len(ids) != 1 {
		t.Fatalf("identities after the first sign-in: %v", ids)
	}
	ctx := context.Background()
	sess, err := s.s.Q().GetSession(ctx, s.tn.ID, first.Result.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	if sess.IdentityID != ids[0] || !slices.Equal(sess.AMR, []string{"pwd"}) || sess.ACR != "urn:oathid:aal1" ||
		!slices.Equal(sess.Methods, []string{"connection"}) {
		t.Fatalf("session %+v", sess)
	}
	ident, err := s.s.Q().GetIdentity(ctx, s.tn.ID, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(ident.Identifiers) != 1 || !ident.Identifiers[0].Verified || ident.Identifiers[0].Value != "ada.social@example.com" {
		t.Fatalf("identifiers %+v", ident.Identifiers)
	}
	var traits map[string]any
	_ = json.Unmarshal(ident.Traits, &traits)
	if traits["name"] != "Ada" || traits["email"] != "ada.social@example.com" {
		t.Fatalf("traits %v", traits)
	}
	// The identity has a credential of the type connection. A read gives the
	// connection, not the subject of the provider.
	var creds struct {
		Data []map[string]any `json:"data"`
	}
	credURL := s.adm.URL + "/admin/v1/tenants/" + s.tn.ID + "/identities/" + ids[0] + "/credentials"
	resp, body := s.do("GET", credURL, nil, s.key)
	_ = json.Unmarshal(body, &creds)
	if resp.StatusCode != 200 || len(creds.Data) != 1 || creds.Data[0]["type"] != "connection" || creds.Data[0]["connection_id"] != cid ||
		strings.Contains(string(body), "upstream-sub-1") {
		t.Fatalf("credentials: %s", body)
	}
	var events struct {
		Data []struct {
			Details map[string]any `json:"details"`
		} `json:"data"`
	}
	s.jsonDo("GET", s.adm.URL+"/admin/v1/tenants/"+s.tn.ID+"/audit-events?action=flow.completed", nil, s.key, &events)
	if len(events.Data) != 1 || events.Data[0].Details["registered"] != true ||
		!slices.Equal(toStrings(events.Data[0].Details["methods"]), []string{"connection"}) {
		t.Fatalf("flow.completed %+v", events.Data)
	}

	// The second sign-in with the same subject uses the same identity, also with a
	// different email address at the provider.
	s.p.SetAccount(socialtest.Account{Subject: "upstream-sub-1", Claims: map[string]any{"email": "changed@example.com", "email_verified": true}})
	second, _ := s.signInWith("sign_in", cid)
	if second.State != "completed" || second.Result == nil {
		t.Fatalf("second flow %+v", second)
	}
	sess2, err := s.s.Q().GetSession(ctx, s.tn.ID, second.Result.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	if sess2.IdentityID != ids[0] || sess2.ID == sess.ID {
		t.Fatalf("the second sign-in gave the identity %s, want %s", sess2.IdentityID, ids[0])
	}
	if got := s.identitiesWith("changed@example.com"); len(got) != 0 {
		t.Fatalf("the second sign-in made an identity: %v", got)
	}
	// The registration flow also signs in the identity of the account.
	third, _ := s.signInWith("registration", cid)
	if third.State != "completed" || third.Result == nil {
		t.Fatalf("registration flow %+v", third)
	}
	if sess3, _ := s.s.Q().GetSession(ctx, s.tn.ID, third.Result.SessionID); sess3 == nil || sess3.IdentityID != ids[0] {
		t.Fatalf("the registration flow gave a different identity: %+v", sess3)
	}
}

func toStrings(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, x := range list {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

// The callback examines the state and the flow cookie.
func TestSocialCallbackChecks(t *testing.T) {
	s := newSocialE2E(t, true)
	cid := s.oidcConnection()
	s.p.SetAccount(socialtest.Account{Subject: "sub-checks", Claims: map[string]any{"email": "checks@example.com", "email_verified": true}})

	// Without the flow cookie, the start gives forbidden.
	f := s.start("sign_in")
	n := redirectNode(t, f, cid)
	stranger := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := stranger.Get(s.local(n.URL))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("start without the cookie: status %d", resp.StatusCode)
	}

	// Login CSRF: the callback URL of the flow of an attacker in a different browser
	// gives forbidden, and makes no session.
	cb := s.atProvider(s.toProvider(n))
	jar, _ := cookiejar.New(nil)
	victim := &http.Client{Jar: jar, CheckRedirect: stranger.CheckRedirect}
	var vf socialFlow
	vresp, err := victim.Post(s.pub.URL+"/v1/flows", "application/json", strings.NewReader(`{"type":"sign_in","client_id":"`+tenant.DevClientID+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = json.NewDecoder(vresp.Body).Decode(&vf)
	vresp.Body.Close()
	for _, c := range []*http.Client{stranger, victim} {
		resp, err := c.Get(cb)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || len(resp.Cookies()) != 0 {
			t.Fatalf("callback without the flow cookie: status %d, cookies %v", resp.StatusCode, resp.Cookies())
		}
	}
	if got := s.identitiesWith("checks@example.com"); len(got) != 0 {
		t.Fatalf("the callback without the cookie made an identity: %v", got)
	}

	// An incorrect state gives error.connection_failed.
	u, _ := url.Parse(cb)
	qv := u.Query()
	qv.Set("state", f.ID+".incorrect-state-value")
	u.RawQuery = qv.Encode()
	if resp := s.callback(u.String()); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("incorrect state: status %d", resp.StatusCode)
	}
	after := s.flow(f.ID)
	m := stepMessage(after, "error.connection_failed")
	if after.State != "active" || after.Step.Name != "identifier" || m == nil || m.Context["name"] != "Test IdP" ||
		m.Text != "The sign-in with Test IdP did not complete. Try again or use a different method." {
		t.Fatalf("flow after an incorrect state %+v", after)
	}
	// The state works one time only: the correct state after the failure also fails.
	s.callback(cb)
	if f2 := s.flow(f.ID); f2.State != "active" || stepMessage(f2, "error.connection_failed") == nil {
		t.Fatalf("flow after a used state %+v", f2)
	}
	// A submit removes the message.
	var fc struct {
		CSRFToken string `json:"csrf_token"`
	}
	s.jsonDo("GET", s.pub.URL+"/v1/flows/"+f.ID, nil, nil, &fc)
	var sub socialFlow
	s.jsonDo("POST", s.pub.URL+"/v1/flows/"+f.ID+"/submit", map[string]any{"step": "identifier", "values": map[string]any{"identifier": "x"}},
		map[string]string{"X-OathID-CSRF": fc.CSRFToken}, &sub)
	if stepMessage(sub, "error.connection_failed") != nil {
		t.Fatalf("the submit kept the message: %+v", sub)
	}

	// An incorrect nonce in the ID token gives error.connection_failed.
	s.p.Tamper(func(c map[string]any) { c["nonce"] = "a-different-nonce" })
	f3, _ := s.signInWith("sign_in", cid)
	if f3.State != "active" || stepMessage(f3, "error.connection_failed") == nil {
		t.Fatalf("flow after an incorrect nonce %+v", f3)
	}
	s.p.Tamper(nil)

	// An error of the provider gives error.connection_failed.
	s.p.Deny(true)
	f4, _ := s.signInWith("sign_in", cid)
	if stepMessage(f4, "error.connection_failed") == nil {
		t.Fatalf("flow after access_denied %+v", f4)
	}
	s.p.Deny(false)
	if got := s.identitiesWith("checks@example.com"); len(got) != 0 {
		t.Fatalf("a failed sign-in made an identity: %v", got)
	}

	// A disabled connection gives no node and refuses its callback.
	f5 := s.start("sign_in")
	cb5 := s.atProvider(s.toProvider(redirectNode(t, f5, cid)))
	var conn map[string]any
	path := s.adm.URL + "/admin/v1/tenants/" + s.tn.ID + "/connections/" + cid
	hdr := map[string]string{"Authorization": s.key["Authorization"], "If-Match": `"v1"`}
	if st := s.jsonDo("PATCH", path, map[string]any{"enabled": false}, hdr, &conn); st != 200 {
		t.Fatalf("disable: %d %v", st, conn)
	}
	if resp := s.callback(cb5); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("callback of a disabled connection: status %d", resp.StatusCode)
	}
	if f := s.flow(f5.ID); stepMessage(f, "error.connection_failed") == nil || slices.ContainsFunc(f.Step.Nodes, func(n socialNode) bool { return n.Type == "redirect" }) {
		t.Fatalf("flow with a disabled connection %+v", f)
	}
	if resp, _ := s.do("GET", s.local(redirectNode(t, f, cid).URL), nil, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("start of a disabled connection: status %d", resp.StatusCode)
	}

	// An unknown connection gives not_found.
	if resp, _ := s.do("GET", s.pub.URL+"/v1/connections/con_01UNKNOWN/callback?state="+f.ID+".x", nil, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown connection: status %d", resp.StatusCode)
	}
}

// A native flow without return_to has no redirect nodes (record 0032, item 54).
func TestSocialNoNodesInNativeMode(t *testing.T) {
	s := newSocialE2E(t, true)
	s.oidcConnection()
	_, challenge := pkce()
	var f socialFlow
	st := s.jsonDo("POST", s.pub.URL+"/v1/flows", map[string]any{"type": "sign_in", "client_id": tenant.DevClientID, "mode": "native",
		"code_challenge": challenge}, nil, &f)
	if st != 201 || f.Step == nil {
		t.Fatalf("native flow: %d %+v", st, f)
	}
	if slices.ContainsFunc(f.Step.Nodes, func(n socialNode) bool { return n.Type == "redirect" }) {
		t.Fatalf("a native flow has a redirect node: %+v", f.Step.Nodes)
	}
}

func TestSocialRegistrationResults(t *testing.T) {
	s := newSocialE2E(t, true)
	cid := s.oidcConnection()

	// An email address of a different identity: no link.
	s.signIn("taken@example.com")
	s.p.SetAccount(socialtest.Account{Subject: "sub-taken", Claims: map[string]any{"email": "taken@example.com", "email_verified": true}})
	f, _ := s.signInWith("sign_in", cid)
	m := stepMessage(f, "error.connection_account_exists")
	if f.State != "active" || m == nil || m.Text != "An account with this email address exists. Sign in with a different method." {
		t.Fatalf("flow with a taken email address %+v", f)
	}
	ids := s.identitiesWith("taken@example.com")
	if len(ids) != 1 {
		t.Fatalf("identities %v", ids)
	}
	cs, _ := s.s.Q().ListCredentials(context.Background(), s.tn.ID, ids[0])
	if slices.ContainsFunc(cs, func(c *store.Credential) bool { return c.Type == store.CredentialConnection }) {
		t.Fatal("OathID linked the account to the identity")
	}

	// A provider that does not give a necessary trait: the profile step asks for it
	// before the identity (record 0032, item 74). An address from the step stays
	// unverified, with the source person.
	s.p.SetAccount(socialtest.Account{Subject: "sub-no-email", Claims: map[string]any{"name": "Ada"}})
	f, _ = s.signInWith("registration", cid)
	expectProfileInputs(t, f, "email")
	// The address of a different identity: the step marks the input.
	got, resp := s.submitProfile(f, map[string]any{"traits.email": "taken@example.com"})
	if resp.StatusCode != http.StatusBadRequest || got.Step == nil || got.Step.Name != "profile" ||
		len(got.Step.Nodes) < 2 || len(got.Step.Nodes[1].Messages) != 1 || got.Step.Nodes[1].Messages[0].Key != "error.traits_invalid" {
		t.Fatalf("a taken address at the step: status %d, flow %+v", resp.StatusCode, got)
	}
	got, resp = s.submitProfile(f, map[string]any{"traits.email": "Ada.Step@example.com"})
	if resp.StatusCode != http.StatusOK || got.Step == nil || got.Step.Name != "passkey_enroll" {
		t.Fatalf("profile submit: status %d, flow %+v", resp.StatusCode, got)
	}
	if verified, source := s.identifierState("ada.step@example.com"); verified || source != store.IdentifierSourcePerson {
		t.Fatalf("the address from the step: verified %v, source %q", verified, source)
	}
	// Such an address gives no sign-in (record 0032, item 76).
	if _, err := s.s.Q().FindSignInIdentifier(context.Background(), s.tn.ID, "email", "ada.step@example.com"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the address from the step gives a sign-in: %v", err)
	}
	if c, err := s.s.Q().GetConnectionCredential(context.Background(), s.tn.ID, cid, "sub-no-email"); err != nil ||
		len(s.identitiesWith("ada.step@example.com")) != 1 || s.identitiesWith("ada.step@example.com")[0] != c.IdentityID {
		t.Fatalf("the account has no link to the identity: %v", err)
	}

	// The profile step cannot show a necessary trait of the type object (an earlier
	// schema: the Admin API refuses it): error.connection_traits_missing.
	s.useSchema("sch_object", `{
		"type": "object",
		"properties": {
			"email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email", "verifiable": true}},
			"address": {"type": "object"}
		},
		"required": ["email", "address"]
	}`, "registration")
	s.newBrowser()
	s.p.SetAccount(socialtest.Account{Subject: "sub-object", Claims: map[string]any{"email": "object@example.com", "email_verified": true}})
	f, _ = s.signInWith("registration", cid)
	m = stepMessage(f, "error.connection_traits_missing")
	if f.Step == nil || f.Step.Name != "identifier" || m == nil || m.Context["name"] != "Test IdP" ||
		m.Text != "Test IdP did not give the data that your account must have." {
		t.Fatalf("flow without a trait that the step can show %+v", f)
	}
	if ids := s.identitiesWith("object@example.com"); len(ids) != 0 {
		t.Fatalf("an identity without the necessary trait: %v", ids)
	}
}

// Sign in with Apple: the provider sends the response as a cross-site form POST
// without the flow cookie. The POST keeps the values and sends the browser to the
// GET callback with a resume value. The GET does the cookie check.
func TestSocialFormPost(t *testing.T) {
	s := newSocialE2E(t, true)
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	s.p.AppleKey(&k.PublicKey, "TEAM123456", "KEY1234567")
	c := s.connection(map[string]any{
		"type": "oidc", "preset": "apple", "name": "Apple", "enabled": true, "client_id": socialtest.ClientID, "issuer": s.p.URL(),
		"apple": map[string]any{"team_id": "TEAM123456", "key_id": "KEY1234567",
			"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))},
	})
	cid := c["id"].(string)
	s.p.SetAccount(socialtest.Account{Subject: "000123.apple", Claims: map[string]any{"email": "apple@example.com", "email_verified": "true"}})

	post := func(f socialFlow) (string, string) {
		t.Helper()
		n := redirectNode(t, f, cid)
		if n.Provider != "apple" {
			t.Fatalf("provider %q", n.Provider)
		}
		resp, err := s.provider.Get(s.toProvider(n))
		if err != nil {
			t.Fatal(err)
		}
		var fp socialtest.FormPost
		_ = json.NewDecoder(resp.Body).Decode(&fp)
		resp.Body.Close()
		form := url.Values{}
		for k, v := range fp.Values {
			form.Set(k, v)
		}
		return s.local(fp.Action), form.Encode()
	}
	crossSite := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	send := func(action, form string) *http.Response {
		t.Helper()
		resp, err := crossSite.Post(action, "application/x-www-form-urlencoded", strings.NewReader(form))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}

	f := s.start("sign_in")
	action, form := post(f)
	resp := send(action, form)
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, tenant.DevIssuer+"/v1/connections/"+cid+"/callback?resume="+f.ID+".") {
		t.Fatalf("POST callback: status %d, location %q", resp.StatusCode, loc)
	}
	// The POST works one time only.
	if resp := send(action, form); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("second POST callback: status %d", resp.StatusCode)
	}
	// The resume value without the flow cookie gives forbidden.
	if resp, err := crossSite.Get(s.local(loc)); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("resume without the cookie: %v %v", resp, err)
	}
	// A different resume value fails.
	if resp := s.callback(s.local(loc) + "x"); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("incorrect resume value: status %d", resp.StatusCode)
	}
	if got := s.flow(f.ID); got.State != "active" || stepMessage(got, "error.connection_failed") == nil {
		t.Fatalf("flow after an incorrect resume value %+v", got)
	}

	// A complete sign-in.
	f = s.start("sign_in")
	action, form = post(f)
	resp = send(action, form)
	resp = s.callback(s.local(resp.Header.Get("Location")))
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != tenant.DevUIURL+"/sign-in?flow="+f.ID {
		t.Fatalf("GET callback: status %d, location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if got := s.skipEnroll(s.flow(f.ID)); got.State != "completed" {
		t.Fatalf("flow %+v (provider: %s)", got, s.p.AppleSecretError())
	}
	if got := s.identitiesWith("apple@example.com"); len(got) != 1 {
		t.Fatalf("identities %v", got)
	}
	// An incorrect state in the POST gives forbidden.
	if resp := send(action, "state="+f.ID+".incorrect&code=x"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST with an incorrect state: status %d", resp.StatusCode)
	}
}

// The server calls the providers through the upstream client: without an allowed
// network, the discovery at 127.0.0.1 fails, and the flow gets
// error.connection_failed.
func TestSocialRefusesLoopbackProvider(t *testing.T) {
	s := newSocialE2E(t, false)
	cid := s.oidcConnection()
	f := s.start("sign_in")
	resp, body := s.do("GET", s.local(redirectNode(t, f, cid).URL), nil, nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != tenant.DevUIURL+"/sign-in?flow="+f.ID {
		t.Fatalf("start: status %d, location %q: %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	if got := s.flow(f.ID); stepMessage(got, "error.connection_failed") == nil {
		t.Fatalf("flow %+v", got)
	}
}

// The risk engine evaluates the callback: a blocked source gets rate_limited, and
// the callback makes no session.
func TestSocialCallbackRiskBlock(t *testing.T) {
	s := newSocialE2E(t, true)
	cid := s.oidcConnection()
	s.p.SetAccount(socialtest.Account{Subject: "sub-risk", Claims: map[string]any{"email": "risk@example.com", "email_verified": true}})
	pol := store.DefaultRiskPolicy()
	pol.IPVelocity = store.VelocityRule{WindowSeconds: 300, BlockThreshold: 1}
	if err := s.s.Q().PutRiskPolicy(context.Background(), &store.RiskPolicy{TenantID: s.tn.ID, Policy: pol}, 0); err != nil {
		t.Fatal(err)
	}
	f := s.start("sign_in")
	resp := s.callback(s.atProvider(s.toProvider(redirectNode(t, f, cid))))
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" || len(resp.Cookies()) != 0 {
		t.Fatalf("callback of a blocked source: status %d, cookies %v", resp.StatusCode, resp.Cookies())
	}
	if got := s.identitiesWith("risk@example.com"); len(got) != 0 {
		t.Fatalf("the blocked callback made an identity: %v", got)
	}
}

// A state works for upstreamMaxAge after the start.
func TestSocialStateExpires(t *testing.T) {
	s := newSocialE2E(t, true)
	cid := s.oidcConnection()
	s.p.SetAccount(socialtest.Account{Subject: "sub-old", Claims: map[string]any{"email": "old@example.com", "email_verified": true}})
	f := s.start("sign_in")
	cb := s.atProvider(s.toProvider(redirectNode(t, f, cid)))
	// Move the start of the upstream sign-in back in time.
	ctx := context.Background()
	err := s.s.Tx(ctx, func(q *store.Q) error {
		stored, err := q.GetFlowForUpdate(ctx, s.tn.ID, f.ID)
		if err != nil {
			return err
		}
		var data map[string]any
		if err := json.Unmarshal(stored.Data, &data); err != nil {
			return err
		}
		data["upstream"].(map[string]any)["started_at"] = "2026-01-01T00:00:00Z"
		if stored.Data, err = json.Marshal(data); err != nil {
			return err
		}
		return q.UpdateFlow(ctx, stored)
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp := s.callback(cb); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("callback: status %d", resp.StatusCode)
	}
	if got := s.flow(f.ID); got.State != "active" || stepMessage(got, "error.connection_failed") == nil {
		t.Fatalf("flow after an old state %+v", got)
	}
}

// The hook before_registration applies to an upstream registration: a deny stops
// the registration with the message of the hook.
func TestSocialRegistrationHook(t *testing.T) {
	s := newSocialE2E(t, true)
	cid := s.oidcConnection()
	var got map[string]any
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"action":"deny","message":{"key":"error.domain_not_permitted","text":"Use your work account."}}`))
	}))
	t.Cleanup(hook.Close)
	ctx := context.Background()
	tn, err := s.s.Q().GetTenant(ctx, s.tn.ID)
	if err != nil {
		t.Fatal(err)
	}
	tn.Settings.Hooks.BeforeRegistration = &store.HookConfig{URL: hook.URL, TimeoutMS: 2000, FailurePolicy: "fail_closed"}
	if err := s.s.Q().UpdateTenant(ctx, tn, tn.Version); err != nil {
		t.Fatal(err)
	}
	s.app.Tenants.Invalidate()
	s.p.SetAccount(socialtest.Account{Subject: "sub-hook", Claims: map[string]any{"email": "hook@example.com", "email_verified": true}})
	f, _ := s.signInWith("sign_in", cid)
	m := stepMessage(f, "error.domain_not_permitted")
	if f.State != "active" || m == nil || m.Text != "Use your work account." {
		t.Fatalf("flow after a deny of the hook %+v", f)
	}
	if traits, _ := got["traits"].(map[string]any); traits["email"] != "hook@example.com" {
		t.Fatalf("the hook got %v", got)
	}
	if ids := s.identitiesWith("hook@example.com"); len(ids) != 0 {
		t.Fatalf("the denied registration made an identity: %v", ids)
	}
}
