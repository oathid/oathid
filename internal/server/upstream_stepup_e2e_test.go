package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/oathid/oathid/internal/connectors/socialtest"
	"github.com/oathid/oathid/internal/id"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

// ageSession moves the last authentication of the session of the browser back by
// two hours: older than the maximum age of the tenant.
func (s *upE2E) ageSession() {
	s.t.Helper()
	var sess struct {
		ID string `json:"id"`
	}
	if st := s.jsonDo("GET", s.pub.URL+"/v1/session", nil, nil, &sess); st != http.StatusOK || sess.ID == "" {
		s.t.Fatalf("session: status %d", st)
	}
	if _, err := s.s.Pool().Exec(context.Background(), `UPDATE sessions SET authenticated_at = now() - interval '2 hours'
		WHERE tenant_id = $1 AND id = $2`, s.tn.ID, sess.ID); err != nil {
		s.t.Fatal(err)
	}
}

// settingsStepUp starts a settings flow in the browser and asks for a new
// authenticator app: a change that needs a recent sign-in. It returns the flow at
// the step step_up.
func (s *upE2E) settingsStepUp() upFlow {
	s.t.Helper()
	f := s.begin("settings")
	got, st := s.send(f, "settings", map[string]any{"action": "add_totp"})
	if st != http.StatusOK || got.step() != "step_up" {
		s.t.Fatalf("settings: status %d, flow %+v", st, got)
	}
	return got
}

// The step step_up (also in the settings flow) offers the redirect nodes of the
// connections of the identity, for a recent sign-in only (record 0032, item 75).
// The account at the provider must belong to the identity. A target ACR value above
// AAL1 gives no redirect node.
func TestStepUpThroughConnection(t *testing.T) {
	s := newUpE2E(t)
	corp := s.enterprise("Example Corp", nil)
	other := s.enterprise("Other IdP", nil)
	s.p.SetAccount(socialtest.Account{Subject: "olga-sub", Claims: map[string]any{"email": "olga@example.com", "email_verified": true}})
	s.upstreamIdentity(corp)
	s.p.SetAccount(socialtest.Account{Subject: "stepup-sub", Claims: map[string]any{"email": "sam@example.com", "email_verified": true}})
	identityID := s.upstreamIdentity(corp)

	// The settings flow: the step step_up has the node of the connection of the
	// identity in the group connection, and not the node of a different connection.
	s.ageSession()
	f := s.settingsStepUp()
	nodes := f.redirects()
	if len(nodes) != 1 || nodes[0].Value != corp || nodes[0].Group != "connection" || nodes[0].Label.Key != "button.connection" ||
		nodes[0].URL != tenant.DevIssuer+"/v1/flows/"+f.ID+"/connections/"+corp || f.node("button", "method") == nil {
		t.Fatalf("step_up %+v", f.Step)
	}
	if resp, _ := s.do("GET", s.pub.URL+"/v1/flows/"+f.ID+"/connections/"+other, nil, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("start of a connection that the identity does not have: status %d", resp.StatusCode)
	}
	// The start needs the session of the flow.
	if resp := s.get(systemBrowser(), s.local(nodes[0].URL)); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("start without the cookies: status %d", resp.StatusCode)
	}

	// An account at the provider without a link, and the account of a different
	// identity: error.connection_failed at the step step_up.
	var got upFlow
	for _, sub := range []string{"a-different-sub", "olga-sub"} {
		s.p.SetAccount(socialtest.Account{Subject: sub, Claims: map[string]any{"email": "sam@example.com", "email_verified": true}})
		resp := s.viaNode(nodes[0])
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != tenant.DevUIURL+"/account?flow="+f.ID {
			t.Fatalf("%s: callback: status %d, location %q", sub, resp.StatusCode, resp.Header.Get("Location"))
		}
		got = s.read(f)
		if got.step() != "step_up" || got.message("error.connection_failed") == nil || len(got.redirects()) != 1 {
			t.Fatalf("%s: flow after a different account %+v", sub, got)
		}
		nodes = got.redirects()
	}

	// A session at the provider does not confirm the person: the start asks for a
	// new sign-in (max_age=0), and an ID token without a new auth_time fails.
	for _, tc := range []struct {
		name   string
		tamper func(map[string]any)
	}{
		{"old auth_time", func(c map[string]any) { c["auth_time"] = time.Now().Add(-time.Hour).Unix() }},
		{"no auth_time", func(c map[string]any) { delete(c, "auth_time") }},
	} {
		s.p.SetAccount(socialtest.Account{Subject: "stepup-sub", Claims: map[string]any{"email": "sam@example.com", "email_verified": true}})
		s.p.Tamper(tc.tamper)
		s.viaNode(nodes[0])
		s.p.Tamper(nil)
		if s.p.LastAuthorization().Get("max_age") != "0" {
			t.Fatalf("%s: the authorization request of the step-up %v", tc.name, s.p.LastAuthorization())
		}
		if got = s.read(f); got.step() != "step_up" || got.message("error.connection_failed") == nil {
			t.Fatalf("%s: flow %+v", tc.name, got)
		}
	}

	// The callback in the browser of the flow with a different session gives
	// forbidden.
	s.p.SetAccount(socialtest.Account{Subject: "stepup-sub", Claims: map[string]any{"email": "sam@example.com", "email_verified": true}})
	browserA := s.client
	cb := s.atProvider(s.toProvider(socialNode{URL: nodes[0].URL}))
	s.newBrowser()
	s.signIn("zed@example.com")
	pub, _ := url.Parse(s.pub.URL)
	var flowCookies []*http.Cookie
	for _, c := range browserA.Jar.Cookies(pub) {
		if strings.Contains(c.Name, "oathid_flow") {
			flowCookies = append(flowCookies, c)
		}
	}
	s.client.Jar.SetCookies(pub, flowCookies)
	if resp := s.callback(cb); resp.StatusCode != http.StatusForbidden || len(flowCookies) == 0 {
		t.Fatalf("callback with a different session: status %d, flow cookies %d", resp.StatusCode, len(flowCookies))
	}
	s.client = browserA

	// The account of the identity: the flow applies the pending change, and the
	// session gets the new authentication.
	s.p.SetAccount(socialtest.Account{Subject: "stepup-sub", Claims: map[string]any{"email": "sam@example.com", "email_verified": true, "amr": []string{"pwd"}}})
	before := time.Now().Add(-time.Minute)
	s.viaNode(got.redirects()[0])
	if got = s.read(f); got.step() != "totp_enroll" {
		t.Fatalf("flow after the step-up %s %+v", got.step(), got.Step)
	}
	var sess struct {
		ID string `json:"id"`
	}
	s.jsonDo("GET", s.pub.URL+"/v1/session", nil, nil, &sess)
	stored, err := s.s.Q().GetSession(context.Background(), s.tn.ID, sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.IdentityID != identityID || stored.AuthenticatedAt.Before(before) || stored.ACR != "urn:oathid:aal1" ||
		!slices.Contains(stored.Methods, "connection") {
		t.Fatalf("session %+v", stored)
	}

	// A step_up flow for AAL2: no redirect node.
	var up upFlow
	if st := s.jsonDo("POST", s.pub.URL+"/v1/flows", map[string]any{"type": "step_up", "client_id": tenant.DevClientID,
		"acr_values": "urn:oathid:aal2"}, nil, &up); st != http.StatusCreated || up.step() != "step_up" || len(up.redirects()) != 0 {
		t.Fatalf("step_up flow for AAL2: status %d, flow %+v", st, up)
	}
	// A step_up flow without a target ACR value: the node, and the flow completes
	// through the connection.
	if st := s.jsonDo("POST", s.pub.URL+"/v1/flows", map[string]any{"type": "step_up", "client_id": tenant.DevClientID}, nil, &up); st != http.StatusCreated ||
		len(up.redirects()) != 1 {
		t.Fatalf("step_up flow: status %d, flow %+v", st, up)
	}
	resp := s.viaNode(up.redirects()[0])
	if resp.Header.Get("Location") != tenant.DevUIURL+"/step-up?flow="+up.ID {
		t.Fatalf("callback of the step_up flow: location %q", resp.Header.Get("Location"))
	}
	if got := s.read(up); got.State != "completed" {
		t.Fatalf("step_up flow after the connection %+v", got)
	}

	// A disabled connection gives no node.
	s.patchConnection(corp, map[string]any{"enabled": false})
	s.ageSession()
	if f := s.settingsStepUp(); len(f.redirects()) != 0 {
		t.Fatalf("step_up with a disabled connection %+v", f.Step)
	}
}

// If the identity has a second factor, an upstream sign-in does not satisfy the
// recent sign-in of the settings flow, as a password does not (record 0032, items 51
// and 75). The step step_up then offers the second factor only.
func TestStepUpThroughConnectionWithSecondFactor(t *testing.T) {
	s := newUpE2E(t)
	corp := s.enterprise("Example Corp", nil)
	s.p.SetAccount(socialtest.Account{Subject: "mfa-sub", Claims: map[string]any{"email": "mia@example.com", "email_verified": true}})
	identityID := s.upstreamIdentity(corp)
	totp := &store.Credential{TenantID: s.tn.ID, ID: id.New(id.Credential), IdentityID: identityID, Type: store.CredentialTOTP,
		Data: json.RawMessage(`{}`)}
	if err := s.s.Q().CreateCredential(context.Background(), totp); err != nil {
		t.Fatal(err)
	}
	s.ageSession()
	f := s.settingsStepUp()
	if len(f.redirects()) != 1 {
		t.Fatalf("step_up %+v", f.Step)
	}
	s.viaNode(f.redirects()[0])
	got := s.read(f)
	if got.step() != "step_up" || len(got.redirects()) != 0 || got.node("input", "totp_code") == nil {
		t.Fatalf("flow after the connection %+v", got)
	}
}

// The native mode of the step step_up: a native step_up flow with return_to has the
// redirect nodes, and the step connection_return completes the flow.
func TestStepUpThroughConnectionNative(t *testing.T) {
	s := newUpE2E(t)
	corp := s.enterprise("Example Corp", nil)
	s.p.SetAccount(socialtest.Account{Subject: "native-stepup", Claims: map[string]any{"email": "nat@example.com", "email_verified": true}})
	s.upstreamIdentity(corp)
	s.nativeClient("cli_native", nativeReturnTo)
	// An access token of the session for the native client.
	verifier, challenge := pkce()
	f, st := s.beginNative("sign_in", "cli_native", challenge, nativeReturnTo)
	if st != http.StatusCreated {
		t.Fatalf("native sign-in: status %d", st)
	}
	ret := s.nativeReturn(s.atProvider(s.nativeStart(f.redirects()[0])))
	done, _ := s.send(f, "connection_return", map[string]any{"code": ret.Get("code"), "code_verifier": verifier})
	if done.State != "completed" || done.Result == nil || done.Result.Code == "" {
		t.Fatalf("native sign-in %+v", done)
	}
	token := s.nativeToken(done.Result.Code, verifier)

	var up upFlow
	hdr := map[string]string{"Authorization": "Bearer " + token}
	if st := s.jsonDo("POST", s.pub.URL+"/v1/flows", map[string]any{"type": "step_up", "client_id": "cli_native", "mode": "native",
		"code_challenge": challenge, "return_to": nativeReturnTo}, hdr, &up); st != http.StatusCreated || len(up.redirects()) != 1 {
		t.Fatalf("native step_up: status %d, flow %+v", st, up)
	}
	ret = s.nativeReturn(s.atProvider(s.nativeStart(up.redirects()[0])))
	hdr["X-OathID-Flow-Token"] = up.FlowToken
	var out upFlow
	if st := s.jsonDo("POST", s.pub.URL+"/v1/flows/"+up.ID+"/submit", map[string]any{"step": "connection_return",
		"values": map[string]any{"code": ret.Get("code"), "code_verifier": verifier}}, hdr, &out); st != http.StatusOK ||
		out.State != "completed" || out.Result == nil || out.Result.Type != "authorization_code" {
		t.Fatalf("native step_up: status %d, flow %+v", st, out)
	}
}

// nativeToken exchanges an authorization code of the native client and returns the
// access token.
func (s *upE2E) nativeToken(code, verifier string) string {
	s.t.Helper()
	form := "grant_type=authorization_code&client_id=cli_native&code=" + code + "&code_verifier=" + verifier
	resp, body := s.do("POST", s.pub.URL+"/oauth2/token", strings.NewReader(form), map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(body, &tok)
	if resp.StatusCode != http.StatusOK || tok.AccessToken == "" {
		s.t.Fatalf("token: status %d: %s", resp.StatusCode, body)
	}
	return tok.AccessToken
}

// An OAuth 2.0 connection gives no time of the sign-in at the provider. Thus it does
// not confirm a step-up: the step step_up has no node for it.
func TestStepUpNotThroughOAuth2(t *testing.T) {
	s := newUpE2E(t)
	cid := s.connection(map[string]any{
		"type": "oauth2", "name": "Plain OAuth", "enabled": true, "client_id": socialtest.ClientID,
		"client_secret": socialtest.ClientSecret, "authorization_endpoint": s.p.Endpoint("authorize"),
		"token_endpoint": s.p.Endpoint("token"), "userinfo_endpoint": s.p.Endpoint("userinfo"), "trust_email_verified": true,
	})["id"].(string)
	s.p.SetAccount(socialtest.Account{Subject: "oauth-sub", Claims: map[string]any{"email": "otto@example.com", "email_verified": true}})
	s.upstreamIdentity(cid)
	s.ageSession()
	f := s.settingsStepUp()
	if len(f.redirects()) != 0 || f.node("button", "method") == nil {
		t.Fatalf("step_up %+v", f.Step)
	}
	if resp, _ := s.do("GET", s.pub.URL+"/v1/flows/"+f.ID+"/connections/"+cid, nil, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("start of the OAuth 2.0 connection at the step step_up: status %d", resp.StatusCode)
	}
}
