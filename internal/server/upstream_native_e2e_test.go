package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/connectors/socialtest"
	"github.com/oathid/oathid/internal/tenant"
)

// nativeReturnTo is the return URI of the native client of the tests: a redirect
// URI with a private-use scheme and a query.
const nativeReturnTo = "dev.oathid.sample:/callback?app=1"

// nativeClient adds a first-party native client with the redirect URIs through the
// Admin API.
func (s *upE2E) nativeClient(id string, redirectURIs ...string) {
	s.t.Helper()
	var out map[string]any
	if st := s.jsonDo("POST", s.adm.URL+"/admin/v1/tenants/"+s.tn.ID+"/clients", map[string]any{
		"id": id, "name": "Native app", "token_endpoint_auth_method": "none", "first_party": true, "redirect_uris": redirectURIs,
	}, s.key, &out); st != http.StatusCreated {
		s.t.Fatalf("create client: status %d: %v", st, out)
	}
}

// startValue returns the query parameter start of the URL of a redirect node.
func startValue(t *testing.T, n upNode) string {
	t.Helper()
	u, err := url.Parse(n.URL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get("start")
}

// nativeStart opens the start URL of the node in the system browser and returns the
// authorization URL of the provider.
func (s *upE2E) nativeStart(n upNode) string {
	s.t.Helper()
	resp := s.get(systemBrowser(), s.local(n.URL))
	if resp.StatusCode != http.StatusSeeOther {
		s.t.Fatalf("native start: status %d", resp.StatusCode)
	}
	return resp.Header.Get("Location")
}

// nativeReturn opens the callback URL in the system browser and returns the query of
// the return URI.
func (s *upE2E) nativeReturn(callback string) url.Values {
	s.t.Helper()
	resp := s.get(systemBrowser(), callback)
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, nativeReturnTo+"&") {
		s.t.Fatalf("native callback: status %d, location %q", resp.StatusCode, loc)
	}
	u, err := url.Parse(loc)
	if err != nil {
		s.t.Fatal(err)
	}
	return u.Query()
}

// The native mode of the redirect nodes (record 0032, items 26, 54 and 55): the
// return_to of the start, the one-time start value, the step connection_return and
// the return with the one-time code. The PKCE verifier of the flow binds the code
// to the app.
func TestNativeRedirectNodes(t *testing.T) {
	s := newUpE2E(t)
	s.nativeClient("cli_native", nativeReturnTo, "https://app.example.com/callback")
	corp := s.enterprise("Example Corp", nil)
	other := s.enterprise("Other IdP", nil)
	s.enterprise("Domain Corp", map[string]any{"button": false, "domains": []string{"corp.example"}})
	s.p.SetAccount(socialtest.Account{Subject: "native-sub-1", Claims: map[string]any{"email": "nia@example.com", "email_verified": true}})
	verifier, challenge := pkce()

	// Without return_to, a native flow has no redirect nodes and gets no error. An
	// address of a routed domain gets error.connection_unavailable.
	f, st := s.beginNative("sign_in", "cli_native", challenge, "")
	if st != http.StatusCreated || f.ReturnTo != nil || len(f.redirects()) != 0 {
		t.Fatalf("native flow without return_to: status %d, flow %+v", st, f)
	}
	got, st := s.send(f, "identifier", map[string]any{"identifier": "ada@corp.example", "method": "email_code"})
	in := got.node("input", "identifier")
	if st != http.StatusBadRequest || got.step() != "identifier" || in == nil || len(in.Messages) != 1 ||
		in.Messages[0].Key != "error.connection_unavailable" || in.Messages[0].Text != "This app cannot open the sign-in of your organization." {
		t.Fatalf("routed domain without return_to: status %d, flow %+v", st, got)
	}

	// return_to must be a redirect URI of the client, exactly.
	for _, rt := range []string{"dev.oathid.sample:/callback", nativeReturnTo + "&x=2", "DEV.oathid.sample:/callback?app=1",
		"https://app.example.com/callback/", tenant.DevSampleRedirct} {
		var p struct {
			Code string `json:"code"`
		}
		if st := s.jsonDo("POST", s.pub.URL+"/v1/flows", map[string]any{"type": "sign_in", "client_id": "cli_native", "mode": "native",
			"code_challenge": challenge, "return_to": rt}, nil, &p); st != http.StatusBadRequest || p.Code != "invalid_return_to" {
			t.Fatalf("return_to %q: status %d, code %q", rt, st, p.Code)
		}
	}

	// With return_to, each redirect node has the start URL with the same start value.
	f, st = s.beginNative("sign_in", "cli_native", challenge, nativeReturnTo)
	nodes := f.redirects()
	if st != http.StatusCreated || f.ReturnTo == nil || *f.ReturnTo != nativeReturnTo || len(nodes) != 2 {
		t.Fatalf("native flow: status %d, flow %+v", st, f)
	}
	start := startValue(t, nodes[0])
	for i, cid := range []string{corp, other} {
		if nodes[i].Value != cid || nodes[i].URL != tenant.DevIssuer+"/v1/flows/"+f.ID+"/connections/"+cid+"?start="+start || len(start) < 32 {
			t.Fatalf("redirect node %+v", nodes[i])
		}
	}
	if again := s.read(f); len(again.redirects()) != 2 || startValue(t, again.redirects()[0]) != start {
		t.Fatalf("read %+v", again)
	}

	// The start without the start value, with an incorrect value, and the start
	// value of a native flow on a browser flow give forbidden.
	sys := systemBrowser()
	base := s.pub.URL + "/v1/flows/" + f.ID + "/connections/" + corp
	browser := s.begin("sign_in")
	for _, u := range []string{base, base + "?start=", base + "?start=" + start + "x",
		s.pub.URL + "/v1/flows/" + browser.ID + "/connections/" + corp + "?start=" + start} {
		if resp := s.get(sys, u); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("start %s: status %d", u, resp.StatusCode)
		}
	}

	// The start goes to the provider, and the flow waits at the step
	// connection_return. The start value works one time, for all nodes.
	authURL := s.nativeStart(nodes[0])
	for _, n := range nodes {
		if resp := s.get(sys, s.local(n.URL)); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("second start: status %d", resp.StatusCode)
		}
	}
	wait := s.read(f)
	text, code, cv, cancel := wait.node("text", "connection_wait"), wait.node("input", "code"), wait.node("input", "code_verifier"), wait.node("button", "action")
	if wait.step() != "connection_return" || text == nil || text.Text.Key != "info.connection_wait" ||
		text.Text.Text != "Complete the sign-in with {name} in the browser." || text.Text.Context["name"] != "Example Corp" ||
		code == nil || code.InputType != "hidden" || !code.Required || code.Label.Key != "field.code" ||
		cv == nil || cv.InputType != "hidden" || !cv.Required || cv.Label.Key != "field.code_verifier" || cv.Label.Text != "Code verifier" ||
		cancel == nil || cancel.Value != "cancel" || cancel.Label.Key != "button.use_other_method" || len(wait.redirects()) != 0 {
		t.Fatalf("connection_return %+v", wait.Step)
	}

	// No cookie binds the native callback: an incorrect state gives forbidden and
	// changes nothing.
	cb := s.atProvider(authURL)
	if resp := s.get(sys, strings.Replace(cb, "state="+f.ID+".", "state="+f.ID+".x", 1)); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("incorrect state: status %d", resp.StatusCode)
	}
	if again := s.read(f); again.step() != "connection_return" || again.message("error.connection_failed") != nil {
		t.Fatalf("flow after an incorrect state %+v", again)
	}
	// The callback sends the system browser to return_to with flow and a one-time
	// code. The query of return_to stays.
	ret := s.nativeReturn(cb)
	if ret.Get("app") != "1" || ret.Get("flow") != f.ID || len(ret.Get("code")) < 32 || ret.Get("error") != "" {
		t.Fatalf("return URI %v", ret)
	}
	if resp := s.get(sys, cb); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("second callback: status %d", resp.StatusCode)
	}
	// OathID makes no identity before the step connection_return.
	if ids := s.identitiesWith("nia@example.com"); len(ids) != 0 {
		t.Fatalf("identities before the step connection_return: %v", ids)
	}

	// A different verifier (a different app with a stolen code): the flow returns to
	// the step identifier with error.connection_failed and a new start value.
	failed, st := s.send(f, "connection_return", map[string]any{"code": ret.Get("code"), "code_verifier": strings.Repeat("v", 52)})
	if st != http.StatusOK || failed.step() != "identifier" || failed.message("error.connection_failed") == nil ||
		len(failed.redirects()) != 2 || startValue(t, failed.redirects()[0]) == start {
		t.Fatalf("incorrect verifier: status %d, flow %+v", st, failed)
	}
	if ids := s.identitiesWith("nia@example.com"); len(ids) != 0 {
		t.Fatalf("identities after an incorrect verifier: %v", ids)
	}
	if resp := s.get(sys, s.local(nodes[0].URL)); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("the old start value: status %d", resp.StatusCode)
	}

	// A complete sign-in with the code and the verifier of the flow.
	ret = s.nativeReturn(s.atProvider(s.nativeStart(failed.redirects()[0])))
	done, st := s.send(f, "connection_return", map[string]any{"code": ret.Get("code"), "code_verifier": verifier})
	if st != http.StatusOK || done.step() != "passkey_enroll" {
		t.Fatalf("connection_return: status %d, flow %+v", st, done)
	}
	done, _ = s.send(done, "passkey_enroll", map[string]any{"action": "skip"})
	if done.State != "completed" || done.Result == nil || done.Result.Type != "authorization_code" || done.Result.Code == "" {
		t.Fatalf("flow %+v", done)
	}
	s.identityOf("nia@example.com")
	// The code works one time.
	if _, st := s.send(f, "connection_return", map[string]any{"code": ret.Get("code"), "code_verifier": verifier}); st != http.StatusConflict {
		t.Fatalf("second submit of the code: status %d", st)
	}
}

// The failures of the native mode: an error of the provider, the action cancel, an
// expired code, a code of a different flow and a submit before the callback. Each one
// returns the flow to the step identifier with a new start value.
func TestNativeConnectionFailures(t *testing.T) {
	s := newUpE2E(t)
	s.nativeClient("cli_native", nativeReturnTo)
	cid := s.enterprise("Example Corp", nil)
	s.p.SetAccount(socialtest.Account{Subject: "native-sub-2", Claims: map[string]any{"email": "nora@example.com", "email_verified": true}})
	verifier, challenge := pkce()
	begin := func(typ string) upFlow {
		t.Helper()
		f, st := s.beginNative(typ, "cli_native", challenge, nativeReturnTo)
		if st != http.StatusCreated || len(f.redirects()) != 1 || f.redirects()[0].Value != cid {
			t.Fatalf("native %s flow: status %d, flow %+v", typ, st, f)
		}
		return f
	}
	expectHome := func(what string, f upFlow, oldStart string, message bool) upFlow {
		t.Helper()
		got := s.read(f)
		if got.step() != "identifier" || len(got.redirects()) != 1 || startValue(t, got.redirects()[0]) == oldStart ||
			(got.message("error.connection_failed") != nil) != message {
			t.Fatalf("%s: flow %+v", what, got)
		}
		return got
	}

	// An error of the provider: return_to with error=connection_failed.
	f := begin("sign_in")
	start := startValue(t, f.redirects()[0])
	s.p.Deny(true)
	cb := s.atProvider(s.nativeStart(f.redirects()[0]))
	s.p.Deny(false)
	resp := s.get(systemBrowser(), cb)
	if loc := resp.Header.Get("Location"); resp.StatusCode != http.StatusSeeOther ||
		loc != nativeReturnTo+"&flow="+f.ID+"&error=connection_failed" {
		t.Fatalf("callback with an error: status %d, location %q", resp.StatusCode, loc)
	}
	f = expectHome("provider error", f, start, true)

	// The action cancel: no message, and the start value of the flow before the
	// cancel does not work.
	start = startValue(t, f.redirects()[0])
	s.nativeStart(f.redirects()[0])
	if got, st := s.send(f, "connection_return", map[string]any{"action": "back"}); st != http.StatusBadRequest {
		t.Fatalf("action back: status %d, flow %+v", st, got)
	}
	if _, st := s.send(f, "connection_return", map[string]any{"action": "cancel"}); st != http.StatusOK {
		t.Fatalf("cancel: status %d", st)
	}
	f = expectHome("cancel", f, start, false)

	// A submit before the callback.
	start = startValue(t, f.redirects()[0])
	s.nativeStart(f.redirects()[0])
	if _, st := s.send(f, "connection_return", map[string]any{"code": "no-code-yet", "code_verifier": verifier}); st != http.StatusOK {
		t.Fatalf("submit before the callback: status %d", st)
	}
	f = expectHome("submit before the callback", f, start, true)

	// An expired code.
	start = startValue(t, f.redirects()[0])
	ret := s.nativeReturn(s.atProvider(s.nativeStart(f.redirects()[0])))
	s.editFlowData(f.ID, func(data map[string]any) {
		data["upstream"].(map[string]any)["return_expires_at"] = "2026-01-01T00:00:00Z"
	})
	got, _ := s.send(f, "connection_return", map[string]any{"code": ret.Get("code"), "code_verifier": verifier})
	if got.step() != "identifier" || got.message("error.connection_failed") == nil {
		t.Fatalf("expired code: flow %+v", got)
	}
	f = expectHome("expired code", f, start, true)

	// The code of a different flow.
	g := begin("registration")
	codeOfG := s.nativeReturn(s.atProvider(s.nativeStart(g.redirects()[0]))).Get("code")
	s.nativeStart(f.redirects()[0])
	got, _ = s.send(f, "connection_return", map[string]any{"code": codeOfG, "code_verifier": verifier})
	if got.step() != "identifier" || got.message("error.connection_failed") == nil {
		t.Fatalf("code of a different flow: flow %+v", got)
	}
	if ids := s.identitiesWith("nora@example.com"); len(ids) != 0 {
		t.Fatalf("identities %v", ids)
	}
	// The code completes its own flow: the native registration flow.
	done, st := s.send(g, "connection_return", map[string]any{"code": codeOfG, "code_verifier": verifier})
	if st != http.StatusOK || (done.step() != "passkey_enroll" && done.State != "completed") {
		t.Fatalf("registration: status %d, flow %+v", st, done)
	}
	s.identityOf("nora@example.com")

	// A result with a message after the step connection_return: the flow returns to
	// the step identifier with the message, and the redirect nodes have a new start
	// value. A read of the flow also shows the message.
	s.signIn("taken@example.com")
	s.p.SetAccount(socialtest.Account{Subject: "native-taken", Claims: map[string]any{"email": "taken@example.com", "email_verified": true}})
	h := begin("sign_in")
	start = startValue(t, h.redirects()[0])
	ret = s.nativeReturn(s.atProvider(s.nativeStart(h.redirects()[0])))
	got, st = s.send(h, "connection_return", map[string]any{"code": ret.Get("code"), "code_verifier": verifier})
	if st != http.StatusOK || got.step() != "identifier" || got.message("error.connection_account_exists") == nil ||
		len(got.Step.Messages) != 1 || len(got.redirects()) != 1 || startValue(t, got.redirects()[0]) == "" ||
		startValue(t, got.redirects()[0]) == start {
		t.Fatalf("account exists: status %d, flow %+v", st, got)
	}
	if again := s.read(h); again.message("error.connection_account_exists") == nil {
		t.Fatalf("read after the message %+v", again)
	}
	s.nativeStart(got.redirects()[0])
}

// The domain routing in native mode: the step connection has the start URL with the
// start value of the flow. The action back gives a new start value. After the
// return, a failure goes to the step identifier, not to the step connection.
func TestNativeDomainRouting(t *testing.T) {
	s := newUpE2E(t)
	s.nativeClient("cli_native", nativeReturnTo)
	cid := s.enterprise("Example Corp", map[string]any{"button": false, "domains": []string{"corp.example"}})
	s.p.SetAccount(socialtest.Account{Subject: "native-corp", Claims: map[string]any{"email": "ola@corp.example", "email_verified": true}})
	verifier, challenge := pkce()
	f, st := s.beginNative("sign_in", "cli_native", challenge, nativeReturnTo)
	if st != http.StatusCreated || len(f.redirects()) != 0 {
		t.Fatalf("native flow: status %d, flow %+v", st, f)
	}
	routed, st := s.send(f, "identifier", map[string]any{"identifier": "ola@corp.example", "method": "email_code"})
	if st != http.StatusOK || routed.step() != "connection" || len(routed.redirects()) != 1 || routed.redirects()[0].Value != cid {
		t.Fatalf("identifier: status %d, flow %+v", st, routed)
	}
	start := startValue(t, routed.redirects()[0])
	if start == "" {
		t.Fatalf("the node of the step connection has no start value: %+v", routed.redirects()[0])
	}
	back, _ := s.send(routed, "connection", map[string]any{"action": "back"})
	if back.step() != "identifier" {
		t.Fatalf("back %+v", back)
	}
	if resp := s.get(systemBrowser(), s.local(routed.redirects()[0].URL)); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("the start value before the action back: status %d", resp.StatusCode)
	}
	routed, _ = s.send(back, "identifier", map[string]any{"identifier": "ola@corp.example", "method": "email_code"})
	if routed.step() != "connection" || startValue(t, routed.redirects()[0]) == start {
		t.Fatalf("second routing %+v", routed)
	}

	// A failure after the return goes to the step identifier.
	ret := s.nativeReturn(s.atProvider(s.nativeStart(routed.redirects()[0])))
	failed, _ := s.send(routed, "connection_return", map[string]any{"code": ret.Get("code") + "x", "code_verifier": verifier})
	if failed.step() != "identifier" || failed.message("error.connection_failed") == nil {
		t.Fatalf("failure %+v", failed)
	}
	// The complete sign-in.
	routed, _ = s.send(failed, "identifier", map[string]any{"identifier": "ola@corp.example", "method": "email_code"})
	ret = s.nativeReturn(s.atProvider(s.nativeStart(routed.redirects()[0])))
	done, _ := s.send(routed, "connection_return", map[string]any{"code": ret.Get("code"), "code_verifier": verifier})
	if done.step() == "passkey_enroll" {
		done, _ = s.send(done, "passkey_enroll", map[string]any{"action": "skip"})
	}
	if done.State != "completed" || done.Result == nil || done.Result.Type != "authorization_code" {
		t.Fatalf("flow %+v", done)
	}
	s.identityOf("ola@corp.example")
}
