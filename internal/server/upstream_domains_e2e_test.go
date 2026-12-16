package server

import (
	"context"
	"net/http"
	"slices"
	"testing"

	"github.com/oathid/oathid/internal/connectors/socialtest"
	"github.com/oathid/oathid/internal/store"
)

// The domain routing (record 0032, items 31, 32, 57 and 67): each method of the step
// identifier, in the sign_in and registration flows, sends an address of a domain
// of an enabled connection to the step connection. The match uses lowercase IDNA
// ASCII and no subdomains. A disabled connection routes no domain. The step
// connection has only the redirect node of its connection, and the action back.
func TestDomainRouting(t *testing.T) {
	s := newUpE2E(t)
	s.setSignIn([]string{"passkey", "email_code", "password", "magic_link"}, true)
	corp := s.enterprise("Example Corp", map[string]any{"domains": []string{"corp.example", "Bücher.example"}})
	other := s.enterprise("Other IdP", nil)
	off := s.enterprise("Disabled Corp", map[string]any{"button": false, "domains": []string{"off.example"}, "enabled": false})

	// A connection with a button and domains has a redirect node.
	f := s.begin("sign_in")
	var ids []string
	for _, n := range f.redirects() {
		ids = append(ids, n.Value)
	}
	if !slices.Contains(ids, corp) || !slices.Contains(ids, other) || slices.Contains(ids, off) {
		t.Fatalf("redirect nodes %v", ids)
	}

	routes := func(typ, identifier, method string) upFlow {
		t.Helper()
		s.newBrowser()
		f := s.begin(typ)
		values := map[string]any{"identifier": identifier}
		if method != "" {
			values["method"] = method
		}
		got, st := s.send(f, "identifier", values)
		if st != http.StatusOK {
			t.Fatalf("%s %s %s: status %d", typ, identifier, method, st)
		}
		return got
	}
	for _, tc := range []struct {
		typ, identifier, method string
	}{
		{"sign_in", "ada@corp.example", "email_code"},
		{"sign_in", "ada@corp.example", "password"},
		{"sign_in", "ada@corp.example", "magic_link"},
		{"sign_in", "ada@corp.example", ""},
		{"sign_in", "Ada@CORP.example", "email_code"},
		{"sign_in", "ada@BÜCHER.example", "email_code"},
		{"sign_in", "ada@xn--bcher-kva.example", "email_code"},
		{"registration", "ada@corp.example", "email_code"},
		{"registration", "ada@corp.example", ""},
	} {
		got := routes(tc.typ, tc.identifier, tc.method)
		if got.step() != "connection" || len(got.redirects()) != 1 || got.redirects()[0].Value != corp {
			t.Fatalf("%s %s %s: flow %+v", tc.typ, tc.identifier, tc.method, got)
		}
	}
	// A subdomain, a different domain and the domain of a disabled connection do not
	// route.
	for _, identifier := range []string{"ada@eu.corp.example", "ada@corp.example.org", "ada@off.example"} {
		if got := routes("sign_in", identifier, "email_code"); got.step() != "code" {
			t.Fatalf("%s: flow %+v", identifier, got)
		}
	}
	// The verification and recovery flows have no connections: no routing.
	if got := routes("recovery", "ada@corp.example", "email_code"); got.step() != "code" {
		t.Fatalf("recovery: flow %+v", got)
	}

	// The step stays at a read of the flow: the UI shows it and waits for a click.
	got := routes("sign_in", "ada@corp.example", "email_code")
	if again := s.read(got); again.step() != "connection" || len(again.redirects()) != 1 {
		t.Fatalf("read at the step connection: %+v", again)
	}
	// Only the routed connection starts from the step connection.
	for _, cid := range []string{other, off} {
		if resp, _ := s.do("GET", s.pub.URL+"/v1/flows/"+got.ID+"/connections/"+cid, nil, nil); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("start of %s at the step connection: status %d", cid, resp.StatusCode)
		}
	}
	// Only the action back is a value of the step.
	if _, st := s.send(got, "connection", map[string]any{"action": "submit"}); st != http.StatusBadRequest {
		t.Fatalf("action submit: status %d", st)
	}
	back, st := s.send(got, "connection", map[string]any{"action": "back"})
	if st != http.StatusOK || back.step() != "identifier" || back.node("passkey", "passkey") == nil || len(back.redirects()) != 2 {
		t.Fatalf("back: status %d, flow %+v", st, back)
	}

	// A connection that becomes disabled routes no domain.
	s.patchConnection(corp, map[string]any{"enabled": false})
	if got := routes("sign_in", "ada@corp.example", "email_code"); got.step() != "code" {
		t.Fatalf("after the disable: flow %+v", got)
	}
}

// With the sign-in form uniform, the routing also applies: a known and an unknown
// address get the same step, which shows the domain rule and not the account.
func TestDomainRoutingUniform(t *testing.T) {
	s := newUpE2E(t)
	s.signIn("known@corp.example")
	cid := s.enterprise("Example Corp", map[string]any{"button": false, "domains": []string{"corp.example"}})
	ctx := context.Background()
	tn, err := s.s.Q().GetTenant(ctx, s.tn.ID)
	if err != nil {
		t.Fatal(err)
	}
	tn.Settings.SignInForm = store.SignInFormUniform
	if err := s.s.Q().UpdateTenant(ctx, tn, tn.Version); err != nil {
		t.Fatal(err)
	}
	s.app.Tenants.Invalidate()
	var steps [][]upNode
	for _, identifier := range []string{"known@corp.example", "unknown@corp.example"} {
		s.newBrowser()
		f := s.begin("sign_in")
		got, st := s.send(f, "identifier", map[string]any{"identifier": identifier, "method": "email_code"})
		if st != http.StatusOK || got.step() != "connection" || len(got.redirects()) != 1 || got.redirects()[0].Value != cid {
			t.Fatalf("%s: status %d, flow %+v", identifier, st, got)
		}
		nodes := got.Step.Nodes
		for i := range nodes {
			nodes[i].URL = ""
		}
		steps = append(steps, nodes)
	}
	if len(steps[0]) != len(steps[1]) {
		t.Fatalf("the steps differ: %+v %+v", steps[0], steps[1])
	}
}

// After error.connection_account_exists from the connection of a domain, the routing
// does not apply in that flow (record 0032, item 30). Thus a person who registered
// before the domain got a connection can sign in with a method of the identity, and
// then link the connection. A new flow routes the domain again.
func TestDomainRoutingAfterAccountExists(t *testing.T) {
	s := newUpE2E(t)
	s.signIn("bob@corp.example")
	cid := s.enterprise("Example Corp", map[string]any{"button": false, "domains": []string{"corp.example"}})
	s.p.SetAccount(socialtest.Account{Subject: "corp-bob", Claims: map[string]any{"email": "bob@corp.example", "email_verified": true}})

	s.newBrowser()
	f := s.begin("sign_in")
	routed, _ := s.send(f, "identifier", map[string]any{"identifier": "bob@corp.example", "method": "email_code"})
	if routed.step() != "connection" {
		t.Fatalf("identifier %+v", routed)
	}
	s.viaNode(routed.redirects()[0])
	after := s.read(f)
	if after.step() != "identifier" || after.message("error.connection_account_exists") == nil {
		t.Fatalf("flow after the upstream sign-in %+v", after)
	}
	// The same flow sends the address to the code step.
	code, st := s.send(after, "identifier", map[string]any{"identifier": "bob@corp.example", "method": "email_code"})
	if st != http.StatusOK || code.step() != "code" {
		t.Fatalf("identifier after the message: status %d, flow %+v", st, code)
	}
	link, st := s.send(code, "code", map[string]any{"code": s.latestCode()})
	if st != http.StatusOK || link.step() != "link_connection" {
		t.Fatalf("code: status %d, flow %+v", st, link)
	}
	if done, st := s.send(link, "link_connection", map[string]any{"action": "skip"}); st != http.StatusOK || done.State != "completed" {
		t.Fatalf("skip: status %d, flow %+v", st, done)
	}
	// A new flow routes the domain.
	s.newBrowser()
	f = s.begin("sign_in")
	if got, _ := s.send(f, "identifier", map[string]any{"identifier": "bob@corp.example", "method": "email_code"}); got.step() != "connection" ||
		got.redirects()[0].Value != cid {
		t.Fatalf("a new flow %+v", got)
	}
}
