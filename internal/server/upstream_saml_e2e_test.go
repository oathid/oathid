package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/oathid/oathid/internal/connectors/samltest"
	"github.com/oathid/oathid/internal/tenant"
)

// A SAML 2.0 connection with the features of issue #36 (record 0032, items 32 and
// 81): the email domain routes a browser flow to the SAML connection. SAML 2.0 is
// for browser flows only: a native flow has no SAML node, an address of a SAML domain
// in a native flow gets error.connection_unavailable, and the step step_up has no
// node for a SAML connection.
func TestSAMLConnectionRoutingNativeAndStepUp(t *testing.T) {
	s := newSAMLE2E(t)
	u := &upE2E{s.socialE2E}
	cid := s.samlConnection(map[string]any{"button": false, "domains": []string{"saml.example"}, "trust_email_verified": true})
	withButton := s.samlConnection(map[string]any{"name": "Enterprise button"})
	user := samltest.User{NameID: "ada-saml-domain", Attributes: map[string][]string{attrEmail: {"ada@saml.example"}, attrName: {"Ada"}}}

	// The browser flow: the domain goes to the step connection with the SAML node.
	f := u.begin("sign_in")
	routed, st := u.send(f, "identifier", map[string]any{"identifier": "ada@saml.example", "method": "email_code"})
	nodes := routed.redirects()
	if st != http.StatusOK || routed.step() != "connection" || len(nodes) != 1 || nodes[0].Value != cid || nodes[0].Provider != "saml" {
		t.Fatalf("identifier: status %d, flow %+v", st, routed)
	}
	resp := s.deliver(s.idp.Respond(s.toProvider(socialNode{URL: nodes[0].URL}), user))
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != tenant.DevUIURL+"/sign-in?flow="+f.ID {
		t.Fatalf("callback: status %d, location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if done := s.skipEnroll(s.flow(f.ID)); done.State != "completed" {
		t.Fatalf("flow %+v", done)
	}
	u.identityOf("ada@saml.example")

	// The step step_up of the identity has no SAML node.
	u.ageSession()
	up := u.settingsStepUp()
	if len(up.redirects()) != 0 {
		t.Fatalf("step_up with a SAML connection %+v", up.Step)
	}
	if resp, _ := s.do("GET", s.pub.URL+"/v1/flows/"+up.ID+"/connections/"+cid, nil, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("start of the SAML connection at the step step_up: status %d", resp.StatusCode)
	}

	// A native flow with return_to has no SAML node, and the SAML domain gets
	// error.connection_unavailable.
	u.nativeClient("cli_native", nativeReturnTo)
	_, challenge := pkce()
	nf, st := u.beginNative("sign_in", "cli_native", challenge, nativeReturnTo)
	if st != http.StatusCreated || len(nf.redirects()) != 0 {
		t.Fatalf("native flow: status %d, flow %+v", st, nf)
	}
	got, st := u.send(nf, "identifier", map[string]any{"identifier": "bob@saml.example", "method": "email_code"})
	in := got.node("input", "identifier")
	if st != http.StatusBadRequest || got.step() != "identifier" || in == nil || len(in.Messages) != 1 ||
		in.Messages[0].Key != "error.connection_unavailable" {
		t.Fatalf("native SAML domain: status %d, flow %+v", st, got)
	}
	// The start value of the flow does not start a SAML connection.
	stored, err := s.s.Q().GetFlow(context.Background(), s.tn.ID, nf.ID)
	if err != nil {
		t.Fatal(err)
	}
	var data struct {
		NativeStart string `json:"native_start"`
	}
	if err := json.Unmarshal(stored.Data, &data); err != nil || data.NativeStart == "" {
		t.Fatalf("the native flow has no start value: %v", err)
	}
	u.nativeStartRefused(nf.ID, withButton, data.NativeStart)
}

// nativeStartRefused makes sure that the start URL of the connection with the start
// value gives not_found, and does not use the start value.
func (s *upE2E) nativeStartRefused(flowID, connectionID, start string) {
	s.t.Helper()
	u := s.pub.URL + "/v1/flows/" + flowID + "/connections/" + connectionID + "?start=" + url.QueryEscape(start)
	if resp := s.get(systemBrowser(), u); resp.StatusCode != http.StatusNotFound {
		s.t.Fatalf("native start of %s: status %d", connectionID, resp.StatusCode)
	}
	stored, err := s.s.Q().GetFlow(context.Background(), s.tn.ID, flowID)
	if err != nil {
		s.t.Fatal(err)
	}
	if stored.Step == nil || *stored.Step != "identifier" {
		s.t.Fatalf("the refused start changed the flow: step %v", stored.Step)
	}
}
