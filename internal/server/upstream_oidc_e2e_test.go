package server

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/connectors/socialtest"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
)

// The tests of issue #36: upstream enterprise providers through OIDC, with the
// email domains of the connections (record 0032, items 31, 32, 57 and 67), the
// native mode of the redirect nodes (items 26, 54 and 55) and the step-up through a
// connection (item 75).

// upNode is a node of a flow response.
type upNode struct {
	Type      string          `json:"type"`
	Name      string          `json:"name"`
	Group     string          `json:"group"`
	Value     string          `json:"value"`
	URL       string          `json:"url"`
	Provider  string          `json:"provider"`
	InputType string          `json:"input_type"`
	Required  bool            `json:"required"`
	Text      *socialMessage  `json:"text"`
	Label     *socialMessage  `json:"label"`
	Messages  []socialMessage `json:"messages"`
}

// upFlow is a flow response. FlowToken is the flow token of a native flow: the
// harness copies it to each response of the flow.
type upFlow struct {
	ID        string  `json:"id"`
	Type      string  `json:"type"`
	Mode      string  `json:"mode"`
	State     string  `json:"state"`
	ReturnTo  *string `json:"return_to"`
	CSRFToken string  `json:"csrf_token"`
	FlowToken string  `json:"flow_token"`
	Step      *struct {
		Name     string          `json:"name"`
		Nodes    []upNode        `json:"nodes"`
		Messages []socialMessage `json:"messages"`
	} `json:"step"`
	Result *struct {
		Type      string `json:"type"`
		SessionID string `json:"session_id"`
		Code      string `json:"code"`
	} `json:"result"`
}

// step returns the name of the current step, or an empty string.
func (f upFlow) step() string {
	if f.Step == nil {
		return ""
	}
	return f.Step.Name
}

// message returns the step message with the key, or nil.
func (f upFlow) message(key string) *socialMessage {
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

// redirects returns the redirect nodes of the step.
func (f upFlow) redirects() []upNode {
	var out []upNode
	if f.Step != nil {
		for _, n := range f.Step.Nodes {
			if n.Type == "redirect" {
				out = append(out, n)
			}
		}
	}
	return out
}

// node returns the node with the type and the name, or nil.
func (f upFlow) node(typ, name string) *upNode {
	if f.Step == nil {
		return nil
	}
	for _, n := range f.Step.Nodes {
		if n.Type == typ && n.Name == name {
			return &n
		}
	}
	return nil
}

// upE2E is the harness of the tests of issue #36: a test OIDC provider that the
// upstream client trusts.
type upE2E struct {
	*socialE2E
}

func newUpE2E(t *testing.T) *upE2E {
	t.Helper()
	return &upE2E{newSocialE2E(t, true)}
}

// enterprise makes an OIDC connection of an enterprise to the test provider, with
// discovery and the changes of the members.
func (s *upE2E) enterprise(name string, changes map[string]any) string {
	s.t.Helper()
	body := map[string]any{
		"type": "oidc", "name": name, "enabled": true, "client_id": socialtest.ClientID,
		"client_secret": socialtest.ClientSecret, "issuer": s.p.URL(), "trust_email_verified": true,
	}
	for k, v := range changes {
		body[k] = v
	}
	return s.connection(body)["id"].(string)
}

// patchConnection changes a connection through the Admin API.
func (s *upE2E) patchConnection(id string, patch map[string]any) {
	s.t.Helper()
	var cur map[string]any
	path := s.adm.URL + "/admin/v1/tenants/" + s.tn.ID + "/connections/" + id
	resp, body := s.do("GET", path, nil, s.key)
	if resp.StatusCode != http.StatusOK {
		s.t.Fatalf("read connection: %d", resp.StatusCode)
	}
	_ = json.Unmarshal(body, &cur)
	hdr := map[string]string{"Authorization": s.key["Authorization"], "If-Match": resp.Header.Get("ETag")}
	if st := s.jsonDo("PATCH", path, patch, hdr, &cur); st != http.StatusOK {
		s.t.Fatalf("patch connection: %d %v", st, cur)
	}
}

// begin starts a browser flow of the type.
func (s *upE2E) begin(typ string) upFlow {
	s.t.Helper()
	var f upFlow
	if st := s.jsonDo("POST", s.pub.URL+"/v1/flows", map[string]any{"type": typ, "client_id": tenant.DevClientID}, nil, &f); st != http.StatusCreated {
		s.t.Fatalf("start flow: status %d", st)
	}
	return f
}

// beginNative starts a native flow of the type with the client, the PKCE challenge
// and returnTo (no return_to if empty). It returns the flow and the status.
func (s *upE2E) beginNative(typ, clientID, challenge, returnTo string) (upFlow, int) {
	s.t.Helper()
	req := map[string]any{"type": typ, "client_id": clientID, "mode": "native", "code_challenge": challenge}
	if returnTo != "" {
		req["return_to"] = returnTo
	}
	var f upFlow
	st := s.jsonDo("POST", s.pub.URL+"/v1/flows", req, nil, &f)
	return f, st
}

// headers returns the headers that bind a request to the flow: the CSRF token in
// browser mode, the flow token in native mode.
func (f upFlow) headers() map[string]string {
	if f.Mode == "native" {
		return map[string]string{"X-OathID-Flow-Token": f.FlowToken}
	}
	return map[string]string{"X-OathID-CSRF": f.CSRFToken}
}

// read reads the flow.
func (s *upE2E) read(f upFlow) upFlow {
	s.t.Helper()
	var out upFlow
	if st := s.jsonDo("GET", s.pub.URL+"/v1/flows/"+f.ID, nil, f.headers(), &out); st != http.StatusOK {
		s.t.Fatalf("read flow: status %d", st)
	}
	out.FlowToken = f.FlowToken
	return out
}

// send submits the values at the step of the flow, and returns the flow and the
// status.
func (s *upE2E) send(f upFlow, step string, values map[string]any) (upFlow, int) {
	s.t.Helper()
	var out upFlow
	st := s.jsonDo("POST", s.pub.URL+"/v1/flows/"+f.ID+"/submit", map[string]any{"step": step, "values": values}, f.headers(), &out)
	out.FlowToken = f.FlowToken
	return out, st
}

// viaNode signs in through the redirect node with the browser of the harness: the
// start URL, the provider and the callback. It returns the callback response.
func (s *upE2E) viaNode(n upNode) *http.Response {
	s.t.Helper()
	return s.callback(s.atProvider(s.toProvider(socialNode{URL: n.URL})))
}

// systemBrowser is the system browser of a native app: no cookie of the flow, and
// no redirects.
func systemBrowser() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// get sends a GET with the client and returns the response.
func (s *upE2E) get(c *http.Client, u string) *http.Response {
	s.t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		s.t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

// identityOf returns the identity of the email address.
func (s *upE2E) identityOf(email string) *store.Identity {
	s.t.Helper()
	ids := s.identitiesWith(email)
	if len(ids) != 1 {
		s.t.Fatalf("identities with %s: %v", email, ids)
	}
	ident, err := s.s.Q().GetIdentity(context.Background(), s.tn.ID, ids[0])
	if err != nil {
		s.t.Fatal(err)
	}
	return ident
}

// corpSchema is an identity schema of an enterprise: the traits of the mapping of
// the connection, with constraints.
const corpSchema = `{
  "type": "object",
  "properties": {
    "email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email", "verifiable": true}},
    "name": {"type": "string"},
    "department": {"type": "string", "maxLength": 20},
    "employee_number": {"type": "integer", "minimum": 1}
  },
  "required": ["email"],
  "additionalProperties": false
}`

// corpMapping maps the claims of the test provider to the traits of corpSchema.
var corpMapping = map[string]string{"email": "email", "name": "name", "department": "dept", "employee_number": "emp_no"}

// The acceptance criteria 1 and 2 of issue #36: with a test OIDC provider of an
// enterprise (discovery, a connection without a button, an email domain and a map
// of claims), a sign-in completes. The claims become traits as the map gives, and
// the identity schema validates them. The amr values are the RFC 8176 values of the
// provider without mfa, and acr is urn:oathid:aal1.
func TestUpstreamOIDCSignIn(t *testing.T) {
	s := newUpE2E(t)
	s.useSchema("sch_corp", corpSchema, "sign_in", "registration")
	cid := s.enterprise("Example Corp", map[string]any{"button": false, "domains": []string{"corp.example"}, "mapping": corpMapping})
	s.p.SetAccount(socialtest.Account{Subject: "corp-sub-1", Claims: map[string]any{
		"email": "ada@corp.example", "email_verified": true, "name": "Ada", "dept": "Research", "emp_no": 1815,
		"groups": []string{"staff"}, "amr": []string{"pwd", "mfa", "hwk", "not-registered"}, "acr": "urn:example:high",
	}})

	// A connection without a button gives no redirect node at the step identifier.
	f := s.begin("sign_in")
	if len(f.redirects()) != 0 {
		t.Fatalf("the identifier step has a node of a connection without a button: %+v", f.Step.Nodes)
	}
	// The domain of the address routes the sign-in to the connection: the step
	// connection, and no email.
	emails := s.emailCount()
	routed, st := s.send(f, "identifier", map[string]any{"identifier": "Ada@Corp.Example", "method": "email_code"})
	if st != http.StatusOK || routed.step() != "connection" {
		t.Fatalf("identifier: status %d, flow %+v", st, routed)
	}
	text, back, nodes := routed.node("text", "connection_domain"), routed.node("button", "action"), routed.redirects()
	if text == nil || text.Text.Key != "info.connection_domain" || text.Text.Text != "Your organization uses {name} for the sign-in." ||
		text.Text.Context["name"] != "Example Corp" || back == nil || back.Value != "back" || back.Label.Key != "button.change_identifier" ||
		len(nodes) != 1 || nodes[0].Value != cid || nodes[0].Provider != "oidc" ||
		nodes[0].URL != tenant.DevIssuer+"/v1/flows/"+f.ID+"/connections/"+cid || nodes[0].Label.Key != "button.connection" {
		t.Fatalf("connection step %+v", routed.Step)
	}
	if s.emailCount() != emails {
		t.Fatal("the routed identifier sent an email")
	}

	// The sign-in through the provider: the start uses the discovery, and the
	// request has state, nonce and PKCE.
	resp := s.viaNode(nodes[0])
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != tenant.DevUIURL+"/sign-in?flow="+f.ID || !hasSession(resp) {
		t.Fatalf("callback: status %d, location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	q := s.p.LastAuthorization()
	if !strings.HasPrefix(q.Get("state"), f.ID+".") || q.Get("nonce") == "" || q.Get("code_challenge_method") != "S256" ||
		q.Has("max_age") || s.p.LastToken().Get("code_verifier") == "" {
		t.Fatalf("authorization request %v, token request %v", q, s.p.LastToken())
	}
	done := s.skipEnroll(s.flow(f.ID))
	if done.State != "completed" || done.Result == nil {
		t.Fatalf("flow %+v", done)
	}

	// The traits are the claims of the map, and the schema validated them. A claim
	// without a trait in the map is not a trait.
	ident := s.identityOf("ada@corp.example")
	var traits map[string]any
	_ = json.Unmarshal(ident.Traits, &traits)
	if len(traits) != 4 || traits["email"] != "ada@corp.example" || traits["name"] != "Ada" || traits["department"] != "Research" ||
		traits["employee_number"] != float64(1815) || ident.SchemaID != "sch_corp" {
		t.Fatalf("identity %s: traits %v", ident.SchemaID, traits)
	}
	if len(ident.Identifiers) != 1 || !ident.Identifiers[0].Verified {
		t.Fatalf("identifiers %+v", ident.Identifiers)
	}
	sess, err := s.s.Q().GetSession(context.Background(), s.tn.ID, done.Result.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	if sess.IdentityID != ident.ID || !slices.Equal(sess.AMR, []string{"pwd", "hwk"}) || sess.ACR != "urn:oathid:aal1" ||
		!slices.Equal(sess.Methods, []string{"connection"}) {
		t.Fatalf("session %+v", sess)
	}

	// The next sign-in through the domain uses the same identity.
	s.newBrowser()
	f = s.begin("sign_in")
	routed, _ = s.send(f, "identifier", map[string]any{"identifier": "ada@corp.example", "method": "email_code"})
	if routed.step() != "connection" || len(routed.redirects()) != 1 {
		t.Fatalf("second identifier %+v", routed)
	}
	s.viaNode(routed.redirects()[0])
	second := s.flow(f.ID)
	if second.State != "completed" || second.Result == nil {
		t.Fatalf("second flow %+v", second)
	}
	if sess2, _ := s.s.Q().GetSession(context.Background(), s.tn.ID, second.Result.SessionID); sess2 == nil || sess2.IdentityID != ident.ID {
		t.Fatalf("the second sign-in gave a different identity: %+v", sess2)
	}
}

// The acceptance criterion 2 of issue #36, the refusal: the identity schema
// validates the traits of the map. A claim that the schema refuses stops the
// registration with error.connection_failed, and OathID makes no identity.
func TestUpstreamOIDCClaimsValidated(t *testing.T) {
	s := newUpE2E(t)
	s.useSchema("sch_corp", corpSchema, "sign_in", "registration")
	cid := s.enterprise("Example Corp", map[string]any{"mapping": corpMapping})
	for _, tc := range []struct {
		name   string
		claims map[string]any
	}{
		{"not an integer", map[string]any{"emp_no": "E-1815"}},
		{"under the minimum", map[string]any{"emp_no": 0}},
		{"too long", map[string]any{"dept": "Research and development of engines"}},
		{"not a string", map[string]any{"dept": 42}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := map[string]any{"email": "bad@corp.example", "email_verified": true}
			for k, v := range tc.claims {
				claims[k] = v
			}
			s.newBrowser()
			s.p.SetAccount(socialtest.Account{Subject: "corp-sub-bad", Claims: claims})
			f, _ := s.signInWith("sign_in", cid)
			m := stepMessage(f, "error.connection_failed")
			if f.State != "active" || f.Step.Name != "identifier" || m == nil || m.Context["name"] != "Example Corp" {
				t.Fatalf("flow %+v", f)
			}
			if ids := s.identitiesWith("bad@corp.example"); len(ids) != 0 {
				t.Fatalf("an identity with traits that the schema refuses: %v", ids)
			}
		})
	}
}

// The acceptance criterion 3 of issue #36: a response with an incorrect state, an
// ID token with an incorrect nonce, and a token request with an incorrect PKCE
// verifier fail with error.connection_failed. The flow returns from the step
// connection to the step identifier, and OathID makes no identity.
func TestUpstreamOIDCStateNonceAndPKCE(t *testing.T) {
	s := newUpE2E(t)
	cid := s.enterprise("Example Corp", map[string]any{"button": false, "domains": []string{"corp.example"}})
	s.p.SetAccount(socialtest.Account{Subject: "corp-sub-2", Claims: map[string]any{"email": "eve@corp.example", "email_verified": true}})
	routedFlow := func() (upFlow, upNode) {
		t.Helper()
		s.newBrowser()
		f := s.begin("sign_in")
		routed, _ := s.send(f, "identifier", map[string]any{"identifier": "eve@corp.example"})
		if routed.step() != "connection" || len(routed.redirects()) != 1 || routed.redirects()[0].Value != cid {
			t.Fatalf("identifier %+v", routed)
		}
		return routed, routed.redirects()[0]
	}
	expectFailed := func(what string, f upFlow) {
		t.Helper()
		got := s.read(f)
		m := got.message("error.connection_failed")
		if got.State != "active" || got.step() != "identifier" || m == nil || m.Context["name"] != "Example Corp" {
			t.Fatalf("%s: flow %+v", what, got)
		}
		if ids := s.identitiesWith("eve@corp.example"); len(ids) != 0 {
			t.Fatalf("%s: identities %v", what, ids)
		}
	}

	// An incorrect state.
	f, n := routedFlow()
	cb := s.atProvider(s.toProvider(socialNode{URL: n.URL}))
	bad := strings.Replace(cb, "state="+f.ID+".", "state="+f.ID+".x", 1)
	if resp := s.callback(bad); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("incorrect state: status %d", resp.StatusCode)
	}
	expectFailed("incorrect state", f)
	// The correct state after the failure also fails: the state works one time.
	s.callback(cb)
	expectFailed("used state", f)

	// An incorrect nonce in the ID token.
	s.p.Tamper(func(c map[string]any) { c["nonce"] = "a-different-nonce" })
	f, n = routedFlow()
	s.viaNode(n)
	expectFailed("incorrect nonce", f)
	s.p.Tamper(nil)

	// An ID token without a nonce.
	s.p.Tamper(func(c map[string]any) { delete(c, "nonce") })
	f, n = routedFlow()
	s.viaNode(n)
	expectFailed("no nonce", f)
	s.p.Tamper(nil)

	// A PKCE verifier that does not agree with the challenge of the authorization
	// request: the provider refuses the code.
	f, n = routedFlow()
	cb = s.atProvider(s.toProvider(socialNode{URL: n.URL}))
	s.setUpstreamVerifier(f.ID, "a-different-verifier-0123456789-0123456789-0123")
	s.callback(cb)
	expectFailed("incorrect PKCE verifier", f)

	// The same steps with the correct values complete the sign-in.
	f, n = routedFlow()
	s.viaNode(n)
	if got := s.skipEnroll(s.flow(f.ID)); got.State != "completed" {
		t.Fatalf("flow %+v", got)
	}
}

// setUpstreamVerifier changes the PKCE verifier of the upstream sign-in of the flow
// in the store.
func (s *upE2E) setUpstreamVerifier(flowID, verifier string) {
	s.t.Helper()
	s.editFlowData(flowID, func(data map[string]any) { data["upstream"].(map[string]any)["verifier"] = verifier })
}

// editFlowData changes the data of the flow in the store.
func (s *upE2E) editFlowData(flowID string, edit func(data map[string]any)) {
	s.t.Helper()
	ctx := context.Background()
	err := s.s.Tx(ctx, func(q *store.Q) error {
		stored, err := q.GetFlowForUpdate(ctx, s.tn.ID, flowID)
		if err != nil {
			return err
		}
		var data map[string]any
		if err := json.Unmarshal(stored.Data, &data); err != nil {
			return err
		}
		edit(data)
		if stored.Data, err = json.Marshal(data); err != nil {
			return err
		}
		return q.UpdateFlow(ctx, stored)
	})
	if err != nil {
		s.t.Fatal(err)
	}
}
