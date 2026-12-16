package server

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"

	"github.com/oathid/oathid/internal/connectors/samltest"
	"github.com/oathid/oathid/internal/connectors/socialtest"
	"github.com/oathid/oathid/internal/outbound"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/tenant"
	"github.com/oathid/oathid/internal/upstream"
)

// The attribute names of the test identity provider, as Microsoft Entra ID gives
// them.
const (
	attrEmail = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"
	attrName  = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name"
)

// samlE2E is the e2e harness with a test SAML 2.0 identity provider.
type samlE2E struct {
	*socialE2E
	idp *samltest.IdP
	// idpBrowser sends the form of the identity provider: a cross-site POST, thus
	// without the cookies of OathID.
	idpBrowser *http.Client
}

func newSAMLE2E(t *testing.T) *samlE2E {
	t.Helper()
	e := newE2E(t)
	idp := samltest.New(t)
	// The upstream client reads the metadata of the identity provider.
	e.app.Flows.SetUpstreamClient(upstream.NewClient(upstream.Config{Policy: outbound.New(socialtest.Loopback), RootCAs: idp.Pool}))
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &samlE2E{
		socialE2E:  &socialE2E{e2e: e, key: map[string]string{"Authorization": "Bearer " + devKey}},
		idp:        idp,
		idpBrowser: &http.Client{CheckRedirect: noRedirect},
	}
}

// samlConnection makes a SAML connection with the metadata URL of the test identity
// provider, and gives the metadata of OathID to the identity provider.
func (s *samlE2E) samlConnection(extra map[string]any) string {
	s.t.Helper()
	body := map[string]any{"type": "saml", "name": "Enterprise", "enabled": true,
		"saml":    map[string]any{"idp_metadata_url": s.idp.MetadataURL(), "entity_id": s.idp.EntityID()},
		"mapping": map[string]string{"email": attrEmail, "name": attrName}}
	for k, v := range extra {
		body[k] = v
	}
	c := s.connection(body)
	cid := c["id"].(string)
	resp, md := s.do("GET", s.local(c["saml_metadata_url"].(string)), nil, nil)
	if resp.StatusCode != http.StatusOK {
		s.t.Fatalf("metadata: status %d", resp.StatusCode)
	}
	s.idp.AddServiceProvider(md)
	return cid
}

// toIdP opens the start URL of the connection in the flow, and returns the URL of
// the AuthnRequest.
func (s *samlE2E) toIdP(f socialFlow, cid string) string {
	s.t.Helper()
	authURL := s.toProvider(redirectNode(s.t, f, cid))
	if !strings.HasPrefix(authURL, s.idp.Server.URL+"/sso?") {
		s.t.Fatalf("the start sent the browser to %s", authURL)
	}
	return authURL
}

// post sends the form of the identity provider to the callback, and returns the
// response.
func (s *samlE2E) post(f samltest.Form) *http.Response {
	s.t.Helper()
	resp, err := s.idpBrowser.PostForm(s.local(f.URL), f.Values())
	if err != nil {
		s.t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp
}

// deliver sends the form to the POST callback, and then opens the GET callback with
// the browser of the harness. It returns the response of the GET callback.
func (s *samlE2E) deliver(f samltest.Form) *http.Response {
	s.t.Helper()
	resp := s.post(f)
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusSeeOther || !strings.Contains(loc, "/callback?resume=") {
		s.t.Fatalf("POST callback: status %d, location %q", resp.StatusCode, loc)
	}
	return s.callback(s.local(loc))
}

var samlAda = samltest.User{NameID: "ada-enterprise-0001", Attributes: map[string][]string{
	attrEmail: {"Ada.SAML@example.com"}, attrName: {"Ada"}}}

// The acceptance criterion of issue #37: with a test identity provider, a sign-in
// with a signed assertion completes. The first sign-in makes an identity, and the
// second sign-in uses the same identity.
func TestSAMLSignInEndToEnd(t *testing.T) {
	s := newSAMLE2E(t)
	cid := s.samlConnection(nil)

	// The metadata of OathID for the connection (record 0032, items 13 and 47).
	resp, md := s.do("GET", s.pub.URL+"/v1/connections/"+cid+"/saml/metadata", nil, nil)
	var ed saml.EntityDescriptor
	if err := xml.Unmarshal(md, &ed); err != nil {
		t.Fatal(err)
	}
	if resp.Header.Get("Content-Type") != "application/samlmetadata+xml" ||
		ed.EntityID != tenant.DevIssuer+"/v1/connections/"+cid+"/saml/metadata" || len(ed.SPSSODescriptors) != 1 ||
		ed.SPSSODescriptors[0].AssertionConsumerServices[0].Location != tenant.DevIssuer+"/v1/connections/"+cid+"/callback" {
		t.Fatalf("metadata: %s", md)
	}

	// The identifier step has the redirect node of the connection.
	f := s.start("sign_in")
	n := redirectNode(t, f, cid)
	if n.Provider != "saml" || n.Label == nil || n.Label.Text != "Continue with Enterprise" ||
		n.URL != tenant.DevIssuer+"/v1/flows/"+f.ID+"/connections/"+cid {
		t.Fatalf("redirect node %+v", n)
	}
	// The identity provider examines the signature of the AuthnRequest with the
	// metadata, and encrypts the assertion with the certificate of the metadata.
	authURL := s.toIdP(f, cid)
	if q, _ := url.Parse(authURL); !strings.HasPrefix(q.Query().Get("RelayState"), f.ID+".") {
		t.Fatalf("RelayState of %s", authURL)
	}
	form := s.idp.Respond(authURL, samlAda, samltest.Encrypt())
	if !strings.Contains(string(form.XML), "EncryptedAssertion") {
		t.Fatal("the assertion is not encrypted")
	}
	resp = s.deliver(form)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != tenant.DevUIURL+"/sign-in?flow="+f.ID {
		t.Fatalf("callback: status %d, location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if !slices.ContainsFunc(resp.Cookies(), func(c *http.Cookie) bool { return c.Name == "oathid_session" && c.Value != "" }) {
		t.Fatalf("the callback did not set the session cookie: %v", resp.Header.Values("Set-Cookie"))
	}
	first := s.skipEnroll(s.flow(f.ID))
	if first.State != "completed" || first.Result == nil || first.Result.Type != "session" {
		t.Fatalf("first flow %+v", first)
	}
	ids := s.identitiesWith("ada.saml@example.com")
	if len(ids) != 1 {
		t.Fatalf("identities after the first sign-in: %v", ids)
	}
	ctx := context.Background()
	sess, err := s.s.Q().GetSession(ctx, s.tn.ID, first.Result.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	if sess.IdentityID != ids[0] || len(sess.AMR) != 0 || sess.ACR != "urn:oathid:aal1" || !slices.Equal(sess.Methods, []string{"connection"}) {
		t.Fatalf("session %+v", sess)
	}
	// The connection does not trust the email address by default: it is an
	// unverified identifier with the source connection.
	ident, err := s.s.Q().GetIdentity(ctx, s.tn.ID, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(ident.Identifiers) != 1 || ident.Identifiers[0].Verified || ident.Identifiers[0].Source != store.IdentifierSourceConnection {
		t.Fatalf("identifiers %+v", ident.Identifiers)
	}
	var traits map[string]any
	if err := json.Unmarshal(ident.Traits, &traits); err != nil || len(traits) != 2 || traits["email"] != "ada.saml@example.com" ||
		traits["name"] != "Ada" {
		t.Fatalf("traits %s", ident.Traits)
	}

	// The second sign-in with the same NameID uses the same identity, with an
	// unencrypted assertion and a different address.
	f = s.start("sign_in")
	other := samltest.User{NameID: samlAda.NameID, Attributes: map[string][]string{attrEmail: {"changed@example.com"}}}
	resp = s.deliver(s.idp.Respond(s.toIdP(f, cid), other))
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("second callback: status %d", resp.StatusCode)
	}
	second := s.flow(f.ID)
	if second.State != "completed" || second.Result == nil {
		t.Fatalf("second flow %+v", second)
	}
	if sess2, _ := s.s.Q().GetSession(ctx, s.tn.ID, second.Result.SessionID); sess2 == nil || sess2.IdentityID != ids[0] {
		t.Fatalf("the second sign-in gave a different identity: %+v", sess2)
	}
	if got := s.identitiesWith("changed@example.com"); len(got) != 0 {
		t.Fatalf("the second sign-in made an identity: %v", got)
	}
	// An unknown connection and a connection of a different type have no metadata.
	oidc := s.connection(map[string]any{"type": "oidc", "name": "OIDC", "enabled": true, "client_id": "c",
		"client_secret": "s", "issuer": "https://idp.example.com"})
	for _, u := range []string{"/v1/connections/con_unknown/saml/metadata", "/v1/connections/" + oidc["id"].(string) + "/saml/metadata"} {
		if resp, _ := s.do("GET", s.pub.URL+u, nil, nil); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: status %d", u, resp.StatusCode)
		}
	}
}

// With trust_email_verified, the email address of the identity provider is a
// verified identifier (record 0032, item 12).
func TestSAMLTrustedEmail(t *testing.T) {
	s := newSAMLE2E(t)
	cid := s.samlConnection(map[string]any{"trust_email_verified": true})
	f := s.start("sign_in")
	s.deliver(s.idp.Respond(s.toIdP(f, cid), samlAda))
	ids := s.identitiesWith("ada.saml@example.com")
	if len(ids) != 1 {
		t.Fatalf("identities %v", ids)
	}
	ident, err := s.s.Q().GetIdentity(context.Background(), s.tn.ID, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(ident.Identifiers) != 1 || !ident.Identifiers[0].Verified {
		t.Fatalf("identifiers %+v", ident.Identifiers)
	}
}

// failedAt makes sure that the flow is at the identifier step with
// error.connection_failed, and that no identity has the address of samlAda.
func (s *samlE2E) failedAt(flowID string) {
	s.t.Helper()
	f := s.flow(flowID)
	m := stepMessage(f, "error.connection_failed")
	if f.State != "active" || f.Step == nil || f.Step.Name != "identifier" || m == nil || m.Context["name"] != "Enterprise" {
		s.t.Fatalf("flow %+v", f)
	}
	if got := s.identitiesWith("ada.saml@example.com"); len(got) != 0 {
		s.t.Fatalf("the refused response made an identity: %v", got)
	}
}

// The refusals of issue #37 and of record 0032, item 13, through the callback.
func TestSAMLCallbackRefusals(t *testing.T) {
	s := newSAMLE2E(t)
	cid := s.samlConnection(nil)
	noSession := func(resp *http.Response) {
		t.Helper()
		if resp.StatusCode != http.StatusSeeOther || slices.ContainsFunc(resp.Cookies(), func(c *http.Cookie) bool { return c.Name == "oathid_session" }) {
			t.Fatalf("callback: status %d, cookies %v", resp.StatusCode, resp.Cookies())
		}
	}

	// An assertion without a signature, and an expired assertion.
	for name, opts := range map[string][]samltest.Option{
		"unsigned":             {samltest.UnsignedAssertion(), samltest.UnsignedResponse()},
		"unsigned assertion":   {samltest.UnsignedAssertion()},
		"expired NotOnOrAfter": {samltest.Tamper(func(a *saml.Assertion) { a.Conditions.NotOnOrAfter = time.Now().Add(-time.Hour) })},
		"different audience": {samltest.Tamper(func(a *saml.Assertion) {
			a.Conditions.AudienceRestrictions[0].Audience.Value = tenant.DevIssuer + "/v1/connections/con_other/saml/metadata"
		})},
	} {
		t.Run(name, func(t *testing.T) {
			f := s.start("sign_in")
			noSession(s.deliver(s.idp.Respond(s.toIdP(f, cid), samlAda, opts...)))
			s.failedAt(f.ID)
		})
	}

	// A replayed assertion: the same form again, and the same assertion ID in the
	// response to a new AuthnRequest.
	t.Run("replay", func(t *testing.T) {
		f := s.start("sign_in")
		form := s.idp.Respond(s.toIdP(f, cid), samltest.User{NameID: "replay-0001", Attributes: map[string][]string{attrEmail: {"replay@example.com"}}})
		if resp := s.deliver(form); resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("first use: status %d", resp.StatusCode)
		}
		if got := s.flow(f.ID); got.Step == nil || got.Step.Name != "passkey_enroll" {
			t.Fatalf("first use: flow %+v", got)
		}
		if resp := s.post(form); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("the same form: status %d", resp.StatusCode)
		}
		f2 := s.start("sign_in")
		replay := s.idp.Respond(s.toIdP(f2, cid), samlAda, samltest.Tamper(func(a *saml.Assertion) { a.ID = form.AssertionID }))
		noSession(s.deliver(replay))
		s.failedAt(f2.ID)
	})

	// An IdP-initiated response (no InResponseTo), and an incorrect InResponseTo,
	// fail at the POST callback, also with the RelayState of a flow.
	t.Run("not for the AuthnRequest of the flow", func(t *testing.T) {
		f := s.start("sign_in")
		authURL := s.toIdP(f, cid)
		u, _ := url.Parse(authURL)
		relay := u.Query().Get("RelayState")
		entityID := tenant.DevIssuer + "/v1/connections/" + cid + "/saml/metadata"
		acs := tenant.DevIssuer + "/v1/connections/" + cid + "/callback"
		for name, form := range map[string]samltest.Form{
			"IdP-initiated":          s.idp.Assertion(entityID, acs, "", samlAda, samltest.NoInResponseTo()),
			"incorrect InResponseTo": s.idp.Assertion(entityID, acs, "id-not-of-the-flow", samlAda),
		} {
			for _, rs := range []string{"", relay} {
				form.RelayState = rs
				if resp := s.post(form); resp.StatusCode != http.StatusForbidden {
					t.Fatalf("%s, RelayState %q: status %d", name, rs, resp.StatusCode)
				}
			}
		}
		// The flow keeps its AuthnRequest: the response of the identity provider
		// completes it.
		if resp := s.deliver(s.idp.Respond(authURL, samltest.User{NameID: "late-0001", Attributes: map[string][]string{attrEmail: {"late@example.com"}}})); resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("callback: status %d", resp.StatusCode)
		}
		if got := s.flow(f.ID); got.Step == nil || got.Step.Name != "passkey_enroll" {
			t.Fatalf("flow %+v", got)
		}
	})

	// A SAML response comes only through the POST callback.
	t.Run("GET without resume", func(t *testing.T) {
		f := s.start("sign_in")
		u, _ := url.Parse(s.toIdP(f, cid))
		noSession(s.callback(s.pub.URL + "/v1/connections/" + cid + "/callback?state=" + url.QueryEscape(u.Query().Get("RelayState"))))
		s.failedAt(f.ID)
	})
}
