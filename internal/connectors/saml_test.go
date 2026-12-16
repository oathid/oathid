package connectors

import (
	"context"
	"encoding/xml"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"

	"github.com/oathid/oathid/internal/connectors/samltest"
	"github.com/oathid/oathid/internal/connectors/socialtest"
	"github.com/oathid/oathid/internal/outbound"
	"github.com/oathid/oathid/internal/store"
	"github.com/oathid/oathid/internal/upstream"
)

const samlIssuer = "https://login.example.com"

// samlHarness is one SAML connection with the test identity provider.
type samlHarness struct {
	t   *testing.T
	idp *samltest.IdP
	c   *store.Connection
	key []byte
	s   *SAML

	mu   sync.Mutex
	used map[string]time.Time
}

func newSAMLHarness(t *testing.T) *samlHarness {
	t.Helper()
	idp := samltest.New(t)
	c := &store.Connection{TenantID: "ten_test", ID: "con_saml", Type: TypeSAML, Name: "Enterprise",
		Config: store.ConnectionConfig{SAMLMetadataXML: idp.MetadataXML(), SAMLEntityID: idp.EntityID()}}
	key, cert, err := NewSAMLKey(SAMLMetadataURL(samlIssuer, c.ID))
	if err != nil {
		t.Fatal(err)
	}
	c.Config.SAMLCertificate = cert
	md, err := SAMLMetadata(samlIssuer, c)
	if err != nil {
		t.Fatal(err)
	}
	idp.AddServiceProvider(md)
	return &samlHarness{t: t, idp: idp, c: c, key: key, s: NewSAML(), used: map[string]time.Time{}}
}

func (h *samlHarness) sp() *SAMLSP {
	h.t.Helper()
	sp, err := h.s.ServiceProvider(context.Background(), nil, samlIssuer, h.c, h.key)
	if err != nil {
		h.t.Fatal(err)
	}
	return sp
}

// use records the assertion IDs, as store.UseSAMLAssertion.
func (h *samlHarness) use(id string, expires time.Time) (bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.used[id]; ok {
		return false, nil
	}
	h.used[id] = expires
	return true, nil
}

// start makes an AuthnRequest and returns its URL and ID.
func (h *samlHarness) start() (string, string) {
	h.t.Helper()
	u, reqID, err := h.sp().AuthnRequest("flw_test.relay")
	if err != nil {
		h.t.Fatal(err)
	}
	return u, reqID
}

// signIn runs one sign-in: the AuthnRequest, the response of the identity provider
// with the options, and the completion.
func (h *samlHarness) signIn(u samltest.User, opts ...samltest.Option) (samltest.Form, error) {
	h.t.Helper()
	authURL, reqID := h.start()
	f := h.idp.Respond(authURL, u, opts...)
	_, err := h.sp().Complete(f.SAMLResponse, reqID, h.use)
	return f, err
}

var samlUser = samltest.User{NameID: "ada-0001", Attributes: map[string][]string{
	"email": {"ada@example.com"}, "name": {"Ada"}, "groups": {"admins", "staff"}, "amr": {"pwd"}}}

func TestSAMLKeyAndMetadata(t *testing.T) {
	h := newSAMLHarness(t)
	md, err := SAMLMetadata(samlIssuer, h.c)
	if err != nil {
		t.Fatal(err)
	}
	var ed saml.EntityDescriptor
	if err := xml.Unmarshal(md, &ed); err != nil {
		t.Fatal(err)
	}
	// The entity ID is the metadata URL. The assertion consumer service is the
	// callback URL with the HTTP-POST binding only. The metadata has no validUntil.
	if ed.EntityID != samlIssuer+"/v1/connections/con_saml/saml/metadata" || !ed.ValidUntil.IsZero() || len(ed.SPSSODescriptors) != 1 {
		t.Fatalf("metadata %s", md)
	}
	sp := ed.SPSSODescriptors[0]
	if len(sp.AssertionConsumerServices) != 1 || sp.AssertionConsumerServices[0].Binding != saml.HTTPPostBinding ||
		sp.AssertionConsumerServices[0].Location != samlIssuer+"/v1/connections/con_saml/callback" {
		t.Fatalf("assertion consumer services %+v", sp.AssertionConsumerServices)
	}
	if sp.WantAssertionsSigned == nil || !*sp.WantAssertionsSigned || sp.AuthnRequestsSigned == nil || !*sp.AuthnRequestsSigned {
		t.Fatalf("metadata flags %s", md)
	}
	uses := map[string]bool{}
	for _, kd := range sp.KeyDescriptors {
		uses[kd.Use] = true
	}
	if !uses["signing"] || !uses["encryption"] {
		t.Fatalf("key descriptors %+v", sp.KeyDescriptors)
	}
	if strings.Contains(string(md), "PRIVATE") {
		t.Fatal("the metadata contains a private key")
	}
}

func TestParseIdPMetadata(t *testing.T) {
	idp := samltest.New(t)
	md := idp.MetadataXML()
	ed, err := ParseIdPMetadata([]byte(md), "")
	if err != nil || ed.EntityID != idp.EntityID() {
		t.Fatalf("metadata without an entity ID: %v %v", ed, err)
	}
	if _, err := ParseIdPMetadata([]byte(md), idp.EntityID()); err != nil {
		t.Fatal(err)
	}
	// Metadata with more than one entity needs the entity ID.
	agg := `<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata">` + md + samltest.New(t).MetadataXML() + `</EntitiesDescriptor>`
	if _, err := ParseIdPMetadata([]byte(agg), ""); err == nil || !strings.Contains(err.Error(), "give entity_id") {
		t.Fatalf("aggregate without an entity ID: %v", err)
	}
	if ed, err := ParseIdPMetadata([]byte(agg), idp.EntityID()); err != nil || ed.EntityID != idp.EntityID() {
		t.Fatalf("aggregate with an entity ID: %v", err)
	}
	// The entity ID must agree with the document.
	if _, err := ParseIdPMetadata([]byte(md), "https://other.example.com/idp"); err == nil {
		t.Error("a different entity ID gave no error")
	}
	for name, doc := range map[string]string{
		"not XML": "not xml",
		"no single sign-on service with HTTP-Redirect": strings.ReplaceAll(md, saml.HTTPRedirectBinding, "urn:test:binding"),
		"no signing certificate": func() string {
			doc := etree.NewDocument()
			if err := doc.ReadFromString(md); err != nil {
				t.Fatal(err)
			}
			for _, kd := range doc.FindElements("//KeyDescriptor") {
				kd.Parent().RemoveChild(kd)
			}
			s, _ := doc.WriteToString()
			return s
		}(),
		"service provider metadata": func() string {
			h := newSAMLHarness(t)
			b, _ := SAMLMetadata(samlIssuer, h.c)
			return string(b)
		}(),
	} {
		if _, err := ParseIdPMetadata([]byte(doc), ""); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// The AuthnRequest uses the HTTP-Redirect binding with a signature, and the test
// identity provider (crewjam/saml) accepts it with the metadata of the connection.
func TestSAMLAuthnRequest(t *testing.T) {
	h := newSAMLHarness(t)
	authURL, reqID := h.start()
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if !strings.HasPrefix(authURL, h.idp.Server.URL+"/sso?") || q.Get("SAMLRequest") == "" || q.Get("RelayState") != "flw_test.relay" ||
		q.Get("SigAlg") != "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" || q.Get("Signature") == "" || reqID == "" {
		t.Fatalf("AuthnRequest URL %s", authURL)
	}
	f := h.idp.Respond(authURL, samlUser)
	if f.RequestID != reqID || f.URL != samlIssuer+"/v1/connections/con_saml/callback" || f.RelayState != "flw_test.relay" {
		t.Fatalf("form %+v", f)
	}
	// A changed signature fails at the identity provider: the test identity provider
	// examines it.
	q.Set("RelayState", "flw_other.relay")
	u.RawQuery = q.Encode()
	req, _ := saml.NewIdpAuthnRequest(h.idp.IDP, httptest.NewRequest(http.MethodGet, u.String(), nil))
	if err := req.Validate(); err == nil {
		t.Fatal("the identity provider accepted a changed AuthnRequest")
	}
}

// A signed assertion gives the account: the NameID and the attributes. A plain and
// an encrypted assertion give the same account.
func TestSAMLSignIn(t *testing.T) {
	h := newSAMLHarness(t)
	for _, opts := range [][]samltest.Option{nil, {samltest.Encrypt()}, {samltest.UnsignedResponse()}} {
		authURL, reqID := h.start()
		f := h.idp.Respond(authURL, samlUser, opts...)
		acct, err := h.sp().Complete(f.SAMLResponse, reqID, h.use)
		if err != nil {
			t.Fatalf("options %d: %v", len(opts), err)
		}
		if acct.Subject != "ada-0001" || acct.Claims["email"] != "ada@example.com" || acct.Claims["name"] != "Ada" {
			t.Fatalf("account %+v", acct)
		}
		if g, _ := acct.Claims["groups"].([]any); len(g) != 2 || g[0] != "admins" {
			t.Fatalf("groups %v", acct.Claims["groups"])
		}
		if _, ok := h.used[f.AssertionID]; !ok {
			t.Fatalf("the assertion ID %s is not recorded", f.AssertionID)
		}
	}
	// Line breaks in the base64 text are permitted.
	authURL, reqID := h.start()
	f := h.idp.Respond(authURL, samlUser)
	wrapped := ""
	for i := 0; i < len(f.SAMLResponse); i += 76 {
		wrapped += f.SAMLResponse[i:min(i+76, len(f.SAMLResponse))] + "\r\n"
	}
	if _, err := h.sp().Complete(wrapped, reqID, h.use); err != nil {
		t.Fatalf("base64 with line breaks: %v", err)
	}
}

// evilAssertion returns the signed assertion of the response, and a copy of it with
// a different NameID and without its signature (the evil assertion).
func evilAssertion(t *testing.T, resp *etree.Element) (signed, evil *etree.Element) {
	t.Helper()
	signed = resp.FindElement("./Assertion")
	if signed == nil {
		t.Fatal("the response has no assertion")
	}
	evil = signed.Copy()
	if sig := evil.FindElement("./Signature"); sig != nil {
		evil.RemoveChild(sig)
	}
	nameID := evil.FindElement("./Subject/NameID")
	nameID.SetText("victim-0002")
	return signed, evil
}

// The attack tests of issue #37 (record 0032, item 13). Each case first shows that
// the same harness accepts the response without the attack (TestSAMLSignIn), then
// that OathID refuses the attack. crewjam/saml does most of the checks. OathID adds
// the signature of the assertion, the transient NameID and the replay records.
func TestSAMLRefusals(t *testing.T) {
	h := newSAMLHarness(t)
	if _, err := h.signIn(samlUser); err != nil {
		t.Fatalf("control: %v", err)
	}
	other := samltest.New(t)
	for _, tc := range []struct {
		name string
		opts []samltest.Option
		want error
	}{
		// (1) An assertion without a signature: in an unsigned response, and in a
		// signed response. The metadata asks for a signature of the assertion.
		{"unsigned assertion and response", []samltest.Option{samltest.UnsignedAssertion(), samltest.UnsignedResponse()}, errSAMLUnsigned},
		{"unsigned assertion in a signed response", []samltest.Option{samltest.UnsignedAssertion()}, errSAMLUnsigned},
		// (2) XML signature wrapping. An unsigned evil assertion next to the signed
		// assertion, in an unsigned response.
		{"wrapping: evil assertion next to the signed one", []samltest.Option{samltest.UnsignedResponse(),
			samltest.Modify(func(resp *etree.Element) {
				signed, evil := evilAssertion(t, resp)
				resp.InsertChildAt(signed.Index(), evil)
			})}, saml.ErrMalformedMessage},
		// The evil assertion keeps the signature of the signed assertion (the same
		// ID), and the signed assertion moves into the Extensions of the response.
		{"wrapping: signed assertion moved into the extensions", []samltest.Option{samltest.UnsignedResponse(),
			samltest.Modify(func(resp *etree.Element) {
				signed, evil := evilAssertion(t, resp)
				evil.InsertChildAt(1, signed.FindElement("./Signature").Copy())
				resp.RemoveChild(signed)
				ext := etree.NewElement("samlp:Extensions")
				ext.AddChild(signed)
				resp.InsertChildAt(1, ext)
				resp.AddChild(evil)
			})}, saml.ErrInvalidSignature},
		// The evil assertion replaces the assertion of a signed response.
		{"wrapping: changed assertion in a signed response", []samltest.Option{
			samltest.Modify(func(resp *etree.Element) {
				signed, evil := evilAssertion(t, resp)
				resp.RemoveChild(signed)
				resp.AddChild(evil)
			})}, saml.ErrInvalidSignature},
		// (4) An assertion for a different audience or recipient.
		{"different audience", []samltest.Option{samltest.Tamper(func(a *saml.Assertion) {
			a.Conditions.AudienceRestrictions[0].Audience.Value = "https://other.example.com/sp"
		})}, saml.ErrAudienceMismatch},
		{"different recipient", []samltest.Option{samltest.Tamper(func(a *saml.Assertion) {
			a.Subject.SubjectConfirmations[0].SubjectConfirmationData.Recipient = "https://other.example.com/acs"
		})}, saml.ErrDestinationMismatch},
		// (5) An expired NotOnOrAfter: of the conditions, and of the subject
		// confirmation. The times are after the clock skew of crewjam/saml.
		{"expired conditions", []samltest.Option{samltest.Tamper(func(a *saml.Assertion) {
			a.Conditions.NotOnOrAfter = time.Now().Add(-saml.MaxClockSkew - time.Minute)
		})}, saml.ErrExpired},
		{"expired subject confirmation", []samltest.Option{samltest.Tamper(func(a *saml.Assertion) {
			a.Subject.SubjectConfirmations[0].SubjectConfirmationData.NotOnOrAfter = time.Now().Add(-saml.MaxClockSkew - time.Minute)
		})}, saml.ErrExpired},
		// (6) A response without InResponseTo (IdP-initiated).
		{"no InResponseTo", []samltest.Option{samltest.NoInResponseTo()}, saml.ErrRequestIDMismatch},
		// A transient NameID changes at each sign-in.
		{"transient NameID", []samltest.Option{samltest.Tamper(func(a *saml.Assertion) {
			a.Subject.NameID.Format = string(saml.TransientNameIDFormat)
		})}, nil},
		// A different issuer.
		{"different issuer", []samltest.Option{samltest.Tamper(func(a *saml.Assertion) {
			a.Issuer.Value = other.EntityID()
		})}, saml.ErrIssuerMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := h.signIn(samlUser, tc.opts...)
			if err == nil {
				t.Fatal("OathID accepted the response")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("error %v, want %v", err, tc.want)
			}
			if strings.Contains(err.Error(), "ada-0001") || strings.Contains(err.Error(), "ada@example.com") ||
				strings.Contains(err.Error(), "victim-0002") {
				t.Fatalf("the error contains a value of the response: %v", err)
			}
		})
	}
}

// An incorrect InResponseTo, and a response signed by a different identity
// provider, fail.
func TestSAMLRequestAndKey(t *testing.T) {
	h := newSAMLHarness(t)
	authURL, _ := h.start()
	_, otherID := h.start()
	f := h.idp.Respond(authURL, samlUser)
	if _, err := h.sp().Complete(f.SAMLResponse, otherID, h.use); !errors.Is(err, saml.ErrRequestIDMismatch) {
		t.Fatalf("incorrect InResponseTo: %v", err)
	}
	// An identity provider with a different key and the same entity ID.
	other := samltest.New(t)
	other.IDP.MetadataURL, other.IDP.SSOURL = h.idp.IDP.MetadataURL, h.idp.IDP.SSOURL
	md, _ := SAMLMetadata(samlIssuer, h.c)
	other.AddServiceProvider(md)
	authURL, reqID := h.start()
	f = other.Respond(authURL, samlUser)
	if _, err := h.sp().Complete(f.SAMLResponse, reqID, h.use); !errors.Is(err, saml.ErrInvalidSignature) {
		t.Fatalf("a different key: %v", err)
	}
}

// (3) A replayed assertion: the same response two times, and the same assertion ID
// in a response to a different AuthnRequest.
func TestSAMLReplay(t *testing.T) {
	h := newSAMLHarness(t)
	authURL, reqID := h.start()
	f := h.idp.Respond(authURL, samlUser)
	if _, err := h.sp().Complete(f.SAMLResponse, reqID, h.use); err != nil {
		t.Fatal(err)
	}
	if _, err := h.sp().Complete(f.SAMLResponse, reqID, h.use); !errors.Is(err, errSAMLReplayed) {
		t.Fatalf("the same response: %v", err)
	}
	authURL, reqID = h.start()
	f2 := h.idp.Respond(authURL, samlUser, samltest.Tamper(func(a *saml.Assertion) { a.ID = f.AssertionID }))
	if _, err := h.sp().Complete(f2.SAMLResponse, reqID, h.use); !errors.Is(err, errSAMLReplayed) {
		t.Fatalf("the same assertion ID: %v", err)
	}
	// The record lasts until the assertion expires: the earliest NotOnOrAfter with
	// the clock skew, or the issue time with the maximum delay.
	if exp := h.used[f.AssertionID]; exp.Before(time.Now()) || exp.After(time.Now().Add(saml.MaxIssueDelay+time.Minute)) {
		t.Fatalf("expiry of the record %v", exp)
	}
}

func TestSAMLInResponseTo(t *testing.T) {
	h := newSAMLHarness(t)
	authURL, reqID := h.start()
	f := h.idp.Respond(authURL, samlUser)
	if got, ok := SAMLInResponseTo(f.SAMLResponse); !ok || got != reqID {
		t.Fatalf("InResponseTo %q %v", got, ok)
	}
	authURL, _ = h.start()
	f = h.idp.Respond(authURL, samlUser, samltest.NoInResponseTo())
	if _, ok := SAMLInResponseTo(f.SAMLResponse); ok {
		t.Fatal("an IdP-initiated response gave an InResponseTo")
	}
	for _, v := range []string{"", "%%%", "PGZvbz48L2Zvbz4=", strings.Repeat("A", MaxSAMLResponse+4)} {
		if _, ok := SAMLInResponseTo(v); ok {
			t.Errorf("%.20q gave an InResponseTo", v)
		}
	}
}

// The metadata URL of a connection goes through the upstream client, and the cache
// keeps the document.
func TestSAMLMetadataURL(t *testing.T) {
	h := newSAMLHarness(t)
	h.c.Config.SAMLMetadataXML, h.c.Config.SAMLMetadataURL = "", h.idp.MetadataURL()
	hc := upstream.NewClient(upstream.Config{Policy: outbound.New(socialtest.Loopback), RootCAs: h.idp.Pool})
	if _, err := h.s.ServiceProvider(context.Background(), hc, samlIssuer, h.c, h.key); err != nil {
		t.Fatal(err)
	}
	// Without the allowed network, the upstream client refuses the loopback address.
	s := NewSAML()
	blocked := upstream.NewClient(upstream.Config{RootCAs: h.idp.Pool})
	if _, err := s.ServiceProvider(context.Background(), blocked, samlIssuer, h.c, h.key); err == nil {
		t.Fatal("the upstream client called a loopback address")
	}
	if got := len(h.s.docs.entries); got != 1 {
		t.Fatalf("cache entries %d", got)
	}
	// A different entity ID in the connection fails.
	h.c.Config.SAMLEntityID = "https://other.example.com/idp"
	s2 := NewSAML()
	if _, err := s2.ServiceProvider(context.Background(), hc, samlIssuer, h.c, h.key); err == nil {
		t.Fatal("a different entity ID gave no error")
	}
	if got := len(s2.docs.entries); got != 0 {
		t.Fatalf("the cache kept a document that is not valid for the connection: %d", got)
	}
}

// After a new certificate of the identity provider, Refresh reads the metadata at
// its URL again, but not more frequently than samlMetadataRefreshAge.
func TestSAMLRefresh(t *testing.T) {
	h := newSAMLHarness(t)
	ctx := context.Background()
	h.c.Config.SAMLMetadataXML, h.c.Config.SAMLMetadataURL = "", h.idp.MetadataURL()
	hc := upstream.NewClient(upstream.Config{Policy: outbound.New(socialtest.Loopback), RootCAs: h.idp.Pool})
	sp, err := h.s.ServiceProvider(ctx, hc, samlIssuer, h.c, h.key)
	if err != nil {
		t.Fatal(err)
	}
	authURL, reqID, err := sp.AuthnRequest("flw_test.relay")
	if err != nil {
		t.Fatal(err)
	}
	h.idp.Rotate()
	f := h.idp.Respond(authURL, samlUser)
	if _, err := sp.Complete(f.SAMLResponse, reqID, h.use); !errors.Is(err, ErrSAMLSignature) {
		t.Fatalf("a new certificate with the old metadata: %v", err)
	}
	if len(h.used) != 0 {
		t.Fatalf("a signature failure recorded an assertion ID: %v", h.used)
	}
	if _, ok, err := h.s.Refresh(ctx, hc, samlIssuer, h.c, h.key); ok || err != nil {
		t.Fatalf("Refresh read a new copy of the metadata: %v %v", ok, err)
	}
	h.s.docs.now = func() time.Time { return time.Now().Add(samlMetadataRefreshAge + time.Minute) }
	fresh, ok, err := h.s.Refresh(ctx, hc, samlIssuer, h.c, h.key)
	if !ok || err != nil {
		t.Fatalf("Refresh did not read the metadata: %v %v", ok, err)
	}
	if _, err := fresh.Complete(f.SAMLResponse, reqID, h.use); err != nil {
		t.Fatalf("the new metadata: %v", err)
	}
	// A connection with a metadata document has nothing to read again.
	h.c.Config.SAMLMetadataXML, h.c.Config.SAMLMetadataURL = h.idp.MetadataXML(), ""
	if _, ok, err := h.s.Refresh(ctx, hc, samlIssuer, h.c, h.key); ok || err != nil {
		t.Fatalf("Refresh with a document: %v %v", ok, err)
	}
}

// An error of the store is in the error of Complete, for the log.
func TestSAMLStoreError(t *testing.T) {
	h := newSAMLHarness(t)
	authURL, reqID := h.start()
	f := h.idp.Respond(authURL, samlUser)
	_, err := h.sp().Complete(f.SAMLResponse, reqID, func(string, time.Time) (bool, error) {
		return false, errors.New("store down")
	})
	if err == nil || !strings.Contains(err.Error(), "store down") {
		t.Fatalf("error %v", err)
	}
}
