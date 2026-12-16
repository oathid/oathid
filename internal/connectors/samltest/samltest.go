// Package samltest is a SAML 2.0 identity provider for tests. crewjam/saml supplies
// the protocol code. The identity provider runs on a TLS port of 127.0.0.1 with a
// test certificate (for its metadata URL), and keeps its state in memory. It uses no
// real account and no real secret.
//
// Respond answers an AuthnRequest of OathID with a SAMLResponse value of the
// HTTP-POST binding. The options make the responses of the attack tests: no
// signature, an expired assertion, a different audience, no InResponseTo, and
// changes of the signed document.
package samltest

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
)

// IdP is the test identity provider.
type IdP struct {
	t testing.TB
	// IDP is the identity provider of crewjam/saml. Its entity ID is the metadata
	// URL.
	IDP    *saml.IdentityProvider
	Server *httptest.Server
	// Pool has the certificate of the server.
	Pool *x509.CertPool
	key  *rsa.PrivateKey
	cert *x509.Certificate

	mu  sync.Mutex
	sps map[string]*saml.EntityDescriptor
}

// New starts an identity provider. The cleanup of the test stops it.
func New(t testing.TB) *IdP {
	t.Helper()
	key, cert := NewKey(t, "Test IdP")
	p := &IdP{t: t, key: key, cert: cert, sps: map[string]*saml.EntityDescriptor{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metadata", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/samlmetadata+xml")
		_, _ = w.Write([]byte(p.MetadataXML()))
	})
	p.Server = httptest.NewTLSServer(mux)
	t.Cleanup(p.Server.Close)
	p.Pool = x509.NewCertPool()
	p.Pool.AddCert(p.Server.Certificate())
	metadataURL, _ := url.Parse(p.Server.URL + "/metadata")
	ssoURL, _ := url.Parse(p.Server.URL + "/sso")
	p.IDP = &saml.IdentityProvider{
		Key: key, Certificate: cert, MetadataURL: *metadataURL, SSOURL: *ssoURL,
		ServiceProviderProvider: p, SignatureMethod: dsig.RSASHA256SignatureMethod,
	}
	return p
}

// NewKey makes an RSA key and a self-signed certificate for a test.
func NewKey(t testing.TB, name string) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

// Rotate gives the identity provider a new key and a new certificate. Its metadata
// gives the new certificate.
func (p *IdP) Rotate() {
	p.t.Helper()
	p.key, p.cert = NewKey(p.t, "Test IdP")
	p.IDP.Key, p.IDP.Certificate = p.key, p.cert
}

// EntityID returns the entity ID of the identity provider: its metadata URL.
func (p *IdP) EntityID() string { return p.IDP.MetadataURL.String() }

// MetadataURL returns the URL of the metadata of the identity provider.
func (p *IdP) MetadataURL() string { return p.IDP.MetadataURL.String() }

// MetadataXML returns the metadata of the identity provider.
func (p *IdP) MetadataXML() string {
	b, err := xml.Marshal(p.IDP.Metadata())
	if err != nil {
		p.t.Fatal(err)
	}
	return string(b)
}

// AddServiceProvider adds the metadata of a service provider, for example the
// metadata of an OathID connection.
func (p *IdP) AddServiceProvider(metadata []byte) {
	p.t.Helper()
	var ed saml.EntityDescriptor
	if err := xml.Unmarshal(metadata, &ed); err != nil {
		p.t.Fatalf("service provider metadata: %v", err)
	}
	p.mu.Lock()
	p.sps[ed.EntityID] = &ed
	p.mu.Unlock()
}

// GetServiceProvider implements saml.ServiceProviderProvider.
func (p *IdP) GetServiceProvider(_ *http.Request, id string) (*saml.EntityDescriptor, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if ed, ok := p.sps[id]; ok {
		return ed, nil
	}
	return nil, os.ErrNotExist
}

// User is the account at the identity provider.
type User struct {
	// NameID is the subject. NameIDFormat is its format: the default is
	// persistent.
	NameID, NameIDFormat string
	// Attributes are the attributes of the assertion, by name.
	Attributes map[string][]string
}

// Form is the response of the identity provider: the values of the HTTP-POST
// binding to the assertion consumer service URL.
type Form struct {
	URL          string
	SAMLResponse string
	RelayState   string
	// RequestID is the ID of the AuthnRequest, and AssertionID the ID of the
	// assertion.
	RequestID, AssertionID string
	// XML is the response document.
	XML []byte
}

// Values returns the form values of the HTTP-POST binding.
func (f Form) Values() url.Values {
	return url.Values{"SAMLResponse": {f.SAMLResponse}, "RelayState": {f.RelayState}}
}

type settings struct {
	tamper           []func(a *saml.Assertion)
	unsignedAssert   bool
	unsignedResponse bool
	encrypt          bool
	noInResponseTo   bool
	modify           []func(resp *etree.Element)
}

// Option changes a response.
type Option func(*settings)

// Tamper changes the assertion before the signature.
func Tamper(fn func(a *saml.Assertion)) Option {
	return func(s *settings) { s.tamper = append(s.tamper, fn) }
}

// UnsignedAssertion gives an assertion without a signature.
func UnsignedAssertion() Option { return func(s *settings) { s.unsignedAssert = true } }

// UnsignedResponse gives a response without a signature. The default response has
// a signature, and its assertion has a signature too.
func UnsignedResponse() Option { return func(s *settings) { s.unsignedResponse = true } }

// Encrypt encrypts the assertion with the encryption certificate of the metadata of
// the service provider.
func Encrypt() Option { return func(s *settings) { s.encrypt = true } }

// NoInResponseTo removes InResponseTo from the response and from the assertion, as
// in an IdP-initiated response.
func NoInResponseTo() Option { return func(s *settings) { s.noInResponseTo = true } }

// Modify changes the response document after the signatures, for example to move a
// signed element.
func Modify(fn func(resp *etree.Element)) Option {
	return func(s *settings) { s.modify = append(s.modify, fn) }
}

// Respond answers the AuthnRequest of authURL (the HTTP-Redirect binding). It
// validates the request with the metadata of the service provider, as an identity
// provider does: the signature, the destination and the assertion consumer service.
func (p *IdP) Respond(authURL string, u User, opts ...Option) Form {
	p.t.Helper()
	var s settings
	for _, o := range opts {
		o(&s)
	}
	req, err := saml.NewIdpAuthnRequest(p.IDP, httptest.NewRequest(http.MethodGet, authURL, nil))
	if err != nil {
		p.t.Fatalf("identity provider: %v", err)
	}
	if err := req.Validate(); err != nil {
		p.t.Fatalf("identity provider: the AuthnRequest is not valid: %v", err)
	}
	return p.respond(req, u, s)
}

// Assertion makes a response of the identity provider for a request: the request
// ID, the service provider and its assertion consumer service URL. Use it for a
// response without an AuthnRequest of the service provider.
func (p *IdP) Assertion(spEntityID, acsURL, requestID string, u User, opts ...Option) Form {
	p.t.Helper()
	var s settings
	for _, o := range opts {
		o(&s)
	}
	sp, err := p.GetServiceProvider(nil, spEntityID)
	if err != nil {
		p.t.Fatalf("identity provider: unknown service provider %s", spEntityID)
	}
	req := &saml.IdpAuthnRequest{
		IDP: p.IDP, HTTPRequest: httptest.NewRequest(http.MethodGet, acsURL, nil), Now: time.Now(),
		Request:                 saml.AuthnRequest{ID: requestID, IssueInstant: time.Now()},
		ServiceProviderMetadata: sp, SPSSODescriptor: &sp.SPSSODescriptors[0],
		ACSEndpoint: &saml.IndexedEndpoint{Binding: saml.HTTPPostBinding, Location: acsURL},
	}
	return p.respond(req, u, s)
}

func (p *IdP) respond(req *saml.IdpAuthnRequest, u User, s settings) Form {
	p.t.Helper()
	format := u.NameIDFormat
	if format == "" {
		format = string(saml.PersistentNameIDFormat)
	}
	session := &saml.Session{ID: "session-1", CreateTime: time.Now(), ExpireTime: time.Now().Add(time.Hour), Index: "1",
		NameID: u.NameID, NameIDFormat: format}
	for name, values := range u.Attributes {
		a := saml.Attribute{Name: name, NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"}
		for _, v := range values {
			a.Values = append(a.Values, saml.AttributeValue{Type: "xs:string", Value: v})
		}
		session.CustomAttributes = append(session.CustomAttributes, a)
	}
	if err := (saml.DefaultAssertionMaker{}).MakeAssertion(req, session); err != nil {
		p.t.Fatalf("identity provider: %v", err)
	}
	a := req.Assertion
	if s.noInResponseTo {
		for i := range a.Subject.SubjectConfirmations {
			a.Subject.SubjectConfirmations[i].SubjectConfirmationData.InResponseTo = ""
		}
	}
	for _, fn := range s.tamper {
		fn(a)
	}
	switch {
	case s.encrypt:
		if err := req.MakeAssertionEl(); err != nil {
			p.t.Fatalf("identity provider: %v", err)
		}
	case s.unsignedAssert:
		req.AssertionEl = a.Element()
	default:
		a.Signature = p.sign(a.Element())
		req.AssertionEl = a.Element()
	}
	resp := &saml.Response{
		Destination: req.ACSEndpoint.Location, ID: fmt.Sprintf("id-%x", randomBytes(20)), InResponseTo: req.Request.ID,
		IssueInstant: time.Now(), Version: "2.0",
		Issuer: &saml.Issuer{Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity", Value: p.EntityID()},
		Status: saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}},
	}
	if s.noInResponseTo {
		resp.InResponseTo = ""
	}
	el := resp.Element()
	el.AddChild(req.AssertionEl)
	if !s.unsignedResponse {
		resp.Signature = p.sign(el)
		el = resp.Element()
		el.AddChild(req.AssertionEl)
	}
	for _, fn := range s.modify {
		fn(el)
	}
	doc := etree.NewDocument()
	doc.SetRoot(el)
	b, err := doc.WriteToBytes()
	if err != nil {
		p.t.Fatal(err)
	}
	return Form{URL: req.ACSEndpoint.Location, SAMLResponse: base64.StdEncoding.EncodeToString(b), RelayState: req.RelayState,
		RequestID: req.Request.ID, AssertionID: a.ID, XML: b}
}

// sign returns the enveloped signature of the element, made with the key of the
// identity provider.
func (p *IdP) sign(el *etree.Element) *etree.Element {
	p.t.Helper()
	ctx := dsig.NewDefaultSigningContext(dsig.TLSCertKeyStore(tls.Certificate{
		Certificate: [][]byte{p.cert.Raw}, PrivateKey: p.key, Leaf: p.cert,
	}))
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if err := ctx.SetSignatureMethod(dsig.RSASHA256SignatureMethod); err != nil {
		p.t.Fatal(err)
	}
	signed, err := ctx.SignEnveloped(el)
	if err != nil {
		p.t.Fatal(err)
	}
	return signed.ChildElements()[len(signed.ChildElements())-1]
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// Decode returns the response document of a SAMLResponse value.
func Decode(t testing.TB, samlResponse string) *etree.Document {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(samlResponse)
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(b); err != nil {
		t.Fatal(err)
	}
	return doc
}

// Encode returns the SAMLResponse value of a response document.
func Encode(t testing.TB, doc *etree.Document) string {
	t.Helper()
	var buf bytes.Buffer
	if _, err := doc.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}
