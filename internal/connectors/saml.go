package connectors

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/oathid/oathid/ext/social"
	"github.com/oathid/oathid/internal/store"
)

// The sign-in through a SAML 2.0 identity provider (issue #37, record 0032, items 10
// and 13). OathID is the service provider of each connection of the type saml.
// crewjam/saml supplies the protocol code (record 0001).
//
//   - Each connection has its own key pair: an RSA key of 2048 bits and a
//     self-signed certificate. The master key encrypts the private key in the store.
//     OathID signs each AuthnRequest with the key, and the identity provider can
//     encrypt the assertion with the certificate. XML encryption needs an RSA key.
//   - The entity ID of OathID is the URL of its metadata for the connection
//     (SAMLMetadataURL). The assertion consumer service is the callback URL of the
//     connection, with the HTTP-POST binding only.
//   - The AuthnRequest uses the HTTP-Redirect binding: the start sends the browser
//     to the identity provider with 303.
//   - OathID accepts a response only for the AuthnRequest of the flow: an
//     IdP-initiated response and an incorrect InResponseTo fail. The assertion must
//     have its own valid signature, as the metadata of OathID asks
//     (WantAssertionsSigned). A signature of the response only is not sufficient.
//     crewjam/saml also examines the signature of a signed response, the issuer,
//     the audience, the recipient, the destination and the times. OathID refuses
//     SHA-1 signatures. Each assertion ID works one time only (the table
//     saml_assertions).
//
// No error of this file contains personal data: the errors of crewjam/saml can
// contain the response, thus SAMLComplete returns only the kind of the failure.

// TypeSAML is the type of a connection to a SAML 2.0 identity provider.
const TypeSAML = "saml"

// SecretSAMLKey is the name of the private key of OathID as the SAML service
// provider for SecretAAD.
const SecretSAMLKey = "saml_key"

// samlKeyBits is the size of the RSA key of a connection.
const samlKeyBits = 2048

// samlCertificateLifetime is the validity period of the certificate of a
// connection. The certificate holds the public key only: the metadata of the
// connection gives it to the identity provider. This release does not rotate it.
const samlCertificateLifetime = 20 * 365 * 24 * time.Hour

// maxSAMLMetadata is the maximum size of the metadata of an identity provider.
const maxSAMLMetadata = 1 << 20

// MaxSAMLResponse is the maximum size of a SAMLResponse value (base64) that the
// callback accepts.
const MaxSAMLResponse = 256 << 10

// maxSAMLSubject is the maximum length of the NameID of an account.
const maxSAMLSubject = 255

// maxAssertionID is the maximum length of the ID of an assertion that OathID records.
const maxAssertionID = 256

// NewSAMLKey makes the key pair of OathID as the SAML service provider of a
// connection. It returns the private key (PKCS #8, DER) and the self-signed
// certificate (DER). entityID is the entity ID of OathID for the connection.
func NewSAMLKey(entityID string) (key, cert []byte, err error) {
	k, err := rsa.GenerateKey(rand.Reader, samlKeyBits)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	cn := entityID
	if len(cn) > 64 {
		cn = cn[:64]
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"OathID"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(samlCertificateLifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
	}
	cert, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		return nil, nil, err
	}
	key, err = x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, nil, err
	}
	return key, cert, nil
}

// SAMLMetadataURL returns the URL of the metadata of OathID as the service provider
// of a connection. It is also the entity ID of OathID for the connection (record
// 0032, item 47).
func SAMLMetadataURL(issuer, connectionID string) string {
	return strings.TrimRight(issuer, "/") + "/v1/connections/" + connectionID + "/saml/metadata"
}

// samlACSURL returns the assertion consumer service of a connection: its callback
// URL.
func samlACSURL(issuer, connectionID string) string {
	return strings.TrimRight(issuer, "/") + "/v1/connections/" + connectionID + "/callback"
}

// ParseIdPMetadata reads the metadata of an identity provider: an EntityDescriptor,
// or an EntitiesDescriptor. entityID selects the entity. If entityID is empty, the
// metadata must have exactly one identity provider. The identity provider must have
// a single sign-on service with the HTTP-Redirect binding and a signing
// certificate. The error does not contain the document.
func ParseIdPMetadata(data []byte, entityID string) (*saml.EntityDescriptor, error) {
	if len(data) > maxSAMLMetadata {
		return nil, errors.New("the metadata is larger than 1 MiB")
	}
	var ed *saml.EntityDescriptor
	var err error
	if entityID == "" {
		ed, err = samlsp.ParseMetadata(data)
	} else {
		ed, err = samlsp.ParseMetadataByEntityID(data, entityID)
	}
	if err != nil {
		if entityID == "" && metadataRoot(data) == "EntitiesDescriptor" {
			return nil, errors.New("the metadata has more than one entity, or no identity provider: give entity_id")
		}
		return nil, errors.New("the metadata is not valid SAML 2.0 metadata of an identity provider with the entity ID")
	}
	if ed.EntityID == "" || len(ed.IDPSSODescriptors) == 0 {
		return nil, errors.New("the metadata has no identity provider")
	}
	if SAMLSSOURL(ed) == "" {
		return nil, errors.New("the identity provider has no single sign-on service with the HTTP-Redirect binding")
	}
	if !hasSigningCertificate(ed) {
		return nil, errors.New("the identity provider has no signing certificate")
	}
	return ed, nil
}

// metadataRoot returns the local name of the root element of a document, or an
// empty string.
func metadataRoot(data []byte) string {
	d := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := d.Token()
		if err != nil {
			return ""
		}
		if start, ok := tok.(xml.StartElement); ok {
			return start.Name.Local
		}
	}
}

// SAMLSSOURL returns the single sign-on service of the identity provider with the
// HTTP-Redirect binding, or an empty string.
func SAMLSSOURL(ed *saml.EntityDescriptor) string {
	sp := saml.ServiceProvider{IDPMetadata: ed}
	return sp.GetSSOBindingLocation(saml.HTTPRedirectBinding)
}

// hasSigningCertificate tells if an IDPSSODescriptor of the entity has a
// certificate for signatures that OathID can read.
func hasSigningCertificate(ed *saml.EntityDescriptor) bool {
	for _, d := range ed.IDPSSODescriptors {
		for _, kd := range d.KeyDescriptors {
			if kd.Use != "" && kd.Use != "signing" {
				continue
			}
			for _, c := range kd.KeyInfo.X509Data.X509Certificates {
				der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(c.Data), ""))
				if err != nil {
					continue
				}
				if _, err := x509.ParseCertificate(der); err == nil {
					return true
				}
			}
		}
	}
	return false
}

// SAML reads the metadata of the identity providers. A process has one instance:
// the metadata documents are public, thus all tenants share the cache.
type SAML struct {
	docs *cache
	// clock is the time of the checks of the assertions. Only a test sets it.
	clock *dsig.Clock
}

// NewSAML makes the SAML part of the connectors.
func NewSAML() *SAML { return &SAML{docs: newCache()} }

// SetClock sets the time of the checks of the assertions. Only a test uses it.
func (s *SAML) SetClock(now time.Time) { s.clock = dsig.NewFakeClockAt(now) }

// samlMetadataMaxAge is the maximum age of a metadata document in the cache. The
// cache keeps only a document that is valid metadata of the identity provider.
const samlMetadataMaxAge = time.Hour

// samlMetadataRefreshAge is the maximum age of a metadata document after a response
// with a signature that the certificates of the document do not verify. The
// identity provider can have a new certificate: OathID reads the document again
// (Refresh), but not more frequently than this time.
const samlMetadataRefreshAge = 5 * time.Minute

// SAMLSP is OathID as the service provider of one connection. It contains the
// private key: do not write it to a log.
type SAMLSP struct {
	sp *saml.ServiceProvider
	// at is the time of the metadata document of the URL, or zero.
	at time.Time
}

// spFor returns the service provider of the connection without the metadata of the
// identity provider. key is the private key (PKCS #8, DER), or nil for the metadata
// of OathID only.
func spFor(issuer string, c *store.Connection, key []byte) (*saml.ServiceProvider, error) {
	cert, err := x509.ParseCertificate(c.Config.SAMLCertificate)
	if err != nil {
		return nil, errors.New("saml: the connection has no valid certificate")
	}
	metadataURL, err := url.Parse(SAMLMetadataURL(issuer, c.ID))
	if err != nil {
		return nil, err
	}
	acsURL, err := url.Parse(samlACSURL(issuer, c.ID))
	if err != nil {
		return nil, err
	}
	sp := &saml.ServiceProvider{
		EntityID:                         metadataURL.String(),
		MetadataURL:                      *metadataURL,
		AcsURL:                           *acsURL,
		Certificate:                      cert,
		SignatureMethod:                  dsig.RSASHA256SignatureMethod,
		AuthnNameIDFormat:                saml.UnspecifiedNameIDFormat,
		AssertionConsumerServiceBindings: []string{saml.HTTPPostBinding},
		// Some identity providers keep a copy of the metadata. A validUntil in the
		// document would stop the sign-in after that time.
		MetadataOmitValidUntil: true,
		RejectSHA1Signatures:   true,
	}
	if key != nil {
		k, err := x509.ParsePKCS8PrivateKey(key)
		if err != nil {
			return nil, errors.New("saml: the private key of the connection is not valid")
		}
		rk, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("saml: the private key of the connection is not an RSA key")
		}
		sp.Key = rk
	}
	return sp, nil
}

// SAMLMetadata returns the metadata of OathID as the service provider of the
// connection (record 0032, item 13).
func SAMLMetadata(issuer string, c *store.Connection) ([]byte, error) {
	sp, err := spFor(issuer, c, nil)
	if err != nil {
		return nil, err
	}
	b, err := xml.MarshalIndent(sp.Metadata(), "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), b...), nil
}

// ServiceProvider returns OathID as the service provider of the connection, with
// the metadata of the identity provider: the document of the connection, or the
// document at its URL. hc makes the request for the URL (the upstream client).
func (s *SAML) ServiceProvider(ctx context.Context, hc *http.Client, issuer string, c *store.Connection, key []byte) (*SAMLSP, error) {
	return s.serviceProvider(ctx, hc, issuer, c, key, samlMetadataMaxAge)
}

// Refresh is ServiceProvider after a response with a signature that the
// certificates of the metadata do not verify (ErrSAMLSignature). It reads the
// document at the metadata URL again if the copy in the cache is older than
// samlMetadataRefreshAge. It returns false if the connection has no metadata URL,
// or if the cache keeps the same copy.
func (s *SAML) Refresh(ctx context.Context, hc *http.Client, issuer string, c *store.Connection, key []byte) (*SAMLSP, bool, error) {
	if c.Config.SAMLMetadataURL == "" {
		return nil, false, nil
	}
	s.docs.mu.Lock()
	before := s.docs.entries[c.Config.SAMLMetadataURL].at
	s.docs.mu.Unlock()
	sp, err := s.serviceProvider(ctx, hc, issuer, c, key, samlMetadataRefreshAge)
	if err != nil || sp.at.Equal(before) {
		return nil, false, err
	}
	return sp, true, nil
}

func (s *SAML) serviceProvider(ctx context.Context, hc *http.Client, issuer string, c *store.Connection, key []byte, maxAge time.Duration) (*SAMLSP, error) {
	sp, err := spFor(issuer, c, key)
	if err != nil {
		return nil, err
	}
	if sp.Key == nil {
		return nil, errors.New("saml: the connection has no private key")
	}
	doc := []byte(c.Config.SAMLMetadataXML)
	var at time.Time
	if c.Config.SAMLMetadataURL != "" {
		if doc, at, err = s.docs.getWith(ctx, c.Config.SAMLMetadataURL, maxAge, func(ctx context.Context, u string) ([]byte, error) {
			b, err := getXML(ctx, hc, u)
			if err != nil {
				return nil, err
			}
			if _, err := ParseIdPMetadata(b, c.Config.SAMLEntityID); err != nil {
				return nil, err
			}
			return b, nil
		}); err != nil {
			return nil, fmt.Errorf("saml: metadata of the identity provider: %w", err)
		}
	}
	ed, err := ParseIdPMetadata(doc, c.Config.SAMLEntityID)
	if err != nil {
		return nil, fmt.Errorf("saml: metadata of the identity provider: %w", err)
	}
	sp.IDPMetadata = ed
	sp.Clock = s.clock
	return &SAMLSP{sp: sp, at: at}, nil
}

// getXML reads a document of a maximum of maxSAMLMetadata bytes.
func getXML(ctx context.Context, hc *http.Client, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, errors.New("the URL is not valid")
	}
	req.Header.Set("Accept", "application/samlmetadata+xml, application/xml, text/xml")
	req.Header.Set("User-Agent", userAgent)
	resp, err := do(hc, req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxSAMLMetadata))
		return nil, statusError(resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxSAMLMetadata+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxSAMLMetadata {
		return nil, errors.New("the metadata is larger than 1 MiB")
	}
	return b, nil
}

// AuthnRequest returns the URL of the identity provider with the signed
// AuthnRequest (HTTP-Redirect binding), and the ID of the request. relayState goes
// back to the callback.
func (s *SAMLSP) AuthnRequest(relayState string) (string, string, error) {
	sso := s.sp.GetSSOBindingLocation(saml.HTTPRedirectBinding)
	req, err := s.sp.MakeAuthenticationRequest(sso, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		return "", "", errors.New("saml: cannot make the AuthnRequest")
	}
	u, err := req.Redirect(relayState, s.sp)
	if err != nil {
		return "", "", errors.New("saml: cannot make the AuthnRequest")
	}
	return u.String(), req.ID, nil
}

// decodeSAMLResponse decodes a SAMLResponse value of the HTTP-POST binding. Some
// identity providers add line breaks to the base64 text.
func decodeSAMLResponse(v string) ([]byte, error) {
	if v == "" || len(v) > MaxSAMLResponse {
		return nil, errors.New("saml: the callback has no valid SAMLResponse")
	}
	b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(v), ""))
	if err != nil {
		return nil, errors.New("saml: the SAMLResponse is not valid base64")
	}
	return b, nil
}

// SAMLInResponseTo returns the InResponseTo of the Response in a SAMLResponse value,
// without a check of the signature. The POST callback compares it with the ID of
// the AuthnRequest of the flow: an IdP-initiated response has no InResponseTo.
func SAMLInResponseTo(v string) (string, bool) {
	b, err := decodeSAMLResponse(v)
	if err != nil {
		return "", false
	}
	d := xml.NewDecoder(bytes.NewReader(b))
	for {
		tok, err := d.Token()
		if err != nil {
			return "", false
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if start.Name.Space != "urn:oasis:names:tc:SAML:2.0:protocol" || start.Name.Local != "Response" {
			return "", false
		}
		for _, a := range start.Attr {
			if a.Name.Space == "" && a.Name.Local == "InResponseTo" && a.Value != "" {
				return a.Value, true
			}
		}
		return "", false
	}
}

// The kinds of the failures of SAMLComplete. The errors contain no value of the
// response.
var (
	errSAMLReplayed = errors.New("saml: the assertion was used before")
	errSAMLUnsigned = fmt.Errorf("saml: the assertion has no signature: %w", saml.ErrInvalidSignature)
	// ErrSAMLSignature tells that a signature of the response does not agree with
	// the certificates of the metadata of the identity provider.
	ErrSAMLSignature = errors.New("saml: the signature does not agree with the metadata of the identity provider")
)

// storeError is an error of the store when it records an assertion ID. The core
// writes it to its log: it contains no value of the response.
type storeError struct{ err error }

func (e storeError) Error() string {
	return "saml: the store cannot record the assertion ID: " + e.err.Error()
}
func (e storeError) Unwrap() error { return e.err }

// samlFailure returns the kind of a failure of crewjam/saml, without the details:
// they can contain values of the response.
func samlFailure(err error) error {
	// crewjam/saml gives an error that it does not export for a response and an
	// assertion without a signature.
	var ire *saml.InvalidResponseError
	if errors.As(err, &ire) && ire.PrivateErr != nil && ire.PrivateErr.Error() == "signature element not present" {
		return errSAMLUnsigned
	}
	var se storeError
	if errors.As(err, &se) {
		return se
	}
	if errors.Is(err, saml.ErrInvalidSignature) && (errors.Is(err, saml.ErrUntrustedCertificate) || errors.Is(err, saml.ErrCertificateNotValidNow)) {
		return fmt.Errorf("%w: %w", ErrSAMLSignature, saml.ErrInvalidSignature)
	}
	for _, k := range []error{saml.ErrAssertionReplayed, saml.ErrRequestIDMismatch, saml.ErrInvalidSignature,
		saml.ErrExpired, saml.ErrNotYetValid, saml.ErrAudienceMismatch, saml.ErrDestinationMismatch,
		saml.ErrIssuerMismatch, saml.ErrDecryptionFailed, saml.ErrUnsupported, saml.ErrMissingElement,
		saml.ErrMalformedMessage} {
		if errors.Is(err, k) {
			if k == saml.ErrAssertionReplayed {
				return errSAMLReplayed
			}
			return fmt.Errorf("saml: the response is not valid: %w", k)
		}
	}
	var bad saml.ErrBadStatus
	if errors.As(err, &bad) {
		return errors.New("saml: the identity provider did not give a success status")
	}
	return errors.New("saml: the response is not valid")
}

// replayCache records the assertion IDs through the function use of the core.
type replayCache func(assertionID string, expires time.Time) (bool, error)

func (f replayCache) Consume(assertionID string, expires time.Time) error {
	if len(assertionID) > maxAssertionID {
		return errors.New("saml: the assertion ID is too long")
	}
	ok, err := f(assertionID, expires)
	if err != nil {
		return storeError{err}
	}
	if !ok {
		return saml.ErrAssertionReplayed
	}
	return nil
}

// Complete examines the SAMLResponse value of the callback and returns the account.
// requestID is the ID of the AuthnRequest of the flow. use records the ID of the
// assertion until its expiry, and returns false for an ID that it recorded before
// (store.UseSAMLAssertion).
//
// The subject of the account is the NameID. A transient NameID changes at each
// sign-in, thus OathID refuses it. The claims are the attributes, with their names:
// a string for one value, else a list of strings. The map of the connection selects
// the traits from them. The account has no amr: SAML 2.0 gives no RFC 8176 values.
func (s *SAMLSP) Complete(samlResponse, requestID string, use func(assertionID string, expires time.Time) (bool, error)) (social.Account, error) {
	b, err := decodeSAMLResponse(samlResponse)
	if err != nil {
		return social.Account{}, err
	}
	if requestID == "" {
		return social.Account{}, errors.New("saml: the flow has no AuthnRequest")
	}
	sp := *s.sp
	sp.ReplayCache = replayCache(use)
	a, err := sp.ParseXMLResponse(b, []string{requestID}, sp.AcsURL)
	if err != nil {
		return social.Account{}, samlFailure(err)
	}
	// crewjam/saml accepts an unsigned assertion in a signed response. OathID asks
	// for a signature of the assertion (WantAssertionsSigned). crewjam/saml
	// validated each signature that the assertion has. The replay record of such
	// an assertion is already in the store: that is correct, because each response
	// of an identity provider has a new assertion ID.
	if a.Signature == nil {
		return social.Account{}, errSAMLUnsigned
	}
	if a.Subject == nil || a.Subject.NameID == nil {
		return social.Account{}, errors.New("saml: the assertion has no NameID")
	}
	nameID := a.Subject.NameID
	if nameID.Format == string(saml.TransientNameIDFormat) {
		return social.Account{}, errors.New("saml: the NameID is transient")
	}
	subject := strings.TrimSpace(nameID.Value)
	if subject == "" || len(subject) > maxSAMLSubject {
		return social.Account{}, errors.New("saml: the NameID is not valid")
	}
	claims := map[string]any{}
	for _, st := range a.AttributeStatements {
		for _, attr := range st.Attributes {
			if attr.Name == "" || len(attr.Name) > 256 {
				continue
			}
			values := make([]any, 0, len(attr.Values))
			for _, v := range attr.Values {
				values = append(values, v.Value)
			}
			switch len(values) {
			case 0:
			case 1:
				claims[attr.Name] = values[0]
			default:
				claims[attr.Name] = values
			}
		}
	}
	return social.Account{Subject: subject, Claims: claims}, nil
}
