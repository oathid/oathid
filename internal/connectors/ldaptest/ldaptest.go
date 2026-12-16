// Package ldaptest is an LDAP server for tests. It keeps its entries in memory and
// knows the operations of the module directory.ldap: the simple bind, the search
// with the paged results control (RFC 2696), StartTLS and the unbind. It listens on
// a port of 127.0.0.1, with LDAPS, with StartTLS or without TLS.
package ldaptest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// Mode is the transport of the server.
type Mode int

const (
	// LDAPS: TLS from the start of each connection (ldaps://).
	LDAPS Mode = iota
	// StartTLS: a connection without TLS that must start TLS with the StartTLS
	// operation before a different operation (ldap:// with StartTLS).
	StartTLS
	// Plain: a connection without TLS. The server refuses StartTLS.
	Plain
)

// String returns the name of the mode.
func (m Mode) String() string {
	switch m {
	case LDAPS:
		return "LDAPS"
	case StartTLS:
		return "StartTLS"
	}
	return "Plain"
}

// Entry is one entry of the directory.
type Entry struct {
	DN string
	// Attributes are the attributes of the entry. The names have no fixed case.
	Attributes map[string][]string
	// Password is the password of a simple bind with the DN. An entry without a
	// password cannot bind.
	Password string
}

// Bind is one bind that the server received.
type Bind struct {
	DN string
	// Empty tells that the password was empty.
	Empty bool
	// OK tells that the bind passed.
	OK bool
	// TLS tells that the connection had TLS.
	TLS bool
}

// Server is an LDAP server on a port of 127.0.0.1.
type Server struct {
	ln   net.Listener
	mode Mode
	tls  *tls.Config
	ca   string

	mu       sync.Mutex
	entries  []Entry
	binds    []Bind
	filters  []string
	searches int
	conns    int
}

// New starts a server with the entries. The cleanup of the test stops it.
func New(t testing.TB, mode Mode, entries ...Entry) *Server {
	t.Helper()
	ca, cert := certificates(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{mode: mode, ca: ca, entries: entries,
		tls: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
	s.ln = ln
	if mode == LDAPS {
		s.ln = tls.NewListener(ln, s.tls)
	}
	go s.serve()
	t.Cleanup(func() { _ = s.ln.Close() })
	return s
}

// URL returns the URL of the server: ldaps:// for LDAPS, else ldap://.
func (s *Server) URL() string {
	if s.mode == LDAPS {
		return "ldaps://" + s.ln.Addr().String()
	}
	return "ldap://" + s.ln.Addr().String()
}

// Port returns the port of the server.
func (s *Server) Port() int { return s.ln.Addr().(*net.TCPAddr).Port }

// CAPEM returns the CA certificate of the server in PEM. The certificate of the
// server has the names 127.0.0.1 and localhost.
func (s *Server) CAPEM() string { return s.ca }

// Binds returns the binds that the server received.
func (s *Server) Binds() []Bind {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Bind(nil), s.binds...)
}

// Filters returns the filters of the searches that the server received, as text.
func (s *Server) Filters() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.filters...)
}

// Searches returns the number of search operations, one for each page.
func (s *Server) Searches() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.searches
}

// Connections returns the number of connections that the server accepted.
func (s *Server) Connections() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns
}

func (s *Server) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns++
		s.mu.Unlock()
		go s.handle(c)
	}
}

// The tags of the protocol operations (RFC 4511).
const (
	opBindRequest      = ldap.ApplicationBindRequest
	opBindResponse     = ldap.ApplicationBindResponse
	opUnbindRequest    = ldap.ApplicationUnbindRequest
	opSearchRequest    = ldap.ApplicationSearchRequest
	opSearchEntry      = ldap.ApplicationSearchResultEntry
	opSearchDone       = ldap.ApplicationSearchResultDone
	opExtendedRequest  = ldap.ApplicationExtendedRequest
	opExtendedResponse = ldap.ApplicationExtendedResponse
)

// oidStartTLS is the name of the StartTLS operation (RFC 4511, section 4.14).
const oidStartTLS = "1.3.6.1.4.1.1466.20037"

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	_, secure := c.(*tls.Conn)
	for {
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		p, err := ber.ReadPacket(c)
		if err != nil || len(p.Children) < 2 {
			return
		}
		msgID := p.Children[0].Value
		op := p.Children[1]
		var controls []*ber.Packet
		if len(p.Children) > 2 {
			controls = p.Children[2].Children
		}
		if s.mode == StartTLS && !secure && op.Tag != opExtendedRequest && op.Tag != opUnbindRequest {
			// The server needs TLS before each operation.
			s.write(c, msgID, result(responseTag(op.Tag), ldap.LDAPResultConfidentialityRequired), nil)
			continue
		}
		switch op.Tag {
		case opUnbindRequest:
			return
		case opBindRequest:
			s.bind(c, msgID, op, secure)
		case opSearchRequest:
			s.search(c, msgID, op, controls)
		case opExtendedRequest:
			name := ""
			if len(op.Children) > 0 {
				name = string(op.Children[0].Data.Bytes())
			}
			if name != oidStartTLS || s.mode != StartTLS || secure {
				s.write(c, msgID, result(opExtendedResponse, ldap.LDAPResultProtocolError), nil)
				continue
			}
			s.write(c, msgID, result(opExtendedResponse, ldap.LDAPResultSuccess), nil)
			tc := tls.Server(c, s.tls)
			if tc.Handshake() != nil {
				return
			}
			c, secure = tc, true
		default:
			s.write(c, msgID, result(responseTag(op.Tag), ldap.LDAPResultUnwillingToPerform), nil)
		}
	}
}

// responseTag returns the tag of the response of a request.
func responseTag(req ber.Tag) ber.Tag {
	switch req {
	case opBindRequest:
		return opBindResponse
	case opSearchRequest:
		return opSearchDone
	}
	return opExtendedResponse
}

// result returns an LDAPResult with the tag and the result code.
func result(tag ber.Tag, code uint16) *ber.Packet {
	r := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "result")
	r.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(code), "resultCode"))
	r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
	r.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnosticMessage"))
	return r
}

// write sends one LDAP message.
func (s *Server) write(c net.Conn, msgID any, op *ber.Packet, controls []ldap.Control) {
	p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAPMessage")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, msgID, "messageID"))
	p.AppendChild(op)
	if len(controls) > 0 {
		cs := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "controls")
		for _, ctrl := range controls {
			cs.AppendChild(ctrl.Encode())
		}
		p.AppendChild(cs)
	}
	_, _ = c.Write(p.Bytes())
}

// bind does a simple bind. A bind with a DN and an empty password is an
// unauthenticated bind (RFC 4513, section 5.1.2): the server accepts it, as some
// servers do.
func (s *Server) bind(c net.Conn, msgID any, op *ber.Packet, secure bool) {
	if len(op.Children) < 3 || op.Children[2].Tag != 0 {
		s.write(c, msgID, result(opBindResponse, ldap.LDAPResultAuthMethodNotSupported), nil)
		return
	}
	dn := string(op.Children[1].Data.Bytes())
	pw := string(op.Children[2].Data.Bytes())
	ok := pw == "" && dn != ""
	s.mu.Lock()
	for _, e := range s.entries {
		if strings.EqualFold(e.DN, dn) && e.Password != "" && e.Password == pw {
			ok = true
		}
	}
	s.binds = append(s.binds, Bind{DN: dn, Empty: pw == "", OK: ok, TLS: secure})
	s.mu.Unlock()
	code := uint16(ldap.LDAPResultSuccess)
	if !ok {
		code = ldap.LDAPResultInvalidCredentials
	}
	s.write(c, msgID, result(opBindResponse, code), nil)
}

// search returns the entries under the base DN that agree with the filter. With the
// paged results control, it returns one page, and the cookie is the offset of the
// next page.
func (s *Server) search(c net.Conn, msgID any, op *ber.Packet, controls []*ber.Packet) {
	if len(op.Children) < 8 {
		s.write(c, msgID, result(opSearchDone, ldap.LDAPResultProtocolError), nil)
		return
	}
	base := string(op.Children[0].Data.Bytes())
	sizeLimit, _ := op.Children[3].Value.(int64)
	filter := op.Children[6]
	var attrs []string
	for _, a := range op.Children[7].Children {
		attrs = append(attrs, string(a.Data.Bytes()))
	}
	text, _ := ldap.DecompileFilter(filter)
	var paging *ldap.ControlPaging
	for _, cp := range controls {
		if ctrl, err := ldap.DecodeControl(cp); err == nil {
			if pc, ok := ctrl.(*ldap.ControlPaging); ok {
				paging = pc
			}
		}
	}
	s.mu.Lock()
	s.filters = append(s.filters, text)
	s.searches++
	var found []Entry
	for _, e := range s.entries {
		if under(e.DN, base) && match(filter, e) {
			found = append(found, e)
		}
	}
	s.mu.Unlock()

	code := uint16(ldap.LDAPResultSuccess)
	var out []ldap.Control
	if paging != nil {
		offset, _ := strconv.Atoi(string(paging.Cookie))
		if paging.PagingSize == 0 || offset > len(found) {
			s.write(c, msgID, result(opSearchDone, code), nil)
			return
		}
		end := min(offset+int(paging.PagingSize), len(found))
		next := ldap.NewControlPaging(0)
		if end < len(found) {
			next.SetCookie([]byte(strconv.Itoa(end)))
		}
		out = append(out, next)
		found = found[offset:end]
	}
	if sizeLimit > 0 && int64(len(found)) > sizeLimit {
		found, code = found[:sizeLimit], ldap.LDAPResultSizeLimitExceeded
	}
	for _, e := range found {
		s.write(c, msgID, entryPacket(e, attrs), nil)
	}
	s.write(c, msgID, result(opSearchDone, code), out)
}

// entryPacket returns the SearchResultEntry of the entry with the attributes. No
// attributes give all the attributes.
func entryPacket(e Entry, attrs []string) *ber.Packet {
	p := ber.Encode(ber.ClassApplication, ber.TypeConstructed, opSearchEntry, nil, "entry")
	p.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, e.DN, "objectName"))
	list := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attributes")
	for name, vals := range e.Attributes {
		if len(attrs) > 0 && !containsFold(attrs, name) {
			continue
		}
		a := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attribute")
		a.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, "type"))
		set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "vals")
		for _, v := range vals {
			set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, "value"))
		}
		a.AppendChild(set)
		list.AppendChild(a)
	}
	p.AppendChild(list)
	return p
}

func containsFold(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

// under tells if the DN is the base DN or under it.
func under(dn, base string) bool {
	dn, base = strings.ToLower(dn), strings.ToLower(base)
	return base == "" || dn == base || strings.HasSuffix(dn, ","+base)
}

// The tags of the filter choices (RFC 4511, section 4.5.1).
const (
	filterAnd      = 0
	filterOr       = 1
	filterNot      = 2
	filterEquality = 3
	filterPresent  = 7
)

// match evaluates the filter for the entry: and, or, not, equality and present. The
// comparison of a value ignores the case. A different choice never agrees.
func match(f *ber.Packet, e Entry) bool {
	switch f.Tag {
	case filterAnd:
		for _, c := range f.Children {
			if !match(c, e) {
				return false
			}
		}
		return true
	case filterOr:
		for _, c := range f.Children {
			if match(c, e) {
				return true
			}
		}
		return false
	case filterNot:
		return len(f.Children) == 1 && !match(f.Children[0], e)
	case filterEquality:
		if len(f.Children) != 2 {
			return false
		}
		name, want := string(f.Children[0].Data.Bytes()), string(f.Children[1].Data.Bytes())
		for _, v := range values(e, name) {
			if strings.EqualFold(v, want) {
				return true
			}
		}
		return false
	case filterPresent:
		name := string(f.Data.Bytes())
		return strings.EqualFold(name, "objectClass") || len(values(e, name)) > 0
	}
	return false
}

// values returns the values of an attribute of the entry. The name has no fixed
// case.
func values(e Entry, name string) []string {
	for k, v := range e.Attributes {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return nil
}

// certificates makes a CA and a server certificate for 127.0.0.1 and localhost. It
// returns the CA certificate in PEM and the server certificate with its key.
func certificates(t testing.TB) (string, tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ldaptest CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), DNSNames: []string{"localhost"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	return ca, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
