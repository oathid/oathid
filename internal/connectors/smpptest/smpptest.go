// Package smpptest is an SMPP 3.4 server (an SMSC) for tests. It accepts
// bind_transmitter, submit_sm, enquire_link and unbind, and keeps each bind and each
// message in memory. Its parser of the PDUs is independent of the client of the
// module sms.smpp.
package smpptest

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
)

// The command IDs of SMPP 3.4 that the server uses.
const (
	GenericNack         = 0x80000000
	BindTransmitter     = 0x00000002
	BindTransmitterResp = 0x80000002
	SubmitSM            = 0x00000004
	SubmitSMResp        = 0x80000004
	Unbind              = 0x00000006
	UnbindResp          = 0x80000006
	EnquireLink         = 0x00000015
	EnquireLinkResp     = 0x80000015
)

// Bind is one received bind_transmitter.
type Bind struct {
	SystemID         string
	Password         string
	SystemType       string
	InterfaceVersion byte
}

// Message is one received submit_sm.
type Message struct {
	SourceTON, SourceNPI byte
	SourceAddr           string
	DestTON, DestNPI     byte
	DestAddr             string
	RegisteredDelivery   byte
	DataCoding           byte
	// ShortMessage is the short_message field.
	ShortMessage []byte
	// Payload is the value of the TLV message_payload (0x0424), or nil.
	Payload []byte
}

// Server is an SMSC on a port of 127.0.0.1.
type Server struct {
	ln net.Listener

	mu       sync.Mutex
	binds    []Bind
	msgs     []Message
	unbinds  int
	enquires int
	// bindStatus is the command_status of bind_transmitter_resp.
	bindStatus uint32
	// submitStatus is the command_status of submit_sm_resp.
	submitStatus uint32
	// enquireFirst makes the server send enquire_link before each response.
	enquireFirst bool
	// ignoreUnbind makes the server send no unbind_resp.
	ignoreUnbind bool
	// nackSubmit makes the server send generic_nack with the sequence number 0
	// after each submit_sm.
	nackSubmit bool
}

// New starts a server without TLS. The cleanup of the test stops it.
func New(t testing.TB) *Server { return start(t, nil) }

// NewTLS starts a server with TLS and the certificate. The cleanup of the test
// stops it.
func NewTLS(t testing.TB, cert tls.Certificate) *Server {
	return start(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
}

func start(t testing.TB, tc *tls.Config) *Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if tc != nil {
		ln = tls.NewListener(ln, tc)
	}
	s := &Server{ln: ln}
	go s.serve()
	t.Cleanup(func() { ln.Close() })
	return s
}

// Host returns the IP address of the server.
func (s *Server) Host() string { return s.ln.Addr().(*net.TCPAddr).IP.String() }

// Port returns the port of the server.
func (s *Server) Port() int { return s.ln.Addr().(*net.TCPAddr).Port }

// Addr returns the address of the server as "host:port".
func (s *Server) Addr() string { return net.JoinHostPort(s.Host(), strconv.Itoa(s.Port())) }

// SetBindStatus sets the command_status of each bind_transmitter_resp.
func (s *Server) SetBindStatus(st uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bindStatus = st
}

// SetSubmitStatus sets the command_status of each submit_sm_resp.
func (s *Server) SetSubmitStatus(st uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.submitStatus = st
}

// SetEnquireFirst makes the server send enquire_link before each response.
func (s *Server) SetEnquireFirst(v bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enquireFirst = v
}

// SetIgnoreUnbind makes the server send no unbind_resp. The connection stays open.
func (s *Server) SetIgnoreUnbind(v bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ignoreUnbind = v
}

// SetNackSubmit makes the server send generic_nack with the sequence number 0 after
// each submit_sm. An SMSC that cannot read the header of a PDU does this.
func (s *Server) SetNackSubmit(v bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nackSubmit = v
}

// Binds returns the received binds.
func (s *Server) Binds() []Bind {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Bind(nil), s.binds...)
}

// Messages returns the received messages.
func (s *Server) Messages() []Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Message(nil), s.msgs...)
}

// Unbinds returns the number of received unbind PDUs.
func (s *Server) Unbinds() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.unbinds
}

// EnquireLinkResponses returns the number of enquire_link_resp PDUs that the server
// received.
func (s *Server) EnquireLinkResponses() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enquires
}

func (s *Server) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.session(c)
	}
}

type pdu struct {
	id, status, seq uint32
	body            []byte
}

func readPDU(r io.Reader) (pdu, error) {
	var h [16]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return pdu{}, err
	}
	n := binary.BigEndian.Uint32(h[:4])
	if n < 16 || n > 1<<16 {
		return pdu{}, fmt.Errorf("command_length %d", n)
	}
	p := pdu{id: binary.BigEndian.Uint32(h[4:8]), status: binary.BigEndian.Uint32(h[8:12]), seq: binary.BigEndian.Uint32(h[12:16])}
	p.body = make([]byte, n-16)
	_, err := io.ReadFull(r, p.body)
	return p, err
}

func writePDU(w io.Writer, id, status, seq uint32, body []byte) error {
	var h [16]byte
	binary.BigEndian.PutUint32(h[:4], uint32(16+len(body)))
	binary.BigEndian.PutUint32(h[4:8], id)
	binary.BigEndian.PutUint32(h[8:12], status)
	binary.BigEndian.PutUint32(h[12:16], seq)
	_, err := w.Write(append(h[:], body...))
	return err
}

// fields reads the fields of a PDU body.
type fields struct {
	b   []byte
	err error
}

func (f *fields) cstr(max int) string {
	if f.err != nil {
		return ""
	}
	i := bytes.IndexByte(f.b, 0)
	if i < 0 || i+1 > max {
		f.err = errors.New("C-Octet String without NUL or too long")
		return ""
	}
	s := string(f.b[:i])
	f.b = f.b[i+1:]
	return s
}

func (f *fields) byte1() byte {
	if f.err != nil {
		return 0
	}
	if len(f.b) < 1 {
		f.err = errors.New("the body is too short")
		return 0
	}
	v := f.b[0]
	f.b = f.b[1:]
	return v
}

func (f *fields) octets(n int) []byte {
	if f.err != nil {
		return nil
	}
	if len(f.b) < n {
		f.err = errors.New("the body is too short")
		return nil
	}
	v := append([]byte(nil), f.b[:n]...)
	f.b = f.b[n:]
	return v
}

func (s *Server) session(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	var seq uint32 = 1000
	for {
		p, err := readPDU(r)
		if err != nil {
			return
		}
		s.mu.Lock()
		enquire := s.enquireFirst
		s.mu.Unlock()
		if enquire && (p.id == BindTransmitter || p.id == SubmitSM) {
			seq++
			if writePDU(c, EnquireLink, 0, seq, nil) != nil {
				return
			}
		}
		switch p.id {
		case BindTransmitter:
			f := &fields{b: p.body}
			b := Bind{SystemID: f.cstr(16), Password: f.cstr(65), SystemType: f.cstr(13), InterfaceVersion: f.byte1()}
			f.byte1()
			f.byte1()
			f.cstr(41)
			if f.err != nil || len(f.b) != 0 {
				_ = writePDU(c, GenericNack, 0x00000002, p.seq, nil)
				return
			}
			s.mu.Lock()
			s.binds = append(s.binds, b)
			st := s.bindStatus
			s.mu.Unlock()
			body := []byte(nil)
			if st == 0 {
				body = append([]byte("SMSC"), 0)
			}
			if writePDU(c, BindTransmitterResp, st, p.seq, body) != nil {
				return
			}
		case SubmitSM:
			s.mu.Lock()
			nack := s.nackSubmit
			s.mu.Unlock()
			if nack {
				if writePDU(c, GenericNack, 0x00000002, 0, nil) != nil {
					return
				}
				continue
			}
			f := &fields{b: p.body}
			var m Message
			f.cstr(6) // service_type
			m.SourceTON, m.SourceNPI, m.SourceAddr = f.byte1(), f.byte1(), f.cstr(21)
			m.DestTON, m.DestNPI, m.DestAddr = f.byte1(), f.byte1(), f.cstr(21)
			f.byte1() // esm_class
			f.byte1() // protocol_id
			f.byte1() // priority_flag
			f.cstr(17)
			f.cstr(17)
			m.RegisteredDelivery = f.byte1()
			f.byte1() // replace_if_present_flag
			m.DataCoding = f.byte1()
			f.byte1() // sm_default_msg_id
			m.ShortMessage = f.octets(int(f.byte1()))
			for f.err == nil && len(f.b) > 0 {
				hdr := f.octets(4)
				if f.err != nil {
					break
				}
				tag, n := binary.BigEndian.Uint16(hdr[:2]), binary.BigEndian.Uint16(hdr[2:])
				v := f.octets(int(n))
				if tag == 0x0424 {
					m.Payload = v
				}
			}
			if f.err != nil {
				_ = writePDU(c, GenericNack, 0x00000002, p.seq, nil)
				return
			}
			s.mu.Lock()
			s.msgs = append(s.msgs, m)
			st := s.submitStatus
			s.mu.Unlock()
			body := []byte(nil)
			if st == 0 {
				body = append([]byte("msg-"+strconv.Itoa(len(s.Messages()))), 0)
			}
			if writePDU(c, SubmitSMResp, st, p.seq, body) != nil {
				return
			}
		case Unbind:
			s.mu.Lock()
			s.unbinds++
			ignore := s.ignoreUnbind
			s.mu.Unlock()
			if ignore {
				continue
			}
			_ = writePDU(c, UnbindResp, 0, p.seq, nil)
			return
		case EnquireLinkResp:
			s.mu.Lock()
			s.enquires++
			s.mu.Unlock()
		case EnquireLink:
			if writePDU(c, EnquireLinkResp, 0, p.seq, nil) != nil {
				return
			}
		default:
			if writePDU(c, GenericNack, 0x00000003, p.seq, nil) != nil {
				return
			}
		}
	}
}
