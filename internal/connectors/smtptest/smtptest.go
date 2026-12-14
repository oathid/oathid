// Package smtptest is an SMTP server for tests. It keeps each received email in
// memory. It has no TLS.
package smtptest

import (
	"bufio"
	"encoding/base64"
	"io"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"testing"
)

// Message is one received email.
type Message struct {
	// From is the address of MAIL FROM.
	From string
	// To are the addresses of RCPT TO.
	To []string
	// Data is the email in the Internet Message Format, with CRLF line ends.
	Data string
	// Auth is the decoded value of AUTH PLAIN, or an empty string.
	Auth string
}

// Server is an SMTP server on a port of 127.0.0.1.
type Server struct {
	ln net.Listener

	mu   sync.Mutex
	msgs []Message
	// rejectRcpt is the reply to RCPT TO, or an empty string for "250".
	rejectRcpt string
}

// New starts a server. The cleanup of the test stops it.
func New(t testing.TB) *Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{ln: ln}
	go s.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

// URL returns the URL of the server for OATHID_SMTP_URL.
func (s *Server) URL() string { return "smtp://" + s.ln.Addr().String() }

// RejectRecipients makes the server refuse each RCPT TO with the reply, for
// example "550 5.1.1 <ada@example.com>: unknown user".
func (s *Server) RejectRecipients(reply string) {
	s.mu.Lock()
	s.rejectRcpt = reply
	s.mu.Unlock()
}

// Messages returns the received emails.
func (s *Server) Messages() []Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Message(nil), s.msgs...)
}

func (s *Server) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	r := textproto.NewReader(bufio.NewReader(c))
	w := bufio.NewWriter(c)
	reply := func(lines ...string) bool {
		for _, l := range lines {
			if _, err := w.WriteString(l + "\r\n"); err != nil {
				return false
			}
		}
		return w.Flush() == nil
	}
	if !reply("220 smtptest ESMTP") {
		return
	}
	var m Message
	for {
		line, err := r.ReadLine()
		if err != nil {
			return
		}
		verb, arg, _ := strings.Cut(line, " ")
		switch strings.ToUpper(verb) {
		case "EHLO":
			reply("250-smtptest", "250-8BITMIME", "250 AUTH PLAIN")
		case "HELO", "NOOP":
			reply("250 OK")
		case "RSET":
			m = Message{}
			reply("250 OK")
		case "AUTH":
			mech, data, _ := strings.Cut(arg, " ")
			b, err := base64.StdEncoding.DecodeString(data)
			if !strings.EqualFold(mech, "PLAIN") || err != nil {
				reply("504 5.5.4 unknown mechanism")
				continue
			}
			m.Auth = string(b)
			reply("235 2.7.0 OK")
		case "MAIL":
			m.From = address(arg)
			reply("250 OK")
		case "RCPT":
			s.mu.Lock()
			reject := s.rejectRcpt
			s.mu.Unlock()
			if reject != "" {
				reply(reject)
				continue
			}
			m.To = append(m.To, address(arg))
			reply("250 OK")
		case "DATA":
			reply("354 send the data")
			data, err := io.ReadAll(r.DotReader())
			if err != nil {
				return
			}
			// The dot reader gives LF line ends. Give the CRLF form again.
			m.Data = strings.ReplaceAll(string(data), "\n", "\r\n")
			s.mu.Lock()
			s.msgs = append(s.msgs, m)
			s.mu.Unlock()
			m = Message{Auth: m.Auth}
			reply("250 OK")
		case "QUIT":
			reply("221 bye")
			return
		default:
			reply("502 5.5.2 not implemented")
		}
	}
}

// address returns the address in "FROM:<a@example.com>" or "TO:<a@example.com>".
func address(arg string) string {
	if i := strings.Index(arg, "<"); i >= 0 {
		if j := strings.Index(arg[i:], ">"); j >= 0 {
			return arg[i+1 : i+j]
		}
	}
	return arg
}
