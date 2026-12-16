package connectors

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/smtp"
	"net/textproto"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/oathid/oathid/ext/email"
	"github.com/oathid/oathid/module"
)

func init() {
	module.Register(module.EmailSenderV1, module.Info[email.Sender]{
		ID:      EmailSMTP,
		CoreAPI: module.CoreAPIv1_2,
		New:     newSMTP,
		Name:    "SMTP",
	})
}

// ErrNoEmailSender tells that email.smtp has no SMTP server and no console.
var ErrNoEmailSender = errors.New("connectors: OATHID_SMTP_URL is not set")

func newSMTP(c module.Context) (email.Sender, error) {
	cfg, ok := c.Value(configKey{}).(Config)
	if !ok {
		return nil, errors.New("the core gave no configuration")
	}
	return &smtpSender{cfg: cfg}, nil
}

// smtpSender is the built-in module email.smtp. It has no configuration for a
// tenant.
type smtpSender struct {
	cfg Config
	// mu makes sure that two emails on the console do not mix.
	mu sync.Mutex
}

func (s *smtpSender) Send(ctx context.Context, m email.Message) error {
	switch {
	case s.cfg.SMTPURL != "":
		return sendSMTP(ctx, s.cfg.SMTPURL, m)
	case s.cfg.ConsoleEmail:
		s.mu.Lock()
		defer s.mu.Unlock()
		_, err := fmt.Fprintf(s.cfg.Out, "\n=== oathid dev email ===\nTo: %s\nSubject: %s\n\n%s\n=== code: %s ===\n\n",
			m.To, m.Subject, m.Text, codeFrom(ctx))
		return err
	default:
		return ErrNoEmailSender
	}
}

// defaultFrom is the sender of an email of a tenant without email_from.
const defaultFrom = "OathID <no-reply@localhost>"

// sendSMTP sends an email through the SMTP server of the URL: smtp://host:port
// (STARTTLS if the server offers it) or smtps://host:port (TLS). A user and a
// password in the URL enable PLAIN authentication.
func sendSMTP(ctx context.Context, rawURL string, m email.Message) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		// The error of url.Parse contains the URL, and thus the password.
		return errors.New("OATHID_SMTP_URL is not a valid URL")
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "25"
		if u.Scheme == "smtps" {
			port = "465"
		}
	}
	addr := net.JoinHostPort(host, port)
	from := m.From
	if from == "" {
		from = defaultFrom
	}
	fromAddr := from
	if i := strings.LastIndex(from, "<"); i >= 0 {
		fromAddr = strings.TrimSuffix(from[i+1:], ">")
	}
	if strings.ContainsAny(m.To+m.Subject+from, "\r\n") {
		return errors.New("the email has a line break in a header")
	}
	msg, err := message(from, m)
	if err != nil {
		return err
	}
	var auth smtp.Auth
	if u.User != nil {
		pw, _ := u.User.Password()
		auth = smtp.PlainAuth("", u.User.Username(), pw, host)
	}
	ctx, cancel := context.WithTimeoutCause(ctx, smtpTimeout, errSMTPTimeout)
	defer cancel()
	err = sendMail(ctx, addr, host, u.Scheme == "smtps", auth, fromAddr, m.To, msg)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		// The deadline of the connection is the deadline of the context. The context
		// ends at the same time.
		<-ctx.Done()
	}
	if err != nil && ctx.Err() != nil {
		// The context ended, and the connection is closed: give the cause.
		return context.Cause(ctx)
	}
	return withoutReply(err)
}

// smtpTimeout is the maximum time of one email: the connection, the commands and
// the data.
const smtpTimeout = 15 * time.Second

// errSMTPTimeout is the error of an email after smtpTimeout.
var errSMTPTimeout = errors.New("the SMTP server did not answer in 15 s")

// sendMail sends one email on a new connection to addr. tlsDirect is true for smtps:
// TLS from the start. If tlsDirect is false, the client uses STARTTLS if the server
// offers it. The
// context controls the connection: the dial uses it, the connection has its
// deadline, and the end of the context closes the connection. Thus no part of the
// email continues after sendMail returns.
func sendMail(ctx context.Context, addr, host string, tlsDirect bool, auth smtp.Auth, from, to string, msg []byte) error {
	tlsConfig := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	var conn net.Conn
	var err error
	if tlsDirect {
		conn, err = (&tls.Dialer{Config: tlsConfig}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer c.Close()
	if !tlsDirect {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(tlsConfig); err != nil {
				return err
			}
		}
	}
	if auth != nil {
		if ok, _ := c.Extension("AUTH"); !ok {
			return errors.New("the SMTP server does not support AUTH")
		}
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	wc, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := wc.Write(msg); err != nil {
		return err
	}
	if err := wc.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// withoutReply removes the text of a reply of the SMTP server from the error. The
// text can contain the address of the recipient, and the core writes the error to
// its log. The status code stays.
func withoutReply(err error) error {
	var te *textproto.Error
	if errors.As(err, &te) {
		return fmt.Errorf("the SMTP server refused the email: status %d", te.Code)
	}
	return err
}

// crlf changes each line end of the text to CRLF.
func crlf(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")
}

// message makes the email in the Internet Message Format. An email with an HTML
// body has the type multipart/alternative, with the plain text first.
func message(from string, m email.Message) ([]byte, error) {
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\n",
		from, m.To, m.Subject, time.Now().UTC().Format(time.RFC1123Z))
	if m.HTML == "" {
		fmt.Fprintf(&b, "Content-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n", crlf(m.Text))
		return b.Bytes(), nil
	}
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for _, p := range []struct{ typ, text string }{
		{"text/plain; charset=utf-8", m.Text},
		{"text/html; charset=utf-8", m.HTML},
	} {
		w, err := mw.CreatePart(textproto.MIMEHeader{"Content-Type": {p.typ}})
		if err != nil {
			return nil, err
		}
		if _, err := io.WriteString(w, crlf(p.text)+"\r\n"); err != nil {
			return nil, err
		}
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}
	fmt.Fprintf(&b, "Content-Type: multipart/alternative; boundary=%q\r\n\r\n", mw.Boundary())
	b.Write(body.Bytes())
	return b.Bytes(), nil
}
