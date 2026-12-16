package connectors_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/oathid/oathid/ext/email"
	"github.com/oathid/oathid/ext/sms"
	"github.com/oathid/oathid/internal/connectors"
	"github.com/oathid/oathid/internal/connectors/smtptest"
	"github.com/oathid/oathid/module"
)

func smtpSender(t *testing.T, cfg connectors.Config) email.Sender {
	t.Helper()
	s, err := connectors.NewSet(cfg).Email(connectors.EmailSMTP)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// The built-in modules are in the catalog with their interfaces.
func TestBuiltinModules(t *testing.T) {
	if e, ok := module.Get(connectors.EmailSMTP); !ok || e.Interface != "email.Sender/v1" {
		t.Fatalf("email.smtp: %+v %v", e, ok)
	}
	if e, ok := module.Get(connectors.SMSConsole); !ok || e.Interface != "sms.Sender/v1" {
		t.Fatalf("sms.console: %+v %v", e, ok)
	}
	if got := module.Builtin(module.SlotEmailSender); got != connectors.EmailSMTP {
		t.Fatalf("built-in module of email.sender: %q", got)
	}
	if got := module.Builtin(module.SlotSMSProvider); got != "" {
		t.Fatalf("built-in module of sms.provider: %q", got)
	}
}

// email.smtp sends a text email through the SMTP server of OATHID_SMTP_URL, with the
// same message as the SMTP sender of release 0.1.
func TestSMTPSendsText(t *testing.T) {
	srv := smtptest.New(t)
	s := smtpSender(t, connectors.Config{SMTPURL: srv.URL()})
	err := s.Send(context.Background(), email.Message{
		TenantID: "ten_1", From: "Acme <no-reply@acme.example>", To: "ada@example.com",
		Subject: "Your OathID code", Text: "Your code is 123456.\nIt expires in 10 minutes.", Kind: "code",
	})
	if err != nil {
		t.Fatal(err)
	}
	msgs := srv.Messages()
	if len(msgs) != 1 || msgs[0].From != "no-reply@acme.example" || len(msgs[0].To) != 1 || msgs[0].To[0] != "ada@example.com" {
		t.Fatalf("messages %+v", msgs)
	}
	m, err := mail.ReadMessage(strings.NewReader(msgs[0].Data))
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{
		"From": "Acme <no-reply@acme.example>", "To": "ada@example.com", "Subject": "Your OathID code",
		"Mime-Version": "1.0", "Content-Type": "text/plain; charset=utf-8",
	} {
		if got := m.Header.Get(k); got != want {
			t.Errorf("%s: %q, want %q", k, got, want)
		}
	}
	if _, err := m.Header.Date(); err != nil {
		t.Errorf("Date: %v", err)
	}
	body, _ := io.ReadAll(m.Body)
	if string(body) != "Your code is 123456.\r\nIt expires in 10 minutes.\r\n" {
		t.Fatalf("body %q", body)
	}
}

// A tenant without email_from gets the default sender. A user and a password in the
// URL enable PLAIN authentication.
func TestSMTPDefaultSenderAndAuth(t *testing.T) {
	srv := smtptest.New(t)
	u := strings.Replace(srv.URL(), "smtp://", "smtp://mailer:s3cret@", 1)
	s := smtpSender(t, connectors.Config{SMTPURL: u})
	if err := s.Send(context.Background(), email.Message{To: "ada@example.com", Subject: "s", Text: "t"}); err != nil {
		t.Fatal(err)
	}
	msgs := srv.Messages()
	if len(msgs) != 1 || msgs[0].From != "no-reply@localhost" || msgs[0].Auth != "\x00mailer\x00s3cret" {
		t.Fatalf("messages %+v", msgs)
	}
	if !strings.Contains(msgs[0].Data, "From: OathID <no-reply@localhost>\r\n") {
		t.Fatalf("data %q", msgs[0].Data)
	}
}

// An email with an HTML body has the type multipart/alternative: the plain text
// first, then the HTML.
func TestSMTPSendsHTML(t *testing.T) {
	srv := smtptest.New(t)
	s := smtpSender(t, connectors.Config{SMTPURL: srv.URL()})
	if err := s.Send(context.Background(), email.Message{To: "ada@example.com", Subject: "s", Text: "plain", HTML: "<p>html</p>"}); err != nil {
		t.Fatal(err)
	}
	m, err := mail.ReadMessage(strings.NewReader(srv.Messages()[0].Data))
	if err != nil {
		t.Fatal(err)
	}
	mt, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/alternative" {
		t.Fatalf("Content-Type %q: %v", m.Header.Get("Content-Type"), err)
	}
	r := multipart.NewReader(m.Body, params["boundary"])
	for _, want := range []struct{ typ, body string }{{"text/plain; charset=utf-8", "plain\r\n"}, {"text/html; charset=utf-8", "<p>html</p>\r\n"}} {
		p, err := r.NextPart()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(p)
		if p.Header.Get("Content-Type") != want.typ || string(b) != want.body {
			t.Fatalf("part %q %q, want %q %q", p.Header.Get("Content-Type"), b, want.typ, want.body)
		}
	}
	if _, err := r.NextPart(); err != io.EOF {
		t.Fatalf("a third part: %v", err)
	}
}

// The reply of the SMTP server can contain the address of the recipient. The error
// of the module has only the status code, because the core writes it to its log.
func TestSMTPErrorHasNoAddress(t *testing.T) {
	srv := smtptest.New(t)
	srv.RejectRecipients("550 5.1.1 <ada@example.com>: Recipient address rejected")
	s := smtpSender(t, connectors.Config{SMTPURL: srv.URL()})
	err := s.Send(context.Background(), email.Message{To: "ada@example.com", Subject: "s", Text: "t"})
	if err == nil || strings.Contains(err.Error(), "ada@example.com") || !strings.Contains(err.Error(), "550") {
		t.Fatalf("error %v", err)
	}
}

// TestSMTPStopsWithTheContext makes sure that email.smtp stops an email when its
// context ends. The SMTP server accepts the connection and sends no reply. Send
// returns at the end of the context and closes the connection. No part of the email
// continues after Send returns.
func TestSMTPStopsWithTheContext(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	closed := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		// No greeting: read until the client closes the connection.
		_, _ = io.Copy(io.Discard, c)
		close(closed)
	}()
	s := smtpSender(t, connectors.Config{SMTPURL: "smtp://" + ln.Addr().String()})
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = s.Send(ctx, email.Message{To: "ada@example.com", Subject: "s", Text: "t"})
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 5*time.Second {
		t.Fatalf("error %v after %s", err, time.Since(start))
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection stays open after Send returned")
	}
	// No goroutine of the email stays.
	deadline := time.Now().Add(5 * time.Second)
	for {
		buf := make([]byte, 1<<20)
		stacks := string(buf[:runtime.Stack(buf, true)])
		if !strings.Contains(stacks, "net/smtp.") && !strings.Contains(stacks, "connectors.sendSMTP") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("a goroutine of the email stays:\n%s", stacks)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The error of an incorrect OATHID_SMTP_URL does not contain the password of the
// URL.
func TestSMTPURLErrorHasNoPassword(t *testing.T) {
	s := smtpSender(t, connectors.Config{SMTPURL: "smtp://mailer:s3cret@exa mple.com:25"})
	err := s.Send(context.Background(), email.Message{To: "ada@example.com", Subject: "s", Text: "t"})
	if err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("error %v", err)
	}
}

// A line break in a header stops the email (header injection).
func TestSMTPRefusesLineBreakInHeader(t *testing.T) {
	srv := smtptest.New(t)
	s := smtpSender(t, connectors.Config{SMTPURL: srv.URL()})
	err := s.Send(context.Background(), email.Message{To: "ada@example.com", Subject: "s\r\nBcc: eve@example.com", Text: "t"})
	if err == nil || len(srv.Messages()) != 0 {
		t.Fatalf("error %v, messages %v", err, srv.Messages())
	}
}

// In the dev role without SMTP, email.smtp writes each email with its code to the
// console. Without SMTP and without the console, it sends nothing.
func TestSMTPConsoleAndNoSender(t *testing.T) {
	var out bytes.Buffer
	s := smtpSender(t, connectors.Config{ConsoleEmail: true, Out: &out})
	ctx := connectors.WithCode(context.Background(), "123456")
	if err := s.Send(ctx, email.Message{To: "ada@example.com", Subject: "Your OathID code", Text: "Your code is 123456."}); err != nil {
		t.Fatal(err)
	}
	want := "\n=== oathid dev email ===\nTo: ada@example.com\nSubject: Your OathID code\n\nYour code is 123456.\n=== code: 123456 ===\n\n"
	if out.String() != want {
		t.Fatalf("console %q", out.String())
	}
	if (connectors.Config{}).EmailReady() || !(connectors.Config{ConsoleEmail: true}).EmailReady() || !(connectors.Config{SMTPURL: "smtp://x"}).EmailReady() {
		t.Fatal("EmailReady")
	}
	err := smtpSender(t, connectors.Config{}).Send(ctx, email.Message{To: "ada@example.com", Subject: "s", Text: "t"})
	if !errors.Is(err, connectors.ErrNoEmailSender) {
		t.Fatalf("error %v", err)
	}
}

// sms.console writes each SMS to the console in the dev role. Outside the dev role,
// it does not start: the serve roles never write a code to the standard output.
func TestSMSConsoleOnlyInDev(t *testing.T) {
	var out bytes.Buffer
	if _, err := connectors.NewSet(connectors.Config{Out: &out}).SMS(connectors.SMSConsole); !errors.Is(err, connectors.ErrDevOnly) {
		t.Fatalf("serve role: %v", err)
	}
	s, err := connectors.NewSet(connectors.Config{Dev: true, Out: &out}).SMS(connectors.SMSConsole)
	if err != nil {
		t.Fatal(err)
	}
	ctx := connectors.WithCode(context.Background(), "654321")
	if err := s.Send(ctx, sms.Message{TenantID: "ten_1", To: "+447700900123", Text: "Your code is 654321.", Kind: "code"}); err != nil {
		t.Fatal(err)
	}
	want := "\n=== oathid dev SMS ===\nTo: +447700900123\n\nYour code is 654321.\n=== code: 654321 ===\n\n"
	if out.String() != want {
		t.Fatalf("console %q", out.String())
	}
	if !connectors.DevOnly(connectors.SMSConsole) || connectors.DevOnly(connectors.EmailSMTP) {
		t.Fatal("DevOnly")
	}
}

// The slot sms.provider has no built-in module. Only the dev role uses sms.console
// for a tenant without a module.
func TestSMSProvider(t *testing.T) {
	for _, c := range []struct {
		mods map[string]string
		dev  bool
		want string
	}{
		{nil, false, ""},
		{nil, true, connectors.SMSConsole},
		{map[string]string{module.SlotSMSProvider: "sms.acme"}, false, "sms.acme"},
		{map[string]string{module.SlotSMSProvider: "sms.acme"}, true, "sms.acme"},
	} {
		if got := connectors.SMSProvider(c.mods, c.dev); got != c.want {
			t.Errorf("SMSProvider(%v, %v) = %q, want %q", c.mods, c.dev, got, c.want)
		}
	}
}

type countSender struct{}

func (countSender) Send(context.Context, email.Message) error { return nil }

// made and failed count the starts of the test modules.
var made, failed atomic.Int32

func init() {
	module.Register(module.EmailSenderV1, module.Info[email.Sender]{ID: "email.test_count", CoreAPI: module.CoreAPIv1_1,
		New: func(c module.Context) (email.Sender, error) {
			made.Add(1)
			return countSender{}, nil
		}})
	module.Register(module.EmailSenderV1, module.Info[email.Sender]{ID: "email.test_fails", CoreAPI: module.CoreAPIv1_1,
		New: func(c module.Context) (email.Sender, error) {
			failed.Add(1)
			return nil, errors.New("no gateway")
		}})
}

// A set makes one instance of a module for all tenants. After a failed start, it
// gives the error again and does not start the module again at once.
func TestSetKeepsInstances(t *testing.T) {
	made.Store(0)
	failed.Store(0)
	set := connectors.NewSet(connectors.Config{})
	for range 3 {
		if _, err := set.Email("email.test_count"); err != nil {
			t.Fatal(err)
		}
		if _, err := set.Email("email.test_fails"); err == nil || !strings.Contains(err.Error(), "no gateway") {
			t.Fatalf("error %v", err)
		}
	}
	if made.Load() != 1 || failed.Load() != 1 {
		t.Fatalf("made %d, failed %d", made.Load(), failed.Load())
	}
	if _, err := set.Email("email.nothere"); !errors.Is(err, module.ErrUnknownModule) {
		t.Fatalf("unknown module: %v", err)
	}
	if _, err := set.Email(connectors.SMSConsole); !errors.Is(err, module.ErrWrongInterface) {
		t.Fatalf("wrong interface: %v", err)
	}
}
