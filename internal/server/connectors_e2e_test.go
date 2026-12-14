package server

import (
	"context"
	"errors"
	"net/mail"
	"regexp"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/config"
	"github.com/oathid/oathid/internal/connectors"
	"github.com/oathid/oathid/internal/connectors/smtptest"
	"github.com/oathid/oathid/module"
)

var sixDigits = regexp.MustCompile(`\b[0-9]{6}\b`)

// TestEmailCodeGateWithSMTPModule is the email code gate on the email module
// email.smtp: the sign-in with an email code completes, and the code comes from
// the email that the worker sent through the SMTP server of OATHID_SMTP_URL.
func TestEmailCodeGateWithSMTPModule(t *testing.T) {
	srv := smtptest.New(t)
	e := newE2EConfig(t, config.Config{Role: config.RoleAll, SeedDev: true, SMTPURL: srv.URL()})
	if got := module.Selected(e.tn.Settings.Modules, module.SlotEmailSender); got != "email.smtp" {
		t.Fatalf("the dev tenant uses %q", got)
	}
	const address = "gate@example.com"
	e.code = func() string {
		t.Helper()
		before := len(srv.Messages())
		if _, err := e.app.Worker.RunOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
		msgs := srv.Messages()
		if len(msgs) != before+1 || len(msgs[before].To) != 1 || msgs[before].To[0] != address {
			t.Fatalf("SMTP messages %+v", msgs)
		}
		m, err := mail.ReadMessage(strings.NewReader(msgs[before].Data))
		if err != nil {
			t.Fatal(err)
		}
		if m.Header.Get("Subject") != "Your OathID code" || m.Header.Get("To") != address {
			t.Fatalf("headers %v", m.Header)
		}
		code := sixDigits.FindString(msgs[before].Data[strings.Index(msgs[before].Data, "\r\n\r\n"):])
		if code == "" {
			t.Fatalf("the email has no code: %q", msgs[before].Data)
		}
		return code
	}
	if tok := e.signIn(address); tok["access_token"] == nil || tok["id_token"] == nil {
		t.Fatalf("token %v", tok)
	}
}

// The worker can make the module sms.console only in the dev role.
func TestWorkerSMSConsoleOnlyInDevRole(t *testing.T) {
	dev := newE2EConfig(t, config.Config{Role: config.RoleAll, SeedDev: true, Dev: true})
	if _, err := dev.app.Worker.Connectors().SMS(connectors.SMSConsole); err != nil {
		t.Fatalf("dev role: %v", err)
	}
	serve := newE2EConfig(t, config.Config{Role: config.RoleAll, SeedDev: true})
	if _, err := serve.app.Worker.Connectors().SMS(connectors.SMSConsole); !errors.Is(err, connectors.ErrDevOnly) {
		t.Fatalf("serve role: %v", err)
	}
}
