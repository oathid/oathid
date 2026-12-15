package i18n

import (
	"strings"
	"testing"
)

// TestRenderRecoveryCode makes sure that the code email of the recovery flow has a
// template in each default locale. A locale without a template gets the template of
// its base language, then the English template.
func TestRenderRecoveryCode(t *testing.T) {
	data := CodeData{Code: "042917", Minutes: 10}
	cases := []struct {
		locale, wantLocale, subject, text string
	}{
		{"en", "en", "Recover your OathID account", "Your code is 042917. Use it to recover your OathID account. It expires in 10 minutes."},
		{"fr", "fr", "Récupérez votre compte OathID", "Votre code est 042917. Utilisez-le pour récupérer votre compte OathID."},
		{"fr-CA", "fr", "Récupérez votre compte OathID", "Votre code est 042917."},
		{"de", "de", "Stellen Sie Ihr OathID-Konto wieder her", "Ihr Code lautet 042917. Verwenden Sie ihn"},
		{"de-AT", "de", "Stellen Sie Ihr OathID-Konto wieder her", "Ihr Code lautet 042917."},
		{"es", "en", "Recover your OathID account", "Your code is 042917."},
		{"", "en", "Recover your OathID account", "Your code is 042917."},
	}
	for _, c := range cases {
		m, err := Render(ChannelEmail, KindRecoveryCode, c.locale, data)
		if err != nil {
			t.Fatalf("%s: %v", c.locale, err)
		}
		if m.Locale != c.wantLocale || m.Subject != c.subject || !strings.HasPrefix(m.Text, c.text) {
			t.Errorf("%s: %+v", c.locale, m)
		}
		if got := sixDigits.FindString(m.Text); got != data.Code {
			t.Errorf("%s: the first 6-digit number is %q", c.locale, got)
		}
		if strings.Contains(m.Text, "Machine translation") || strings.Contains(m.Text, "\n") {
			t.Errorf("%s: the text has a comment or a line break: %q", c.locale, m.Text)
		}
	}
	for _, loc := range Default {
		if !HasTemplate(ChannelEmail, KindRecoveryCode, loc) {
			t.Errorf("no recovery_code template for %s", loc)
		}
	}
	m, err := Render(ChannelEmail, KindRecoveryCode, "de", CodeData{Code: "123456", Minutes: 1})
	if err != nil || !strings.Contains(m.Text, "1 Minute ab.") {
		t.Fatalf("one minute: %+v %v", m, err)
	}
	if _, err := Render(ChannelEmail, KindRecoveryCode, "en", map[string]any{}); err == nil {
		t.Fatal("missing data gives no error")
	}
}

// TestRenderAccountRecovered makes sure that the notice after a recovery has a
// template in each default locale. The fallback is the base language, then English.
// The notice has no code.
func TestRenderAccountRecovered(t *testing.T) {
	want := map[string]string{
		"en": "Your OathID account was recovered", "fr": "Votre compte OathID a été récupéré",
		"de":    "Ihr OathID-Konto wurde wiederhergestellt",
		"de-CH": "Ihr OathID-Konto wurde wiederhergestellt", "pt-BR": "Your OathID account was recovered",
	}
	for loc, subject := range want {
		m, err := Render(ChannelEmail, KindAccountRecovered, loc, nil)
		if err != nil {
			t.Fatalf("%s: %v", loc, err)
		}
		if m.Subject != subject || !strings.HasPrefix(m.Text, subject+".") {
			t.Errorf("%s: %+v", loc, m)
		}
		if strings.Contains(m.Text, "Machine translation") || strings.Contains(m.Text, "\n") || sixDigits.MatchString(m.Text) {
			t.Errorf("%s: the text has a comment, a line break or a code: %q", loc, m.Text)
		}
	}
	for _, loc := range Default {
		if !HasTemplate(ChannelEmail, KindAccountRecovered, loc) {
			t.Errorf("no account_recovered template for %s", loc)
		}
	}
}

// TestRenderAccountExists makes sure that the email account_exists of the sign-in form
// uniform has a template in each default locale. The English text is the text of the
// contract. The fallback is the base language, then English. The email has no code.
func TestRenderAccountExists(t *testing.T) {
	want := map[string]string{
		"en":    "Someone tried to register with your email address. You have an account: sign in or recover the account.",
		"fr":    "Quelqu'un a essayé de s'inscrire avec votre adresse e-mail.",
		"de":    "Jemand hat versucht, sich mit Ihrer E-Mail-Adresse zu registrieren.",
		"fr-CA": "Quelqu'un a essayé de s'inscrire avec votre adresse e-mail.",
		"es":    "Someone tried to register with your email address.",
	}
	for loc, text := range want {
		m, err := Render(ChannelEmail, KindAccountExists, loc, nil)
		if err != nil {
			t.Fatalf("%s: %v", loc, err)
		}
		if m.Subject == "" || !strings.HasPrefix(m.Text, text) {
			t.Errorf("%s: %+v", loc, m)
		}
		if strings.Contains(m.Text, "Machine translation") || strings.Contains(m.Text, "\n") || sixDigits.MatchString(m.Text) {
			t.Errorf("%s: the text has a comment, a line break or a code: %q", loc, m.Text)
		}
	}
	for _, loc := range Default {
		if !HasTemplate(ChannelEmail, KindAccountExists, loc) {
			t.Errorf("no account_exists template for %s", loc)
		}
	}
}
