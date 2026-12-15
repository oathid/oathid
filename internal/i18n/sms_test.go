package i18n

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// TestRenderSMSFallback makes sure that the SMS with a code has a template in each
// default locale (issue #33). A locale without a template gets the template of its
// base language, then the English template. An SMS has no subject and is short: the
// code and one sentence.
func TestRenderSMSFallback(t *testing.T) {
	data := CodeData{Code: "042917", Minutes: 10}
	cases := []struct {
		locale, wantLocale, text string
	}{
		{"en", "en", "Your OathID code is 042917. It expires in 10 minutes."},
		{"en-GB", "en", "Your OathID code is 042917. It expires in 10 minutes."},
		{"fr", "fr", "Votre code OathID est 042917. Il expire dans 10 minutes."},
		{"fr-CA", "fr", "Votre code OathID est 042917. Il expire dans 10 minutes."},
		{"de", "de", "Ihr OathID-Code lautet 042917. Er läuft in 10 Minuten ab."},
		{"de-AT", "de", "Ihr OathID-Code lautet 042917. Er läuft in 10 Minuten ab."},
		{"es", "en", "Your OathID code is 042917. It expires in 10 minutes."},
		{"pt-BR", "en", "Your OathID code is 042917. It expires in 10 minutes."},
		{"", "en", "Your OathID code is 042917. It expires in 10 minutes."},
		{"not a tag", "en", "Your OathID code is 042917. It expires in 10 minutes."},
	}
	for _, c := range cases {
		m, err := Render(ChannelSMS, KindCode, c.locale, data)
		if err != nil {
			t.Fatalf("%s: %v", c.locale, err)
		}
		if m.Locale != c.wantLocale || m.Text != c.text || m.Subject != "" {
			t.Errorf("%s: %+v", c.locale, m)
		}
		if got := sixDigits.FindString(m.Text); got != data.Code {
			t.Errorf("%s: the first 6-digit number is %q", c.locale, got)
		}
		// One SMS segment has 160 characters of the GSM 7-bit alphabet.
		if n := utf8.RuneCountInString(m.Text); n > 160 || strings.Contains(m.Text, "\n") || strings.Contains(m.Text, "Machine translation") {
			t.Errorf("%s: the text is not one short line: %d characters %q", c.locale, n, m.Text)
		}
	}
	for _, loc := range Default {
		if !HasTemplate(ChannelSMS, KindCode, loc) {
			t.Errorf("no SMS template for %s", loc)
		}
	}
	if HasTemplate(ChannelSMS, KindCode, "es") {
		t.Error("an es SMS template exists")
	}
	want := map[string]string{"en": "1 minute.", "fr": "1 minute.", "de": "1 Minute ab."}
	for loc, w := range want {
		m, err := Render(ChannelSMS, KindCode, loc, CodeData{Code: "123456", Minutes: 1})
		if err != nil || !strings.HasSuffix(m.Text, w) {
			t.Errorf("%s: one minute: %q %v", loc, m.Text, err)
		}
	}
	if _, err := Render(ChannelSMS, KindCode, "en", map[string]any{}); err == nil {
		t.Fatal("missing data gives no error")
	}
}
