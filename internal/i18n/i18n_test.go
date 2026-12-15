package i18n

import (
	"errors"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

func TestSelectSequence(t *testing.T) {
	all := Hints{UILocales: "fr", Requested: "de", AcceptLanguage: "en"}
	cases := []struct {
		name      string
		supported []string
		def       string
		h         Hints
		want      string
	}{
		{"ui_locales wins over the other hints", nil, "", all, "fr"},
		{"the locale field wins over Accept-Language", nil, "", Hints{Requested: "de", AcceptLanguage: "fr"}, "de"},
		{"Accept-Language wins over the default", nil, "de", Hints{AcceptLanguage: "fr"}, "fr"},
		{"the tenant default without hints", nil, "de", Hints{}, "de"},
		{"en without hints and without a default", nil, "", Hints{}, "en"},
		{"a default that is not valid gives en", nil, "not a tag", Hints{}, "en"},
		{"the default in canonical form", nil, "fr-ca", Hints{}, "fr-CA"},

		{"an unsupported ui_locales falls through", nil, "", Hints{UILocales: "es", Requested: "de"}, "de"},
		{"the first supported ui_locales tag wins", nil, "", Hints{UILocales: "es pt-BR fr-CA de"}, "fr-CA"},
		{"an invalid ui_locales tag falls through", nil, "", Hints{UILocales: "!!", Requested: "de"}, "de"},
		{"an unsupported locale field falls through", nil, "", Hints{Requested: "es", AcceptLanguage: "de"}, "de"},
		{"an unsupported Accept-Language falls through", nil, "fr", Hints{AcceptLanguage: "es, pt;q=0.8"}, "fr"},
		{"a tag without a language falls through", nil, "fr", Hints{UILocales: "und x-private", AcceptLanguage: "*"}, "fr"},

		{"Accept-Language q-values", nil, "", Hints{AcceptLanguage: "en;q=0.5, de;q=0.9, es"}, "de"},
		{"Accept-Language q=0 is not acceptable", nil, "fr", Hints{AcceptLanguage: "de;q=0, es"}, "fr"},
		{"Accept-Language with a region", nil, "", Hints{AcceptLanguage: "de-DE,de;q=0.9"}, "de-DE"},
		{"an invalid Accept-Language entry does not stop the others", nil, "", Hints{AcceptLanguage: "!!;q=1, de;q=0.5"}, "de"},
		{"Accept-Language with a bad weight", nil, "", Hints{AcceptLanguage: "fr;q=abc, de;q=0.5"}, "de"},

		{"fr-CA stays fr-CA", nil, "", Hints{Requested: "fr-ca"}, "fr-CA"},
		{"the tenant locales", []string{"es", "en"}, "en", Hints{Requested: "es-MX"}, "es-MX"},
		{"a default locale is not a supported locale", []string{"es", "en"}, "en", Hints{Requested: "fr"}, "en"},
		{"the pseudo-locale en-XA", nil, "", Hints{Requested: "en-XA"}, "en-XA"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Select(c.supported, c.def, c.h); got != c.want {
				t.Fatalf("Select = %q, want %q", got, c.want)
			}
		})
	}
}

func TestSelectLimits(t *testing.T) {
	long := strings.Repeat("es, ", 2000) + "de"
	if got := Select(nil, "fr", Hints{AcceptLanguage: long}); got != "fr" {
		t.Fatalf("a long header gives %q", got)
	}
	tooLong := "de-" + strings.Repeat("x", 40)
	if got := Select(nil, "fr", Hints{Requested: tooLong}); got != "fr" {
		t.Fatalf("a long tag gives %q", got)
	}
}

func TestValidAndCanonical(t *testing.T) {
	for _, s := range []string{"en", "fr-CA", "de-DE", "zh-Hant-TW", "ar-XB", "en-XA", "und"} {
		if !Valid(s) {
			t.Errorf("Valid(%q) = false", s)
		}
	}
	for _, s := range []string{"", "!!", "fr CA", "english-language", strings.Repeat("a", 36)} {
		if Valid(s) {
			t.Errorf("Valid(%q) = true", s)
		}
	}
	if c, ok := Canonical("FR-ca"); !ok || c != "fr-CA" {
		t.Errorf("Canonical(FR-ca) = %q %v", c, ok)
	}
	for _, s := range []string{"und", "x-private", "!!"} {
		if _, ok := Canonical(s); ok {
			t.Errorf("Canonical(%q) is ok", s)
		}
	}
}

var sixDigits = regexp.MustCompile(`[0-9]{6}`)

func TestRenderFallback(t *testing.T) {
	data := CodeData{Code: "042917", Minutes: 10}
	cases := []struct {
		locale, wantLocale, subject, text string
	}{
		{"en", "en", "Your OathID code", "Your code is 042917. It expires in 10 minutes. If you did not ask for this code, ignore this email."},
		{"de", "de", "Ihr OathID-Code", "Ihr Code lautet 042917. Er läuft in 10 Minuten ab."},
		{"de-AT", "de", "Ihr OathID-Code", "Ihr Code lautet 042917."},
		{"fr", "fr", "Votre code OathID", "Votre code est 042917. Il expire dans 10 minutes."},
		{"fr-CA", "fr", "Votre code OathID", "Votre code est 042917."},
		{"es", "en", "Your OathID code", "Your code is 042917."},
		{"pt-BR", "en", "Your OathID code", "Your code is 042917."},
		{"", "en", "Your OathID code", "Your code is 042917."},
		{"not a tag", "en", "Your OathID code", "Your code is 042917."},
	}
	for _, c := range cases {
		m, err := Render(ChannelEmail, KindCode, c.locale, data)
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
}

func TestRenderOneMinute(t *testing.T) {
	want := map[string]string{"en": "1 minute.", "fr": "1 minute.", "de": "1 Minute ab."}
	for loc, w := range want {
		m, err := Render(ChannelEmail, KindCode, loc, CodeData{Code: "123456", Minutes: 1})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(m.Text, w) {
			t.Errorf("%s: %q", loc, m.Text)
		}
	}
}

func TestRenderErrors(t *testing.T) {
	if _, err := Render(ChannelSMS, KindRecoveryCode, "en", CodeData{Code: "123456", Minutes: 5}); !errors.Is(err, ErrNoTemplate) {
		t.Fatalf("sms: %v", err)
	}
	if _, err := Render(ChannelEmail, "unknown", "en", nil); !errors.Is(err, ErrNoTemplate) {
		t.Fatalf("unknown kind: %v", err)
	}
	// The templates do not accept data without the fields.
	if _, err := Render(ChannelEmail, KindCode, "en", map[string]any{}); err == nil {
		t.Fatal("missing data gives no error")
	}
}

func TestDefaultLocalesHaveEmailTemplates(t *testing.T) {
	for _, loc := range Default {
		if !HasTemplate(ChannelEmail, KindCode, loc) {
			t.Errorf("no email template for %s", loc)
		}
	}
	if HasTemplate(ChannelEmail, KindCode, "es") {
		t.Error("an es template exists")
	}
}

func TestLoadRejectsBadFiles(t *testing.T) {
	for name, fsys := range map[string]fstest.MapFS{
		"no subject":   {"templates/email/code/en.tmpl": {Data: []byte(`{{define "text"}}x{{end}}`)}},
		"bad locale":   {"templates/email/code/!!.tmpl": {Data: []byte(`{{define "subject"}}s{{end}}{{define "text"}}x{{end}}`)}},
		"bad path":     {"templates/email/en.tmpl": {Data: []byte(`{{define "text"}}x{{end}}`)}},
		"bad template": {"templates/email/code/en.tmpl": {Data: []byte(`{{define "text"}}{{.X{{end}}`)}},
	} {
		if _, err := load(fsys); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	ok := fstest.MapFS{"templates/sms/code/fr.tmpl": {Data: []byte(`{{define "text"}}Code {{.Code}}{{end}}`)}}
	sets, err := load(ok)
	if err != nil || sets["sms/code"]["fr"] == nil {
		t.Fatalf("sms template: %v %v", sets, err)
	}
}

func TestRenderEmailChanged(t *testing.T) {
	want := map[string]string{"en": "Your email address changed", "fr": "Votre adresse e-mail a changé", "de": "Ihre E-Mail-Adresse wurde geändert"}
	for _, loc := range Default {
		if !HasTemplate(ChannelEmail, KindEmailChanged, loc) {
			t.Errorf("no email_changed template for %s", loc)
		}
		m, err := Render(ChannelEmail, KindEmailChanged, loc, EmailChangedData{NewAddress: "n...@example.com"})
		if err != nil {
			t.Fatal(err)
		}
		if m.Locale != loc || m.Subject != want[loc] || !strings.Contains(m.Text, "n...@example.com") {
			t.Errorf("%s: %+v", loc, m)
		}
		if strings.Contains(m.Text, "Machine translation") || strings.Contains(m.Text, "\n") || sixDigits.MatchString(m.Text) {
			t.Errorf("%s: the text has a comment, a line break or a code: %q", loc, m.Text)
		}
	}
	if _, err := Render(ChannelEmail, KindEmailChanged, "en", CodeData{Code: "123456"}); err == nil {
		t.Fatal("data without NewAddress gives no error")
	}
}
