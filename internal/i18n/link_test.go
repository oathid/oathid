package i18n

import (
	"strings"
	"testing"
)

// TestRenderMagicLink: the email magic_link has a template in each default locale,
// with the link and the code. The fallback is the base language, then English.
func TestRenderMagicLink(t *testing.T) {
	data := LinkData{Code: "123456", Link: "http://localhost:8000/v1/links/flw_1.abc", Minutes: 10}
	want := map[string]string{
		"en":    "To sign in, open this link:",
		"fr":    "Pour vous connecter, ouvrez ce lien :",
		"de":    "Öffnen Sie diesen Link, um sich anzumelden:",
		"fr-CA": "Pour vous connecter, ouvrez ce lien :",
		"es":    "To sign in, open this link:",
	}
	for loc, text := range want {
		m, err := Render(ChannelEmail, KindMagicLink, loc, data)
		if err != nil {
			t.Fatalf("%s: %v", loc, err)
		}
		if m.Subject == "" || !strings.HasPrefix(m.Text, text) || !strings.Contains(m.Text, "\n"+data.Link+"\n") ||
			!strings.Contains(m.Text, data.Code) || !strings.Contains(m.Text, "10") || strings.Contains(m.Text, "Machine translation") {
			t.Errorf("%s: %+v", loc, m)
		}
	}
	for _, loc := range Default {
		if !HasTemplate(ChannelEmail, KindMagicLink, loc) {
			t.Errorf("no magic_link template for %s", loc)
		}
	}
	if m, err := Render(ChannelEmail, KindMagicLink, "en", LinkData{Code: "123456", Link: "x", Minutes: 1}); err != nil ||
		!strings.Contains(m.Text, "1 minute.") {
		t.Fatalf("one minute: %+v %v", m, err)
	}
	if _, err := Render(ChannelEmail, KindMagicLink, "en", CodeData{Code: "123456", Minutes: 1}); err == nil {
		t.Fatal("the template accepts data without the link")
	}
}
