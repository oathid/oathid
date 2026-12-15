package i18n

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"text/template"
)

// The channels of a message. An email template defines a subject and a text. An SMS
// template defines only a text.
const (
	ChannelEmail = "email"
	ChannelSMS   = "sms"
)

// The kinds of message.
const (
	// KindCode is the message with a one-time code, for the channels email and sms.
	// Its data is CodeData.
	KindCode = "code"
	// KindEmailChanged is the notice to the old address after a change of the email
	// address. Its data is EmailChangedData.
	KindEmailChanged = "email_changed"
	// KindRecoveryCode is the message with the one-time code of the recovery flow.
	// Its data is CodeData.
	KindRecoveryCode = "recovery_code"
	// KindAccountRecovered is the notice to the verified address after a recovery
	// of the account. It has no data.
	KindAccountRecovered = "account_recovered"
	// KindAccountExists is the email of the registration flow to a known address,
	// in place of a code, with the sign-in form uniform (issue #41). It has no data.
	KindAccountExists = "account_exists"
	// KindMagicLink is the email of the method magic_link: a sign-in link and a
	// one-time code. Its data is LinkData.
	KindMagicLink = "magic_link"
)

// The names of the templates in a template file.
const (
	partSubject = "subject"
	partText    = "text"
)

// ErrNoTemplate tells that no template exists for the channel and the kind of
// message.
var ErrNoTemplate = errors.New("i18n: no template")

// CodeData is the data of a KindCode message.
type CodeData struct {
	// Code is the one-time code.
	Code string
	// Minutes is the lifetime of the code in minutes.
	Minutes int
}

// LinkData is the data of a KindMagicLink message.
type LinkData struct {
	// Code is the one-time code.
	Code string
	// Link is the sign-in link. The link and the code are one credential.
	Link string
	// Minutes is the lifetime of the link and the code in minutes.
	Minutes int
}

// EmailChangedData is the data of a KindEmailChanged message.
type EmailChangedData struct {
	// NewAddress is the new email address, with most of the local part hidden.
	NewAddress string
}

// Message is a rendered message.
type Message struct {
	// Locale is the locale of the template that rendered the message.
	Locale string
	// Subject is the subject of an email. It is empty for an SMS.
	Subject string
	// Text is the body of the message as plain text.
	Text string
}

// The template files are templates/<channel>/<kind>/<locale>.tmpl. A file defines
// the template "text", and for email also the template "subject".
//
//go:embed templates
var files embed.FS

// sets holds the templates by "<channel>/<kind>" and then by canonical locale.
var sets = mustLoad(files)

// partsOf returns the names of the templates that a file of the channel must define.
func partsOf(channel string) []string {
	if channel == ChannelEmail {
		return []string{partSubject, partText}
	}
	return []string{partText}
}

func mustLoad(fsys fs.FS) map[string]map[string]*template.Template {
	out, err := load(fsys)
	if err != nil {
		panic(err)
	}
	return out
}

// load parses each template file of fsys.
func load(fsys fs.FS) (map[string]map[string]*template.Template, error) {
	out := map[string]map[string]*template.Template{}
	err := fs.WalkDir(fsys, "templates", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || path.Ext(p) != ".tmpl" {
			return nil
		}
		parts := strings.Split(p, "/")
		if len(parts) != 4 {
			return fmt.Errorf("i18n: the template path %s is not templates/<channel>/<kind>/<locale>.tmpl", p)
		}
		channel, kind := parts[1], parts[2]
		loc, ok := Canonical(strings.TrimSuffix(parts[3], ".tmpl"))
		if !ok {
			return fmt.Errorf("i18n: the template %s has no valid locale", p)
		}
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		t, err := template.New(p).Option("missingkey=error").Parse(string(b))
		if err != nil {
			return err
		}
		for _, name := range partsOf(channel) {
			if t.Lookup(name) == nil {
				return fmt.Errorf("i18n: the template %s does not define %q", p, name)
			}
		}
		key := channel + "/" + kind
		if out[key] == nil {
			out[key] = map[string]*template.Template{}
		}
		if _, dup := out[key][loc]; dup {
			return fmt.Errorf("i18n: two templates for %s %s", key, loc)
		}
		out[key][loc] = t
		return nil
	})
	return out, err
}

// lookup returns the template of the locale: the exact tag (fr-CA), then the base
// language (fr), then English.
func lookup(set map[string]*template.Template, locale string) (string, *template.Template) {
	var candidates []string
	if t, ok := parse(locale); ok {
		candidates = append(candidates, t.String())
		if b, ok := baseOf(t); ok {
			candidates = append(candidates, b.String())
		}
	}
	candidates = append(candidates, DefaultLocale)
	for _, c := range candidates {
		if t := set[c]; t != nil {
			return c, t
		}
	}
	return "", nil
}

// Render renders the message of the kind for the channel in the locale. If no
// template exists for the locale, Render uses the template of the base language,
// then the English template.
func Render(channel, kind, locale string, data any) (Message, error) {
	loc, t := lookup(sets[channel+"/"+kind], locale)
	if t == nil {
		return Message{}, fmt.Errorf("%w: %s %s", ErrNoTemplate, channel, kind)
	}
	m := Message{Locale: loc}
	var err error
	if channel == ChannelEmail {
		if m.Subject, err = execute(t, partSubject, data); err != nil {
			return Message{}, err
		}
		// A subject is one line of an email header.
		if strings.ContainsAny(m.Subject, "\r\n") {
			return Message{}, fmt.Errorf("i18n: the subject of %s %s %s has a line break", channel, kind, loc)
		}
	}
	if m.Text, err = execute(t, partText, data); err != nil {
		return Message{}, err
	}
	return m, nil
}

// HasTemplate tells if the channel has a template of the kind for the exact locale.
func HasTemplate(channel, kind, locale string) bool {
	c, ok := Canonical(locale)
	if !ok {
		return false
	}
	_, found := sets[channel+"/"+kind][c]
	return found
}

func execute(t *template.Template, name string, data any) (string, error) {
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, name, data); err != nil {
		return "", err
	}
	return strings.TrimSpace(buf.String()), nil
}
