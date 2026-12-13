// Package i18n selects the locale of a flow and renders the messages that OathID
// sends in that locale.
package i18n

import (
	"sort"
	"strings"

	"golang.org/x/text/language"
)

// DefaultLocale is the locale of a flow if the tenant has no default locale.
const DefaultLocale = "en"

// MaxTagLength is the maximum length of a locale tag.
const MaxTagLength = 35

// Default holds the locales of a tenant that sets no locales. Each locale in the
// list has email templates. Do not change the list at run time.
var Default = []string{"en", "fr", "de"}

// The limits of the hints. Select ignores a hint that is longer than
// maxHeaderLength, and the entries of a hint after the first maxCandidates entries.
const (
	maxHeaderLength = 4096
	maxCandidates   = 32
)

// parse returns the tag of s. ok is false if s is not a valid BCP 47 tag of at most
// MaxTagLength characters.
func parse(s string) (language.Tag, bool) {
	if s == "" || len(s) > MaxTagLength {
		return language.Und, false
	}
	t, err := language.Parse(s)
	if err != nil {
		return language.Und, false
	}
	return t, true
}

// baseOf returns the base language of t. ok is false if t gives no language, for
// example "und" or a private use tag.
func baseOf(t language.Tag) (language.Base, bool) {
	b, conf := t.Base()
	return b, conf == language.Exact
}

// Valid tells if s is a valid BCP 47 tag of at most MaxTagLength characters.
func Valid(s string) bool {
	_, ok := parse(s)
	return ok
}

// Canonical returns the canonical form of the tag s, for example "fr-CA" for
// "fr-ca". ok is false if s is not a valid tag or if s gives no language.
func Canonical(s string) (string, bool) {
	t, ok := parse(s)
	if !ok {
		return "", false
	}
	if _, ok := baseOf(t); !ok {
		return "", false
	}
	c := t.String()
	if len(c) > MaxTagLength {
		return "", false
	}
	return c, true
}

// Hints are the sources of the locale of a flow, from the most important to the
// least important.
type Hints struct {
	// UILocales is the OIDC parameter ui_locales: tags in preference order,
	// separated by spaces.
	UILocales string
	// Requested is the locale field of the request that starts the flow.
	Requested string
	// AcceptLanguage is the Accept-Language header, with q-values.
	AcceptLanguage string
}

// Select returns the locale of a flow. supported and def are the locales and the
// default locale of the tenant. If supported is empty, Select uses Default. If def
// is empty or not valid, Select uses DefaultLocale.
//
// The first hint that gives a supported tag wins. A tag is supported if its base
// language is the base language of a supported locale. The result is the tag in
// canonical form, thus "fr-CA" stays "fr-CA". If no hint gives a supported tag, the
// result is the default locale.
func Select(supported []string, def string, h Hints) string {
	bases := supportedBases(supported)
	for _, tags := range [][]language.Tag{
		uiLocales(h.UILocales),
		requested(h.Requested),
		acceptLanguage(h.AcceptLanguage),
	} {
		for _, t := range tags {
			b, ok := baseOf(t)
			if !ok || !bases[b] {
				continue
			}
			if c := t.String(); len(c) <= MaxTagLength {
				return c
			}
		}
	}
	return DefaultFor(def)
}

// DefaultFor returns the canonical form of the default locale def of a tenant, or
// DefaultLocale if def is empty or not valid.
func DefaultFor(def string) string {
	if c, ok := Canonical(def); ok {
		return c
	}
	return DefaultLocale
}

// Supported returns the locales of a tenant: locales if it is not empty, else
// Default.
func Supported(locales []string) []string {
	if len(locales) == 0 {
		return append([]string(nil), Default...)
	}
	return locales
}

// supportedBases returns the set of the base languages of the supported locales.
func supportedBases(supported []string) map[language.Base]bool {
	out := map[language.Base]bool{}
	for _, s := range Supported(supported) {
		if t, ok := parse(s); ok {
			if b, ok := baseOf(t); ok {
				out[b] = true
			}
		}
	}
	return out
}

// uiLocales returns the valid tags of the ui_locales value v, in order.
func uiLocales(v string) []language.Tag {
	if len(v) > maxHeaderLength {
		return nil
	}
	var out []language.Tag
	for i, f := range strings.Fields(v) {
		if i >= maxCandidates {
			break
		}
		if t, ok := parse(f); ok {
			out = append(out, t)
		}
	}
	return out
}

// requested returns the tag of the locale field, if it is valid.
func requested(v string) []language.Tag {
	if t, ok := parse(v); ok {
		return []language.Tag{t}
	}
	return nil
}

// acceptLanguage returns the valid tags of an Accept-Language header, from the
// highest q-value to the lowest. A tag with q=0 is not in the result. An entry that
// is not valid does not stop the other entries.
func acceptLanguage(v string) []language.Tag {
	if v == "" || len(v) > maxHeaderLength {
		return nil
	}
	type weighted struct {
		tag language.Tag
		q   float32
	}
	var all []weighted
	for i, entry := range strings.Split(v, ",") {
		if i >= maxCandidates {
			break
		}
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		tags, qs, err := language.ParseAcceptLanguage(entry)
		if err != nil {
			continue
		}
		for j := range tags {
			all = append(all, weighted{tags[j], qs[j]})
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].q > all[j].q })
	out := make([]language.Tag, 0, len(all))
	for _, w := range all {
		out = append(out, w.tag)
	}
	return out
}
