// Package theme checks the colors of a theme document against the contrast of
// WCAG 2.2 level AA (record 0023, sdk-node issue 3).
package theme

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/oathid/oathid/internal/httpx"
)

// The color schemes of a theme document.
const (
	SchemeLight = "light"
	SchemeDark  = "dark"
)

// The minimum contrast ratios of WCAG 2.2 level AA.
const (
	// TextRatio applies to text (success criterion 1.4.3).
	TextRatio = 4.5
	// NonTextRatio applies to the borders of controls and to focus rings (success
	// criterion 1.4.11).
	NonTextRatio = 3.0
)

// The field error codes of the check.
const (
	CodeColorFormat    = "color_format"
	CodeContrastTooLow = "contrast_too_low"
)

// Pair is a foreground color token that the UIs show on a background color token.
type Pair struct {
	Foreground string
	Background string
	Required   float64
}

// Pairs are the color pairs of the first-party UIs. The list agrees with the
// contrast tests of packages/theme in oathid/sdk-node.
var Pairs = []Pair{
	// Body text on the page.
	{"color-text", "color-background", TextRatio},
	// Body text, labels and input values on a card.
	{"color-text", "color-surface", TextRatio},
	// Help text and hints on the page.
	{"color-muted", "color-background", TextRatio},
	// Help text and hints on a card.
	{"color-muted", "color-surface", TextRatio},
	// Links and secondary buttons on a card.
	{"color-primary", "color-surface", TextRatio},
	// Links on the page.
	{"color-primary", "color-background", TextRatio},
	// The label of a primary button.
	{"color-primary-contrast", "color-primary", TextRatio},
	// The message of an input with an error, on a card.
	{"color-error", "color-surface", TextRatio},
	// The text of an error alert.
	{"color-error", "color-error-surface", TextRatio},
	// The text of a success alert.
	{"color-success", "color-success-surface", TextRatio},
	// The border of an input on a card.
	{"color-border", "color-surface", NonTextRatio},
	// The focus ring on a card.
	{"color-focus", "color-surface", NonTextRatio},
	// The focus ring on the page.
	{"color-focus", "color-background", NonTextRatio},
}

// LightDefaults are the built-in color tokens of the UIs for the light scheme
// (css/tokens.css of packages/theme, the rule ":root"). A theme token replaces the
// default with the same name.
var LightDefaults = map[string]string{
	"color-primary":          "#1d4ed8",
	"color-primary-contrast": "#ffffff",
	"color-text":             "#111827",
	"color-muted":            "#4b5563",
	"color-background":       "#f3f4f6",
	"color-surface":          "#ffffff",
	"color-border":           "#6b7280",
	"color-border-subtle":    "#d1d5db",
	"color-error":            "#b91c1c",
	"color-error-surface":    "#fef2f2",
	"color-success":          "#166534",
	"color-success-surface":  "#f0fdf4",
	"color-focus":            "#1d4ed8",
}

// DarkDefaults are the built-in color tokens of the UIs for the dark scheme
// (css/tokens.css of packages/theme, the rule "[data-oathid-theme='dark']").
var DarkDefaults = map[string]string{
	"color-primary":          "#93c5fd",
	"color-primary-contrast": "#0b1220",
	"color-text":             "#f9fafb",
	"color-muted":            "#d1d5db",
	"color-background":       "#111827",
	"color-surface":          "#1f2937",
	"color-border":           "#9ca3af",
	"color-border-subtle":    "#374151",
	"color-error":            "#fca5a5",
	"color-error-surface":    "#450a0a",
	"color-success":          "#86efac",
	"color-success-surface":  "#052e16",
	"color-focus":            "#93c5fd",
}

// Check returns one field error for each color token with an incorrect format and
// for each pair with too little contrast. light is the member "tokens". dark is the
// member "tokens_dark": if it is nil, the theme has no dark colors and the check of
// the dark scheme does not occur. A token that the theme does not set has its
// default value, as in the UIs. A pair of two default values is not examined.
func Check(light, dark map[string]string) []httpx.FieldError {
	errs := checkScheme("/tokens", SchemeLight, light, LightDefaults)
	if dark != nil {
		errs = append(errs, checkScheme("/tokens_dark", SchemeDark, dark, DarkDefaults)...)
	}
	return errs
}

// RGB is an sRGB color.
type RGB struct{ R, G, B uint8 }

// ParseHex reads a color in the form #rgb or #rrggbb. A value with spaces is not
// correct.
func ParseHex(s string) (RGB, bool) {
	if !strings.HasPrefix(s, "#") {
		return RGB{}, false
	}
	h := s[1:]
	if len(h) == 3 {
		h = string([]byte{h[0], h[0], h[1], h[1], h[2], h[2]})
	}
	if len(h) != 6 {
		return RGB{}, false
	}
	v, err := strconv.ParseUint(h, 16, 32)
	if err != nil {
		return RGB{}, false
	}
	return RGB{R: uint8(v >> 16), G: uint8(v >> 8), B: uint8(v)}, true
}

// channel returns the linear value of one sRGB channel (WCAG 2.2, relative
// luminance).
func channel(v uint8) float64 {
	c := float64(v) / 255
	if c <= 0.04045 {
		return c / 12.92
	}
	return math.Pow((c+0.055)/1.055, 2.4)
}

// Luminance returns the relative luminance of the color (WCAG 2.2).
func Luminance(c RGB) float64 {
	return 0.2126*channel(c.R) + 0.7152*channel(c.G) + 0.0722*channel(c.B)
}

// Ratio returns the contrast ratio of two colors (WCAG 2.2), from 1 to 21.
func Ratio(a, b RGB) float64 {
	la, lb := Luminance(a), Luminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

// truncate removes all decimals after the second. A pair that fails thus never
// shows the necessary ratio, for example 4.4999 shows 4.49 and not 4.50.
func truncate(r float64) float64 { return math.Floor(r*100) / 100 }

var (
	camelCase = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	// separators has the characters of /[._\s/]+/ in JavaScript. \s of JavaScript
	// also contains Unicode spaces.
	separators = regexp.MustCompile(`[._/\t\n\v\f\r \x{00a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}]+`)
)

// tokenName returns the CSS name of a token key, as applyTheme of packages/theme
// makes it. For example, "color.primary" and "colorPrimary" become "color-primary".
func tokenName(key string) string {
	return strings.ToLower(separators.ReplaceAllString(camelCase.ReplaceAllString(key, "$1-$2"), "-"))
}

// pointerToken escapes a token key for a JSON Pointer (RFC 6901).
func pointerToken(key string) string {
	return strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
}

// color is the value of a color token. key is the key in the theme document, or
// empty for a default value.
type color struct {
	key string
	rgb RGB
	ok  bool
}

func checkScheme(base, scheme string, tokens, defaults map[string]string) []httpx.FieldError {
	var errs []httpx.FieldError
	keys := make([]string, 0, len(tokens))
	for k := range tokens {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	// More than one key can give the same token, for example "color.primary" and
	// "color-primary". The check examines each of them.
	set := map[string][]color{}
	for _, k := range keys {
		name := tokenName(k)
		if _, isColor := defaults[name]; !isColor {
			continue
		}
		rgb, ok := ParseHex(tokens[k])
		if !ok {
			errs = append(errs, httpx.FieldError{Pointer: base + "/" + pointerToken(k), Code: CodeColorFormat,
				Detail: "the value must be a color in the form #rgb or #rrggbb"})
		}
		set[name] = append(set[name], color{key: k, rgb: rgb, ok: ok})
	}
	values := func(name string) []color {
		if cs := set[name]; len(cs) > 0 {
			return cs
		}
		rgb, ok := ParseHex(defaults[name])
		return []color{{rgb: rgb, ok: ok}}
	}
	for _, p := range Pairs {
		for _, fg := range values(p.Foreground) {
			for _, bg := range values(p.Background) {
				if !fg.ok || !bg.ok || (fg.key == "" && bg.key == "") {
					continue
				}
				r := Ratio(fg.rgb, bg.rgb)
				if r >= p.Required {
					continue
				}
				key := fg.key
				if key == "" {
					key = bg.key
				}
				errs = append(errs, httpx.FieldError{
					Pointer: base + "/" + pointerToken(key), Code: CodeContrastTooLow,
					Detail: fmt.Sprintf("the contrast of %s on %s is %.2f:1, and it must be %g:1 or more",
						p.Foreground, p.Background, truncate(r), p.Required),
					Scheme: scheme, Pair: []string{p.Foreground, p.Background}, Ratio: truncate(r), Required: p.Required,
				})
			}
		}
	}
	return errs
}
