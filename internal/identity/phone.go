package identity

import (
	"errors"
	"strconv"
	"strings"
	"unicode"

	"github.com/nyaruka/phonenumbers"
)

// The types of identifiers.
const (
	TypeEmail = "email"
	TypePhone = "phone"
)

// errNotPhone tells that a value is not a phone number in the E.164 format.
var errNotPhone = errors.New("not a phone number in the E.164 format")

// phoneSeparator tells if r is a character that NormalizePhone removes: spaces, hyphens,
// dots and parentheses.
func phoneSeparator(r rune) bool {
	return unicode.IsSpace(r) || r == '-' || r == '.' || r == '(' || r == ')'
}

// NormalizePhone returns the phone number in the E.164 format, for example
// "+442079460000". It removes spaces, hyphens, dots and parentheses first. The
// value must then be "+" and 7 to 15 digits, and the phone metadata must know the
// number. A national format (without the country code) gives an error.
func NormalizePhone(v string) (string, error) {
	if len(v) > 64 {
		return "", errNotPhone
	}
	s := strings.Map(func(r rune) rune {
		if phoneSeparator(r) {
			return -1
		}
		return r
	}, v)
	digits, ok := strings.CutPrefix(s, "+")
	if !ok || len(digits) < 7 || len(digits) > 15 {
		return "", errNotPhone
	}
	for _, c := range digits {
		if c < '0' || c > '9' {
			return "", errNotPhone
		}
	}
	n, err := phonenumbers.Parse(s, "")
	if err != nil || !phonenumbers.IsValidNumber(n) {
		return "", errNotPhone
	}
	// The E.164 form must be the value itself. Thus a national prefix after the
	// country code (+44 (0)20 ...) is not correct.
	if phonenumbers.Format(n, phonenumbers.E164) != s {
		return "", errNotPhone
	}
	return s, nil
}

// PhoneRegion returns the region of a phone number in the E.164 format, as an ISO
// 3166-1 alpha-2 code, for example "GB". A calling code can have more than one
// region (+1), thus the region comes from the full number. It returns an empty
// string if the phone metadata does not know the region, and "001" for a number
// without a region (for example +800).
func PhoneRegion(e164 string) string {
	n, err := phonenumbers.Parse(e164, "")
	if err != nil {
		return ""
	}
	return phonenumbers.GetRegionCodeForNumber(n)
}

// MaskPhone returns the phone number with the country code and the last two digits
// only, for example "+44 •••••••• 00".
func MaskPhone(e164 string) string {
	digits := strings.TrimPrefix(e164, "+")
	cc := ""
	if n, err := phonenumbers.Parse(e164, ""); err == nil {
		cc = strconv.Itoa(int(n.GetCountryCode()))
	}
	if cc == "" || !strings.HasPrefix(digits, cc) || len(digits)-len(cc) < 3 {
		if len(digits) < 3 {
			return "+•••"
		}
		return "+" + strings.Repeat("•", len(digits)-2) + " " + digits[len(digits)-2:]
	}
	national := digits[len(cc):]
	return "+" + cc + " " + strings.Repeat("•", len(national)-2) + " " + national[len(national)-2:]
}

// KnownRegion tells if the phone metadata has the region with the ISO 3166-1
// alpha-2 code, for example "GB".
func KnownRegion(code string) bool { return phonenumbers.GetSupportedRegions()[code] }
