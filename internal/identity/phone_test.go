package identity

import (
	"encoding/json"
	"testing"

	"github.com/oathid/oathid/internal/store"
)

// TestNormalizePhone makes sure that a phone number is an identifier only in the
// E.164 format (record 0032, item 2): "+" and 7 to 15 digits after the removal of
// spaces, hyphens, dots and parentheses. The phone metadata must know the number.
func TestNormalizePhone(t *testing.T) {
	for in, want := range map[string]string{
		"+442079460000":      "+442079460000",
		" +44 20 7946 0000 ": "+442079460000",
		"+44 (20) 7946-0000": "+442079460000",
		"+44.20.7946.0000":   "+442079460000",
		"+1 (201) 555-0123":  "+12015550123",
		"+33 6 12 34 56 78":  "+33612345678",
		"+49 151 12345678":   "+4915112345678",
		"+44 20 7946 0000":   "+442079460000",
	} {
		if got, err := NormalizePhone(in); err != nil || got != want {
			t.Errorf("NormalizePhone(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "+", "020 7946 0000", "442079460000", "+44 (0) 20 7946 0000", "+123456", "+1234567890123456",
		"+44 20 7946 000x", "+44/20/7946/0000", "++442079460000", "+44 20 7946 0000 ext 1", "+999 1234 5678",
		"+447700900123", "ada@example.com", "+" + string(make([]byte, 70)),
	} {
		if got, err := NormalizePhone(in); err == nil {
			t.Errorf("NormalizePhone(%q) = %q, want an error", in, got)
		}
	}
}

func TestPhoneRegionAndMask(t *testing.T) {
	for in, want := range map[string]string{
		"+442079460000": "GB", "+447911123456": "GG", "+12015550123": "US", "+16135550123": "CA",
		"+18095550123": "DO", "+80012345678": "001", "not a number": "",
	} {
		if got := PhoneRegion(in); got != want {
			t.Errorf("PhoneRegion(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"+442079460000":  "+44 •••••••• 00",
		"+12015550123":   "+1 •••••••• 23",
		"+33612345678":   "+33 ••••••• 78",
		"+4915112345678": "+49 ••••••••• 78",
		"+99":            "+•••",
		"+9991234567":    "+•••••••• 67",
	} {
		if got := MaskPhone(in); got != want {
			t.Errorf("MaskPhone(%q) = %q, want %q", in, got, want)
		}
	}
	for code, want := range map[string]bool{"GB": true, "CA": true, "XX": false, "gb": false, "001": false} {
		if KnownRegion(code) != want {
			t.Errorf("KnownRegion(%q) = %v", code, !want)
		}
	}
}

// TestPhoneIdentifiers makes sure that a schema can mark a phone trait as an
// identifier, as it marks the email trait. The traits get the E.164 form.
func TestPhoneIdentifiers(t *testing.T) {
	s := &store.IdentitySchema{TenantID: "ten_1", ID: "sch_phone", Schema: []byte(`{
		"type": "object",
		"properties": {
			"email": {"type": "string", "x-oathid": {"identifier": "email"}},
			"mobile": {"type": "string", "x-oathid": {"identifier": "phone"}}
		}}`)}
	traits, err := NormalizeTraits(s, json.RawMessage(`{"email":"Ada@Example.com","mobile":"+44 20 7946 0000"}`))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(traits, &got); err != nil || got["mobile"] != "+442079460000" || got["email"] != "ada@example.com" {
		t.Fatalf("traits %s %v", traits, err)
	}
	ids, err := Identifiers(s, traits)
	if err != nil || len(ids) != 2 {
		t.Fatalf("identifiers %+v %v", ids, err)
	}
	byType := map[string]string{}
	for _, i := range ids {
		byType[i.Type] = i.Value
	}
	if byType["phone"] != "+442079460000" || byType["email"] != "ada@example.com" {
		t.Fatalf("identifiers %+v", ids)
	}
	if _, err := Identifiers(s, json.RawMessage(`{"mobile":"020 7946 0000"}`)); err == nil {
		t.Fatal("a national number is an identifier")
	}
	if trait, err := IdentifierTrait(s, TypePhone); err != nil || trait != "mobile" {
		t.Fatalf("IdentifierTrait = %q %v", trait, err)
	}
	def := &store.IdentitySchema{TenantID: "ten_1", ID: store.DefaultSchemaID, Schema: []byte(store.DefaultSchema)}
	if trait, err := IdentifierTrait(def, TypePhone); err != nil || trait != "" {
		t.Fatalf("default schema: %q %v", trait, err)
	}
}
