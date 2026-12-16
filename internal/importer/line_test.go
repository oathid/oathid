package importer

import (
	"encoding/json"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/identity"
)

const validHash = "$2b$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"

func TestParseLine(t *testing.T) {
	p, lerr := parseLine([]byte(`{"traits":{"email":"Ada@Example.com"},"identifiers":[
		{"type":"email","value":" Ada@Example.COM ","verified":true},
		{"type":"phone","value":"+44 (20) 7946-0000","verified":false}],
		"credentials":[{"type":"password","hash":"` + validHash + `"}]}`))
	if lerr != nil {
		t.Fatalf("error %+v", lerr)
	}
	if len(p.identifiers) != 2 || p.identifiers[0] != (lineIdentifier{"email", "ada@example.com", true}) ||
		p.identifiers[1] != (lineIdentifier{"phone", "+442079460000", false}) || p.hash != validHash {
		t.Fatalf("parsed %+v", p)
	}
	// credentials is optional (record 0032, item 48).
	for _, line := range []string{
		`{"traits":{},"identifiers":[{"type":"email","value":"a@example.com","verified":false}]}`,
		`{"traits":{},"identifiers":[{"type":"email","value":"a@example.com","verified":false}],"credentials":null}`,
		`{"traits":{},"identifiers":[{"type":"email","value":"a@example.com","verified":false}],"credentials":[]}`,
	} {
		if p, lerr := parseLine([]byte(line)); lerr != nil || p.hash != "" {
			t.Errorf("%s: %+v %+v", line, p, lerr)
		}
	}
}

// TestParseLineErrors gives the code and the pointer of each syntax error. No pointer
// contains a value or a member name of the line.
func TestParseLineErrors(t *testing.T) {
	id := `{"type":"email","value":"secret.person@example.com","verified":true}`
	pw := `{"type":"password","hash":"` + validHash + `"}`
	line := func(traits, ids, creds string) string {
		s := `{"traits":` + traits + `,"identifiers":` + ids
		if creds != "" {
			s += `,"credentials":` + creds
		}
		return s + "}"
	}
	for _, c := range []struct {
		line, code, field string
	}{
		{`{"traits":`, CodeInvalidJSON, ""},
		{`[1,2]`, CodeInvalidType, ""},
		{`null`, CodeInvalidType, ""},
		{`"secret.person@example.com"`, CodeInvalidType, ""},
		{`{"traits":{},"identifiers":[` + id + `],"secret.person@example.com":1}`, CodeUnknownMember, ""},
		{`{"identifiers":[` + id + `]}`, CodeRequired, "/traits"},
		{line(`null`, `[`+id+`]`, ""), CodeRequired, "/traits"},
		{line(`"x"`, `[`+id+`]`, ""), CodeInvalidType, "/traits"},
		{line(`[]`, `[`+id+`]`, ""), CodeInvalidType, "/traits"},
		{`{"traits":{}}`, CodeRequired, "/identifiers"},
		{line(`{}`, `[]`, ""), CodeRequired, "/identifiers"},
		{line(`{}`, `{}`, ""), CodeInvalidType, "/identifiers"},
		{line(`{}`, `["secret.person@example.com"]`, ""), CodeInvalidType, "/identifiers/0"},
		{line(`{}`, `[`+id+`,{"type":"email","value":"b@example.com","verified":true,"secret":1}]`, ""), CodeUnknownMember, "/identifiers/1"},
		{line(`{}`, `[{"value":"a@example.com","verified":true}]`, ""), CodeRequired, "/identifiers/0/type"},
		{line(`{}`, `[{"type":1,"value":"a@example.com","verified":true}]`, ""), CodeInvalidType, "/identifiers/0/type"},
		{line(`{}`, `[{"type":"username","value":"a","verified":true}]`, ""), CodeInvalidEnum, "/identifiers/0/type"},
		{line(`{}`, `[{"type":"email","verified":true}]`, ""), CodeRequired, "/identifiers/0/value"},
		{line(`{}`, `[{"type":"email","value":5,"verified":true}]`, ""), CodeInvalidType, "/identifiers/0/value"},
		{line(`{}`, `[{"type":"email","value":"secret-person","verified":true}]`, ""), CodeInvalidEmail, "/identifiers/0/value"},
		{line(`{}`, `[{"type":"phone","value":"020 7946 0000","verified":true}]`, ""), CodeInvalidPhone, "/identifiers/0/value"},
		{line(`{}`, `[{"type":"phone","value":"+44123","verified":true}]`, ""), CodeInvalidPhone, "/identifiers/0/value"},
		{line(`{}`, `[{"type":"phone","value":"+4412345678901234","verified":true}]`, ""), CodeInvalidPhone, "/identifiers/0/value"},
		{line(`{}`, `[{"type":"email","value":"a@example.com"}]`, ""), CodeRequired, "/identifiers/0/verified"},
		{line(`{}`, `[{"type":"email","value":"a@example.com","verified":"yes"}]`, ""), CodeInvalidType, "/identifiers/0/verified"},
		{line(`{}`, `[`+id+`,{"type":"email","value":"SECRET.person@example.com ","verified":false}]`, ""), CodeDuplicate, "/identifiers/1"},
		{line(`{}`, `[`+id+`]`, `{}`), CodeInvalidType, "/credentials"},
		{line(`{}`, `[`+id+`]`, `[1]`), CodeInvalidType, "/credentials/0"},
		{line(`{}`, `[`+id+`]`, `[{"type":"password","hash":"`+validHash+`","salt":"x"}]`), CodeUnknownMember, "/credentials/0"},
		{line(`{}`, `[`+id+`]`, `[{"hash":"`+validHash+`"}]`), CodeRequired, "/credentials/0/type"},
		{line(`{}`, `[`+id+`]`, `[{"type":"totp","hash":"`+validHash+`"}]`), CodeInvalidEnum, "/credentials/0/type"},
		{line(`{}`, `[`+id+`]`, `[{"type":"password"}]`), CodeRequired, "/credentials/0/hash"},
		{line(`{}`, `[`+id+`]`, `[{"type":"password","hash":7}]`), CodeInvalidType, "/credentials/0/hash"},
		{line(`{}`, `[`+id+`]`, `[`+pw+`,`+pw+`]`), CodeDuplicate, "/credentials/1"},
		{line(`{}`, `[`+id+`]`, `[{"type":"password","hash":"secret-plain-password"}]`), CodeInvalidHash, "/credentials/0/hash"},
		// A hash with parameters outside the limits fails at the import.
		{line(`{}`, `[`+id+`]`, `[{"type":"password","hash":"$2b$31$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"}]`), CodeInvalidHash, "/credentials/0/hash"},
		{line(`{}`, `[`+id+`]`, `[{"type":"password","hash":"$scrypt$ln=30,r=8,p=1$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]`), CodeInvalidHash, "/credentials/0/hash"},
		{line(`{}`, `[`+id+`]`, `[{"type":"password","hash":"$pbkdf2-sha256$900000000$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]`), CodeInvalidHash, "/credentials/0/hash"},
		{line(`{}`, `[`+id+`]`, `[{"type":"password","hash":"$argon2id$v=19$m=4194304,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]`), CodeInvalidHash, "/credentials/0/hash"},
	} {
		_, lerr := parseLine([]byte(c.line))
		if lerr == nil || lerr.code != c.code || lerr.field != c.field {
			t.Errorf("%s: error %+v, want %s %q", c.line, lerr, c.code, c.field)
			continue
		}
		if strings.Contains(lerr.field, "secret") || strings.Contains(lerr.field, "@") {
			t.Errorf("%s: the pointer %q has a value of the line", c.line, lerr.field)
		}
	}
	if _, lerr := parseLine(nil); lerr == nil || lerr.code != CodeLineTooLong || lerr.field != "" {
		t.Errorf("a line without data: %+v", lerr)
	}
}

// TestSchemaError makes sure that the pointer of a schema error does not depend on
// the sequence of the errors of the validator. The pointer has only names of
// properties of the schema.
func TestSchemaError(t *testing.T) {
	props := map[string]bool{"email": true, "name": true, "a/b": true}
	fields := []httpx.FieldError{
		{Pointer: "/traits/name", Code: "invalid"}, {Pointer: "/traits/email", Code: "invalid"},
		{Pointer: "/traits", Code: "invalid"}, {Pointer: "/traits/email", Code: "invalid_email"},
	}
	for i := 0; i < 20; i++ {
		rand.Shuffle(len(fields), func(a, b int) { fields[a], fields[b] = fields[b], fields[a] })
		if e := schemaError(httpx.Invalid(fields...), props); e == nil || e.code != "invalid" || e.field != "/traits" {
			t.Fatalf("schemaError = %+v", e)
		}
		if e := schemaError(httpx.Invalid(fields[:0:0]...), props); e != nil {
			t.Fatalf("no fields: %+v", e)
		}
	}
	for ptr, want := range map[string]string{
		"/traits/name/0": "/traits/name", "/traits/secret.person@example.com": "/traits", "/traits/a~1b": "/traits/a~1b",
		"/traits/unknown/x": "/traits", "/schema_id": "/traits",
	} {
		if e := schemaError(httpx.Invalid(httpx.FieldError{Pointer: ptr, Code: "invalid"}), props); e == nil || e.field != want {
			t.Errorf("pointer %q: %+v, want %q", ptr, e, want)
		}
	}
	if e := schemaError(httpx.E(httpx.ErrNotFound, ""), props); e != nil {
		t.Fatalf("a different error: %+v", e)
	}
}

// The line of a directory account has the traits and an unverified identifier for
// each identifier trait with a text value. It has no credentials.
func TestDirectoryLine(t *testing.T) {
	props := []identity.Property{{Name: "email", Identifier: "email"}, {Name: "phone", Identifier: "phone"}, {Name: "name"}}
	for traits, want := range map[string]string{
		`{"email":"Ada@Example.com","name":"Ada"}`:     `{"identifiers":[{"type":"email","value":"Ada@Example.com","verified":false}],"traits":{"email":"Ada@Example.com","name":"Ada"}}`,
		`{"email":"a@example.com","phone":"+4420794"}`: `{"identifiers":[{"type":"email","value":"a@example.com","verified":false},{"type":"phone","value":"+4420794","verified":false}],"traits":{"email":"a@example.com","phone":"+4420794"}}`,
		`{"name":"No Mail","email":""}`:                `{"identifiers":[],"traits":{"name":"No Mail","email":""}}`,
		`not json`:                                     `{"identifiers":[],"traits":{}}`,
	} {
		if got := string(DirectoryLine(props, json.RawMessage(traits))); got != want {
			t.Errorf("%s: %s", traits, got)
		}
	}
	long := `{"name":"` + strings.Repeat("x", MaxLine) + `"}`
	if got := DirectoryLine(props, json.RawMessage(long)); got != nil {
		t.Fatalf("a long line has data: %d bytes", len(got))
	}
}
