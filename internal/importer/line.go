package importer

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/oathid/oathid/internal/httpx"
	"github.com/oathid/oathid/internal/identity"
	"github.com/oathid/oathid/internal/password"
	"github.com/oathid/oathid/internal/store"
)

// The codes of the line errors. A field error of the identity schema keeps its code,
// for example invalid. docs/how-to/import-identities.md gives each code.
const (
	CodeLineTooLong     = "line_too_long"
	CodeInvalidJSON     = "invalid_json"
	CodeInvalidType     = "invalid_type"
	CodeUnknownMember   = "unknown_member"
	CodeRequired        = "required"
	CodeInvalidEnum     = "invalid_enum"
	CodeInvalidEmail    = "invalid_email"
	CodeInvalidPhone    = "invalid_phone"
	CodeDuplicate       = "duplicate"
	CodeInvalidHash     = "invalid_hash"
	CodeNotInTraits     = "not_in_traits"
	CodeIdentifierTaken = "identifier_taken"
	CodeInvalidData     = "invalid_data"
)

// lineError is the error of one line: a code and a JSON Pointer into the line. The
// pointer has no value of the file.
type lineError struct {
	code, field string
}

func (e *lineError) Error() string { return "line error " + e.code + " " + e.field }

func fieldErr(code, field string) *lineError { return &lineError{code: code, field: field} }

// lineIdentifier is an identifier of a line, with the normalized value.
type lineIdentifier struct {
	typ, value string
	verified   bool
}

// parsedLine is a line after the syntax check.
type parsedLine struct {
	traits      json.RawMessage
	identifiers []lineIdentifier
	// hash is the password hash, or "".
	hash string
}

// members decodes a JSON object. It returns nil if raw is not an object. It returns
// false if the object has a member that is not in names.
func members(raw json.RawMessage, names ...string) (map[string]json.RawMessage, bool) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return nil, true
	}
	for k := range m {
		found := false
		for _, n := range names {
			found = found || k == n
		}
		if !found {
			return m, false
		}
	}
	return m, true
}

// absent tells if a member is not there or is null.
func absent(raw json.RawMessage) bool {
	return len(raw) == 0 || string(bytes.TrimSpace(raw)) == "null"
}

// str decodes a string member. It returns a line error with the pointer for a member
// that is absent or that is not a string.
func str(m map[string]json.RawMessage, name, ptr string) (string, *lineError) {
	raw := m[name]
	if absent(raw) {
		return "", fieldErr(CodeRequired, ptr+"/"+name)
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", fieldErr(CodeInvalidType, ptr+"/"+name)
	}
	return s, nil
}

// parseLine does the syntax check of a line (the schema IdentityImportLine). It does
// not use the store.
func parseLine(data []byte) (*parsedLine, *lineError) {
	if data == nil {
		return nil, fieldErr(CodeLineTooLong, "")
	}
	if !json.Valid(data) {
		return nil, fieldErr(CodeInvalidJSON, "")
	}
	top, known := members(data, "traits", "identifiers", "credentials")
	if top == nil {
		return nil, fieldErr(CodeInvalidType, "")
	}
	if !known {
		return nil, fieldErr(CodeUnknownMember, "")
	}
	out := &parsedLine{}

	// traits
	if absent(top["traits"]) {
		return nil, fieldErr(CodeRequired, "/traits")
	}
	if t := bytes.TrimSpace(top["traits"]); t[0] != '{' {
		return nil, fieldErr(CodeInvalidType, "/traits")
	}
	out.traits = top["traits"]

	// identifiers
	if absent(top["identifiers"]) {
		return nil, fieldErr(CodeRequired, "/identifiers")
	}
	var ids []json.RawMessage
	if err := json.Unmarshal(top["identifiers"], &ids); err != nil {
		return nil, fieldErr(CodeInvalidType, "/identifiers")
	}
	if len(ids) == 0 {
		return nil, fieldErr(CodeRequired, "/identifiers")
	}
	seen := map[string]bool{}
	for i, raw := range ids {
		ptr := "/identifiers/" + strconv.Itoa(i)
		m, known := members(raw, "type", "value", "verified")
		if m == nil {
			return nil, fieldErr(CodeInvalidType, ptr)
		}
		if !known {
			return nil, fieldErr(CodeUnknownMember, ptr)
		}
		typ, lerr := str(m, "type", ptr)
		if lerr != nil {
			return nil, lerr
		}
		value, lerr := str(m, "value", ptr)
		if lerr != nil {
			return nil, lerr
		}
		var ok bool
		switch typ {
		case "email":
			var err error
			value, err = identity.NormalizeEmail(value)
			if ok = err == nil; !ok {
				return nil, fieldErr(CodeInvalidEmail, ptr+"/value")
			}
		case "phone":
			// The normalization of the flow and of the Admin API (record 0032, item 2).
			var err error
			value, err = identity.NormalizePhone(value)
			if ok = err == nil; !ok {
				return nil, fieldErr(CodeInvalidPhone, ptr+"/value")
			}
		default:
			return nil, fieldErr(CodeInvalidEnum, ptr+"/type")
		}
		if absent(m["verified"]) {
			return nil, fieldErr(CodeRequired, ptr+"/verified")
		}
		var verified bool
		if err := json.Unmarshal(m["verified"], &verified); err != nil {
			return nil, fieldErr(CodeInvalidType, ptr+"/verified")
		}
		if seen[typ+"\x00"+value] {
			return nil, fieldErr(CodeDuplicate, ptr)
		}
		seen[typ+"\x00"+value] = true
		out.identifiers = append(out.identifiers, lineIdentifier{typ: typ, value: value, verified: verified})
	}

	// credentials (optional, item 48)
	if absent(top["credentials"]) {
		return out, nil
	}
	var creds []json.RawMessage
	if err := json.Unmarshal(top["credentials"], &creds); err != nil {
		return nil, fieldErr(CodeInvalidType, "/credentials")
	}
	for i, raw := range creds {
		ptr := "/credentials/" + strconv.Itoa(i)
		m, known := members(raw, "type", "hash")
		if m == nil {
			return nil, fieldErr(CodeInvalidType, ptr)
		}
		if !known {
			return nil, fieldErr(CodeUnknownMember, ptr)
		}
		typ, lerr := str(m, "type", ptr)
		if lerr != nil {
			return nil, lerr
		}
		if typ != store.CredentialPassword {
			return nil, fieldErr(CodeInvalidEnum, ptr+"/type")
		}
		hash, lerr := str(m, "hash", ptr)
		if lerr != nil {
			return nil, lerr
		}
		if out.hash != "" {
			return nil, fieldErr(CodeDuplicate, ptr)
		}
		// The check reads the parameters without a hash calculation. A hash with a
		// parameter outside the limits gives an error here, not at the sign-in.
		if err := password.CheckHash(hash); err != nil {
			return nil, fieldErr(CodeInvalidHash, ptr+"/hash")
		}
		out.hash = hash
	}
	return out, nil
}

// schemaError changes an error of identity.Prepare into a line error. The pointer
// keeps only a name of a property of the schema, thus it has no key of the file. It
// returns nil for an error that is not a validation error.
func schemaError(err error, props map[string]bool) *lineError {
	var he *httpx.Error
	if !errors.As(err, &he) || he.Code != httpx.ErrValidationFailed || len(he.Fields) == 0 {
		return nil
	}
	// The validator gives the errors in a sequence that can change from one call to
	// the next. The first error in the sequence of the pointers is the same at each
	// run of a file.
	f := slices.MinFunc(he.Fields, func(a, b httpx.FieldError) int {
		return cmp.Or(strings.Compare(a.Pointer, b.Pointer), strings.Compare(a.Code, b.Code))
	})
	field := "/traits"
	if rest, ok := strings.CutPrefix(f.Pointer, "/traits/"); ok {
		seg, _, _ := strings.Cut(rest, "/")
		if props[strings.ReplaceAll(strings.ReplaceAll(seg, "~1", "/"), "~0", "~")] {
			field += "/" + seg
		}
	}
	return fieldErr(f.Code, field)
}

// DirectoryLine makes the import line of an account of a directory (record 0032,
// item 71). The line has the traits of the account and an identifier for each
// identifier trait of the schema (props) that has a text value. Each identifier is
// unverified: the directory does not prove that the person owns the address. The
// line has no credentials: a directory gives no password hashes. The worker applies
// the rules of each line to the line. A line that is longer than MaxLine gets no
// data, thus the error line_too_long.
func DirectoryLine(props []identity.Property, traits json.RawMessage) []byte {
	var values map[string]any
	if json.Unmarshal(traits, &values) != nil || values == nil {
		values = map[string]any{}
		traits = json.RawMessage("{}")
	}
	ids := []map[string]any{}
	for _, p := range props {
		if p.Identifier == "" {
			continue
		}
		if v, ok := values[p.Name].(string); ok && v != "" {
			ids = append(ids, map[string]any{"type": p.Identifier, "value": v, "verified": false})
		}
	}
	line, err := json.Marshal(map[string]any{"traits": traits, "identifiers": ids})
	if err != nil || len(line) > MaxLine {
		return nil
	}
	return line
}
