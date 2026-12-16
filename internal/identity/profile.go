package identity

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"

	"github.com/oathid/oathid/internal/store"
)

// Property is one property of the traits in an identity schema.
type Property struct {
	// Name is the name of the trait.
	Name string
	// Type is the JSON Schema type, for example "string". It is empty if the schema
	// does not give one type.
	Type string
	// Types are the members of the keyword type if it is a list, for example
	// ["string", "null"].
	Types []string
	// Format is the JSON Schema format, for example "email".
	Format string
	// Title is the title of the property in the schema, or an empty string.
	Title string
	// Required tells that the trait is necessary in the schema.
	Required bool
	// Identifier is the identifier type of the property ("email" or "phone"), or an empty
	// string if the property is not an identifier.
	Identifier string
}

// Properties returns the top-level properties of the traits in the sequence of the
// schema document. The decode is lenient. A property that is not a JSON object, for
// example the boolean schema true, gives only its name. A member with a type that is
// not correct stays empty.
func Properties(s *store.IdentitySchema) ([]Property, error) {
	var doc struct {
		Properties json.RawMessage `json:"properties"`
		Required   json.RawMessage `json:"required"`
	}
	if err := json.Unmarshal(s.Schema, &doc); err != nil {
		return nil, fmt.Errorf("identity schema %s: %w", s.ID, err)
	}
	if len(doc.Properties) == 0 {
		return nil, nil
	}
	required := map[string]bool{}
	var names []string
	if json.Unmarshal(doc.Required, &names) == nil {
		for _, r := range names {
			required[r] = true
		}
	}
	keys, err := objectKeys(doc.Properties)
	if err != nil {
		return nil, fmt.Errorf("identity schema %s: %w", s.ID, err)
	}
	var props map[string]json.RawMessage
	if err := json.Unmarshal(doc.Properties, &props); err != nil {
		return nil, fmt.Errorf("identity schema %s: %w", s.ID, err)
	}
	out := make([]Property, 0, len(keys))
	for _, name := range keys {
		out = append(out, property(name, props[name], required[name]))
	}
	return out, nil
}

// property decodes one property of the schema. Each member that is not correct
// stays empty.
func property(name string, raw json.RawMessage, required bool) Property {
	p := Property{Name: name, Required: required}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return p
	}
	if json.Unmarshal(m["type"], &p.Type) != nil {
		_ = json.Unmarshal(m["type"], &p.Types)
	}
	_ = json.Unmarshal(m["format"], &p.Format)
	_ = json.Unmarshal(m["title"], &p.Title)
	var ext struct {
		Identifier string `json:"identifier"`
	}
	if json.Unmarshal(m["x-oathid"], &ext) == nil {
		p.Identifier = ext.Identifier
	}
	return p
}

// ValueType returns the JSON type of a value of the trait that is not null. This is
// Type, or the one member of Types that is not "null". It returns an empty string if
// the schema does not give one such type.
func (p Property) ValueType() string {
	if p.Type != "" {
		return p.Type
	}
	t := ""
	for _, v := range p.Types {
		if v == "null" {
			continue
		}
		if t != "" {
			return ""
		}
		t = v
	}
	return t
}

// objectKeys returns the keys of a JSON object in the sequence of the document.
func objectKeys(raw json.RawMessage) ([]string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errors.New("the properties are not a JSON object")
	}
	var keys []string
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := tok.(string)
		if !ok {
			return nil, errors.New("the properties are not a JSON object")
		}
		keys = append(keys, key)
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return nil, err
		}
	}
	return keys, nil
}

// IdentifierTrait returns the name of the first property of the schema that is an
// identifier of the type typ ("email" or "phone"), in the sequence of the schema
// document. It returns an empty string if the schema has no such property.
func IdentifierTrait(s *store.IdentitySchema, typ string) (string, error) {
	props, err := Properties(s)
	if err != nil {
		return "", err
	}
	// A trait with the name of the type (for example "email") comes first. Else the
	// first identifier trait of the type in the sequence of the properties.
	first := ""
	for _, p := range props {
		if p.Identifier != typ {
			continue
		}
		if p.Name == typ {
			return p.Name, nil
		}
		if first == "" {
			first = p.Name
		}
	}
	return first, nil
}

// requiredNames returns the names in the keyword required of the schema. A value
// that is not a list of strings gives no names.
func requiredNames(s *store.IdentitySchema) ([]string, error) {
	var doc struct {
		Required json.RawMessage `json:"required"`
	}
	if err := json.Unmarshal(s.Schema, &doc); err != nil {
		return nil, fmt.Errorf("identity schema %s: %w", s.ID, err)
	}
	var names []string
	if json.Unmarshal(doc.Required, &names) != nil {
		return nil, nil
	}
	return names, nil
}

// Necessary returns the necessary traits of the schema: the properties that the
// keyword "required" names, in the sequence of the schema document. A name in
// "required" without a property comes after the properties, with the name only.
func Necessary(s *store.IdentitySchema) ([]Property, error) {
	props, err := Properties(s)
	if err != nil {
		return nil, err
	}
	names, err := requiredNames(s)
	if err != nil {
		return nil, err
	}
	var out []Property
	for _, p := range props {
		if p.Required {
			out = append(out, p)
		}
	}
	for _, n := range names {
		if !slices.ContainsFunc(out, func(p Property) bool { return p.Name == n }) {
			out = append(out, Property{Name: n, Required: true})
		}
	}
	return out, nil
}

// StructuredNecessary returns the names of the necessary traits of the schema with
// the type object or array. The profile step of the Flow API cannot show such a
// trait (record 0032, item 57).
func StructuredNecessary(s *store.IdentitySchema) ([]string, error) {
	props, err := Necessary(s)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, p := range props {
		if t := p.ValueType(); t == "object" || t == "array" {
			out = append(out, p.Name)
		}
	}
	return out, nil
}

// Missing returns the necessary traits of the schema s that the traits do not have,
// in the sequence of Necessary. No member, the value null and an empty string are no
// value.
//
// The result ok is false if the traits have a different error in the schema. An
// example is a value that the schema refuses, or a member that the schema does not
// permit. Then no value of the missing traits can make the traits valid.
func Missing(s *store.IdentitySchema, traits json.RawMessage) (missing []Property, ok bool, err error) {
	necessary, err := Necessary(s)
	if err != nil {
		return nil, false, err
	}
	sch, err := compile(s)
	if err != nil {
		return nil, false, fmt.Errorf("identity schema %s: %w", s.ID, err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(traits))
	if err != nil {
		return nil, false, err
	}
	values, isObject := doc.(map[string]any)
	if !isObject {
		return nil, false, nil
	}
	names := map[string]bool{}
	for _, p := range necessary {
		if v, found := values[p.Name]; !found || v == nil || v == "" {
			missing = append(missing, p)
			names[p.Name] = true
			// The validation below sees the trait as not given.
			delete(values, p.Name)
		}
	}
	err = sch.Validate(values)
	if err == nil {
		return missing, true, nil
	}
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return nil, false, err
	}
	return missing, onlyMissing(ve, names), nil
}

// onlyMissing tells if each error of ve is a keyword required of the top level that
// names only traits of the set missing.
func onlyMissing(ve *jsonschema.ValidationError, missing map[string]bool) bool {
	if len(ve.Causes) > 0 {
		for _, c := range ve.Causes {
			if !onlyMissing(c, missing) {
				return false
			}
		}
		return true
	}
	r, isRequired := ve.ErrorKind.(*kind.Required)
	if !isRequired || len(ve.InstanceLocation) > 0 {
		return false
	}
	for _, n := range r.Missing {
		if !missing[n] {
			return false
		}
	}
	return true
}
