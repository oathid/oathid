package identity

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/oathid/oathid/internal/store"
)

// Property is one property of the traits in an identity schema.
type Property struct {
	// Name is the name of the trait.
	Name string
	// Type is the JSON Schema type, for example "string". It is empty if the schema
	// does not give one type.
	Type string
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
	_ = json.Unmarshal(m["type"], &p.Type)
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
