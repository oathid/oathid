package identity

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/oathid/oathid/internal/store"
)

func TestProperties(t *testing.T) {
	s := &store.IdentitySchema{ID: "sch_test", Schema: json.RawMessage(`{
		"type": "object",
		"properties": {
			"name": {"type": "string", "maxLength": 200},
			"email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email"}},
			"age": {"type": "integer"},
			"company": {"type": "string", "title": "Company"},
			"nick": {"type": ["string", "null"]},
			"tags": true,
			"bad": {"type": "string", "title": 7, "x-oathid": "email"}
		},
		"required": ["email", "company"]
	}`)}
	got, err := Properties(s)
	if err != nil {
		t.Fatal(err)
	}
	want := []Property{
		{Name: "name", Type: "string"},
		{Name: "email", Type: "string", Format: "email", Required: true, Identifier: "email"},
		{Name: "age", Type: "integer"},
		{Name: "company", Type: "string", Title: "Company", Required: true},
		{Name: "nick", Types: []string{"string", "null"}},
		{Name: "tags"},
		{Name: "bad", Type: "string"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Properties =\n%+v\nwant\n%+v", got, want)
	}

	def, err := Properties(&store.IdentitySchema{ID: store.DefaultSchemaID, Schema: json.RawMessage(store.DefaultSchema)})
	if err != nil || len(def) != 2 || def[0].Name != "email" || def[0].Identifier != "email" || def[1].Name != "name" {
		t.Fatalf("default schema: %+v %v", def, err)
	}
	if got, err := Properties(&store.IdentitySchema{Schema: json.RawMessage(`{"type": "object"}`)}); err != nil || got != nil {
		t.Fatalf("no properties: %+v %v", got, err)
	}
	if got, err := Properties(&store.IdentitySchema{Schema: json.RawMessage(`{"properties": {"a": {"type": "string"}}, "required": "a"}`)}); err != nil ||
		len(got) != 1 || got[0].Required {
		t.Fatalf("required is not a list: %+v %v", got, err)
	}
	for _, bad := range []string{`{"properties": []}`, `{"properties": 1}`, `not json`} {
		if _, err := Properties(&store.IdentitySchema{Schema: json.RawMessage(bad)}); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
}

func TestNecessary(t *testing.T) {
	s := &store.IdentitySchema{ID: "sch_necessary", Schema: json.RawMessage(`{
		"type": "object",
		"properties": {
			"name": {"type": "string"},
			"email": {"type": "string", "x-oathid": {"identifier": "email"}},
			"address": {"type": "object"},
			"tags": {"type": ["array", "null"]},
			"extra": {"type": "object"}
		},
		"required": ["tags", "email", "address", "nickname"]
	}`)}
	got, err := Necessary(s)
	if err != nil {
		t.Fatal(err)
	}
	want := []Property{
		{Name: "email", Type: "string", Required: true, Identifier: "email"},
		{Name: "address", Type: "object", Required: true},
		{Name: "tags", Types: []string{"array", "null"}, Required: true},
		{Name: "nickname", Required: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Necessary =\n%+v\nwant\n%+v", got, want)
	}
	// The object extra is not necessary.
	if names, err := StructuredNecessary(s); err != nil || !reflect.DeepEqual(names, []string{"address", "tags"}) {
		t.Fatalf("StructuredNecessary = %v %v", names, err)
	}
	def := &store.IdentitySchema{ID: store.DefaultSchemaID, Schema: json.RawMessage(store.DefaultSchema)}
	if names, err := StructuredNecessary(def); err != nil || names != nil {
		t.Fatalf("default schema: %v %v", names, err)
	}
	if _, err := Necessary(&store.IdentitySchema{Schema: json.RawMessage(`not json`)}); err == nil {
		t.Fatal("no error for a schema that is not JSON")
	}
}

func TestMissing(t *testing.T) {
	s := &store.IdentitySchema{TenantID: "ten_missing", ID: "sch_missing", Schema: json.RawMessage(`{
		"type": "object",
		"properties": {
			"email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email"}},
			"name": {"type": "string", "maxLength": 5},
			"company": {"type": "string"},
			"age": {"type": "integer"}
		},
		"required": ["email", "company", "age"],
		"additionalProperties": false
	}`)}
	names := func(ps []Property) []string {
		var out []string
		for _, p := range ps {
			out = append(out, p.Name)
		}
		return out
	}
	for _, c := range []struct {
		traits  string
		missing []string
		ok      bool
	}{
		{`{"email": "a@example.com", "company": "Acme", "age": 3}`, nil, true},
		{`{"email": "a@example.com"}`, []string{"company", "age"}, true},
		{`{"email": "a@example.com", "company": "", "age": null}`, []string{"company", "age"}, true},
		{`{}`, []string{"email", "company", "age"}, true},
		// A value that the schema refuses: no value of the missing traits can help.
		{`{"email": "a@example.com", "name": "too long"}`, []string{"company", "age"}, false},
		{`{"email": "a@example.com", "other": 1}`, []string{"company", "age"}, false},
		{`{"email": "a@example.com", "age": "3"}`, []string{"company"}, false},
	} {
		got, ok, err := Missing(s, json.RawMessage(c.traits))
		if err != nil || ok != c.ok || !reflect.DeepEqual(names(got), c.missing) {
			t.Errorf("%s: %v %v %v, want %v %v", c.traits, names(got), ok, err, c.missing, c.ok)
		}
	}
	// A different required keyword in the schema is not a missing trait of the step.
	cond := &store.IdentitySchema{TenantID: "ten_missing", ID: "sch_cond", Schema: json.RawMessage(`{
		"type": "object",
		"properties": {"country": {"type": "string"}, "state": {"type": "string"}},
		"required": ["country"],
		"if": {"properties": {"country": {"const": "US"}}},
		"then": {"required": ["state"]}
	}`)}
	if got, ok, err := Missing(cond, json.RawMessage(`{"country": "US"}`)); err != nil || ok || got != nil {
		t.Errorf("if/then: %v %v %v", names(got), ok, err)
	}
	if got, ok, err := Missing(cond, json.RawMessage(`{"country": "FR"}`)); err != nil || !ok || got != nil {
		t.Errorf("no condition: %v %v %v", names(got), ok, err)
	}
	if _, _, err := Missing(s, json.RawMessage(`not json`)); err == nil {
		t.Error("no error for traits that are not JSON")
	}
}

func TestValueType(t *testing.T) {
	for _, c := range []struct {
		p    Property
		want string
	}{
		{Property{Type: "string"}, "string"},
		{Property{Types: []string{"integer", "null"}}, "integer"},
		{Property{Types: []string{"null", "object"}}, "object"},
		{Property{Types: []string{"string", "integer"}}, ""},
		{Property{Types: []string{"null"}}, ""},
		{Property{}, ""},
	} {
		if got := c.p.ValueType(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.p, got, c.want)
		}
	}
}
