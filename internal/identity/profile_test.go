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
		{Name: "nick"},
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
