package modconfig_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/oathid/oathid/ext/email"
	"github.com/oathid/oathid/internal/modconfig"
	"github.com/oathid/oathid/module"
)

type nopSender struct{}

func (nopSender) Send(context.Context, email.Message) error { return nil }

func newSender(module.Context) (email.Sender, error) { return nopSender{}, nil }

func init() {
	module.Register(module.EmailSenderV1, module.Info[email.Sender]{ID: "email.test_schema", CoreAPI: module.CoreAPIv1_1, New: newSender,
		ConfigSchema: json.RawMessage(`{
			"type": "object",
			"properties": {
				"region": {"enum": ["eu", "us"]},
				"endpoint": {"type": "string", "format": "uri"},
				"limits": {"type": "object", "properties": {"per_minute": {"type": "integer", "minimum": 1}}}
			},
			"required": ["region"],
			"additionalProperties": false
		}`)})
	module.Register(module.EmailSenderV1, module.Info[email.Sender]{ID: "email.test_none", CoreAPI: module.CoreAPIv1_1, New: newSender})
}

func TestValidate(t *testing.T) {
	for _, c := range []struct {
		name string
		id   string
		cfg  string
		want []modconfig.FieldError
	}{
		{"valid", "email.test_schema", `{"region": "eu", "endpoint": "https://mail.example.com", "limits": {"per_minute": 5}}`, nil},
		{"missing member", "email.test_schema", `{}`, []modconfig.FieldError{{Detail: "missing property 'region'"}}},
		{"no configuration is an empty object", "email.test_schema", ``, []modconfig.FieldError{{Detail: "missing property 'region'"}}},
		{"value not in the enum", "email.test_schema", `{"region": "mars"}`, []modconfig.FieldError{{Pointer: "/region"}}},
		{"format", "email.test_schema", `{"region": "eu", "endpoint": "not a uri"}`, []modconfig.FieldError{{Pointer: "/endpoint"}}},
		{"nested", "email.test_schema", `{"region": "eu", "limits": {"per_minute": 0}}`, []modconfig.FieldError{{Pointer: "/limits/per_minute"}}},
		{"unknown member", "email.test_schema", `{"region": "eu", "api_key": "x"}`, []modconfig.FieldError{{}}},
		{"not an object", "email.test_schema", `["eu"]`, []modconfig.FieldError{{Detail: "the configuration must be a JSON object"}}},
		{"no schema accepts an empty object", "email.test_none", `{}`, nil},
		{"no schema accepts no configuration", "email.test_none", ``, nil},
		{"no schema refuses a member", "email.test_none", `{"region": "eu"}`, []modconfig.FieldError{{}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := modconfig.Validate(c.id, json.RawMessage(c.cfg))
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(c.want) {
				t.Fatalf("errors %+v, want %+v", got, c.want)
			}
			for i, w := range c.want {
				if got[i].Pointer != w.Pointer || got[i].Detail == "" || (w.Detail != "" && got[i].Detail != w.Detail) {
					t.Errorf("error %+v, want %+v", got[i], w)
				}
			}
		})
	}
	if _, err := modconfig.Validate("email.nothere", nil); !errors.Is(err, module.ErrUnknownModule) {
		t.Fatalf("unknown module: %v", err)
	}
}

// The schemas of the modules of the binary compile. A schema that is a JSON object
// but not a valid JSON Schema stops the check, and the error names the module.
func TestCheckSchemas(t *testing.T) {
	if err := modconfig.CheckSchemas(); err != nil {
		t.Fatal(err)
	}
	// The registry has no Unregister outside its tests, thus the module stays
	// registered. The other tests of this package do not call CheckSchemas.
	module.Register(module.EmailSenderV1, module.Info[email.Sender]{ID: "email.test_bad_schema", CoreAPI: module.CoreAPIv1_1, New: newSender,
		ConfigSchema: json.RawMessage(`{"type": 5}`)})
	err := modconfig.CheckSchemas()
	if err == nil || !strings.Contains(err.Error(), "email.test_bad_schema") {
		t.Fatalf("error %v", err)
	}
	if _, err := modconfig.Validate("email.test_bad_schema", nil); err == nil {
		t.Fatal("Validate with an incorrect schema")
	}
	// The other modules stay valid.
	if got, err := modconfig.Validate("email.test_schema", json.RawMessage(`{"region": "us"}`)); err != nil || !reflect.DeepEqual(got, []modconfig.FieldError(nil)) {
		t.Fatalf("%+v %v", got, err)
	}
}
