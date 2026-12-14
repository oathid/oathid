package hooks

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"

	"github.com/oathid/oathid/internal/store"
)

// stripAnnotations removes the keywords that do not change a validation.
func stripAnnotations(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, val := range x {
			switch k {
			case "description", "example", "examples", "title":
				continue
			}
			out[k] = stripAnnotations(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = stripAnnotations(val)
		}
		return out
	}
	return v
}

// normalize gives the JSON form of a value, as maps, slices and JSON values.
func normalize(t *testing.T, v any) any {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// The response schemas of the package are the response schemas of hooks.yaml: one
// for each hook with a JSON response, and no other.
func TestResponseSchemasAgreeWithHooksYAML(t *testing.T) {
	raw, err := os.ReadFile("../../api/openapi/hooks.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Webhooks map[string]struct {
			Post struct {
				Responses map[string]struct {
					Content map[string]struct {
						Schema map[string]any `yaml:"schema"`
					} `yaml:"content"`
				} `yaml:"responses"`
			} `yaml:"post"`
		} `yaml:"webhooks"`
		Components struct {
			Schemas map[string]any `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Webhooks) == 0 {
		t.Fatal("hooks.yaml has no webhooks")
	}
	seen := map[string]bool{}
	for name, wh := range doc.Webhooks {
		var schema map[string]any
		for _, r := range wh.Post.Responses {
			if c, ok := r.Content["application/json"]; ok {
				schema = c.Schema
			}
		}
		if schema == nil {
			if _, ok := responseSchemas[name]; ok {
				t.Errorf("%s: hooks.yaml has no response schema, but the package has one", name)
			}
			continue
		}
		seen[name] = true
		if ref, ok := schema["$ref"].(string); ok {
			schema, _ = doc.Components.Schemas[strings.TrimPrefix(ref, "#/components/schemas/")].(map[string]any)
		}
		src, ok := responseSchemas[name]
		if !ok {
			t.Errorf("%s: the package has no response schema", name)
			continue
		}
		var got any
		if err := json.Unmarshal([]byte(src), &got); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := normalize(t, stripAnnotations(schema))
		if !reflect.DeepEqual(normalize(t, got), want) {
			w, _ := json.Marshal(want)
			t.Errorf("%s: the response schema does not agree with hooks.yaml.\nwant %s\ngot  %s", name, w, src)
		}
	}
	for name := range responseSchemas {
		if !seen[name] {
			t.Errorf("%s: the package has a response schema that hooks.yaml does not have", name)
		}
	}
}

// A result that does not agree with the schema of the hook is a failure. The failure
// policy applies, and OathID does not use the result.
func TestResultThatDoesNotAgreeWithItsSchema(t *testing.T) {
	invalid := map[string][]string{
		BeforeTokenHook: {
			`{}`,
			`{"action":"maybe"}`,
			`{"action":"allow","access_token_claims":"tier=gold"}`,
			`{"action":"allow","id_token_claims":["tier"]}`,
			`{"action":"deny","message":{"text":"No key."}}`,
			`{"action":"deny","message":{"key":7}}`,
			`[{"action":"allow"}]`,
			`null`,
		},
		BeforeRegistrationHook: {
			`{"traits":{"name":"Ada"}}`,
			`{"action":"ALLOW"}`,
			`{"action":"allow","traits":"Ada"}`,
			`{"action":"allow","traits":null}`,
			`{"action":"deny","message":"No."}`,
		},
	}
	for hook, bodies := range invalid {
		for _, body := range bodies {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(body))
			}))
			for _, policy := range []string{"fail_closed", "fail_open"} {
				c := New(nil)
				hc := &store.HookConfig{URL: srv.URL, TimeoutMS: 1000, FailurePolicy: policy}
				tn := &store.Tenant{ID: "ten_schema"}
				var err error
				var changed bool
				switch hook {
				case BeforeTokenHook:
					tn.Settings.Hooks.BeforeToken = hc
					var res TokenResult
					res, err = c.BeforeToken(context.Background(), tn, TokenRequest{GrantType: "client_credentials"})
					changed = res.AccessTokenClaims != nil || res.IDTokenClaims != nil
				case BeforeRegistrationHook:
					tn.Settings.Hooks.BeforeRegistration = hc
					var traits json.RawMessage
					traits, err = c.BeforeRegistration(context.Background(), tn, "sch_default", []byte(`{"email":"ada@example.com"}`), Context{})
					changed = traits != nil
				}
				wantErr := policy == "fail_closed"
				if errors.Is(err, ErrFailed) != wantErr || (!wantErr && err != nil) || changed {
					t.Errorf("%s %s %s: err %v, result used %v", hook, policy, body, err, changed)
				}
			}
			srv.Close()
		}
	}
}

// The schemas accept each valid result of hooks.yaml.
func TestValidResults(t *testing.T) {
	valid := map[string][]string{
		BeforeTokenHook: {
			`{"action":"allow"}`,
			`{"action":"allow","access_token_claims":{"tier":"gold"},"id_token_claims":{}}`,
			`{"action":"deny","message":{"key":"error.custom","text":"No."}}`,
			`{"action":"allow","x_unknown":1}`,
		},
		BeforeRegistrationHook: {
			`{"action":"allow","traits":{"email":"ada@example.com"}}`,
			`{"action":"deny"}`,
		},
	}
	for hook, bodies := range valid {
		for _, body := range bodies {
			if err := validateResponse(hook, []byte(body)); err != nil {
				t.Errorf("%s %s: %v", hook, body, err)
			}
		}
	}
	if err := validateResponse(AfterRegistrationHook, []byte(`{}`)); err == nil {
		t.Error("after_registration has a response schema")
	}
	names := slices.Sorted(maps.Keys(compiledSchemas))
	if !slices.Equal(names, []string{BeforeRegistrationHook, BeforeTokenHook}) {
		t.Fatalf("compiled schemas %v", names)
	}
}
