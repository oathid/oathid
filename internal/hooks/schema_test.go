package hooks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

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
			`{"action":"allow","message":{"text":"No key."}}`,
			`[{"action":"allow"}]`,
			`[{"action":"deny"}]`,
			`null`,
		},
		BeforeRegistrationHook: {
			`{"traits":{"name":"Ada"}}`,
			`{"action":"ALLOW"}`,
			`{"action":"allow","traits":"Ada"}`,
			`{"action":"allow","traits":["Ada"]}`,
			`{"action":"Deny"}`,
		},
	}
	for hook, bodies := range invalid {
		for _, body := range bodies {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(body))
			}))
			for _, policy := range []string{"fail_closed", "fail_open"} {
				c := New(nil, testPolicy)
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
			`{"action":"allow","access_token_claims":null,"id_token_claims":null,"message":null}`,
			`{"action":"deny","message":null}`,
		},
		BeforeRegistrationHook: {
			`{"action":"allow","traits":{"email":"ada@example.com"}}`,
			`{"action":"allow","traits":null,"message":null}`,
			`{"action":"deny"}`,
		},
		MigrateCredentialHook: {
			`{"action":"not_found"}`,
			`{"action":"reject"}`,
			`{"action":"migrate","identity":{"traits":{"email":"ada@example.com"},"identifiers":[{"type":"email","value":"ada@example.com","verified":true}]}}`,
		},
	}
	for hook, bodies := range valid {
		for _, body := range bodies {
			if err := validateResponse(hook, []byte(body)); err != nil {
				t.Errorf("%s %s: %v", hook, body, err)
			}
		}
	}
	for _, body := range []string{
		`{"action":"migrate","identity":{"traits":{"email":"ada@example.com"}}}`,
		`{"action":"migrate","identity":{"traits":{},"identifiers":[{"type":"username","value":"ada","verified":true}]}}`,
		`{"action":"deny"}`,
	} {
		if err := validateResponse(MigrateCredentialHook, []byte(body)); err == nil {
			t.Errorf("%s %s: the schema accepts it", MigrateCredentialHook, body)
		}
	}
	if err := validateResponse(AfterRegistrationHook, []byte(`{}`)); err == nil {
		t.Error("after_registration has a response schema")
	}
	names := slices.Sorted(maps.Keys(compiledSchemas))
	if !slices.Equal(names, []string{BeforeRegistrationHook, BeforeTokenHook, MigrateCredentialHook}) {
		t.Fatalf("compiled schemas %v", names)
	}
}

// null in an optional member is the same as no member.
func TestNullIsNoMember(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"action":"allow","traits":null,"access_token_claims":null,"id_token_claims":null,"message":null}`))
	}))
	defer srv.Close()
	c := New(nil, testPolicy)
	hc := &store.HookConfig{URL: srv.URL, TimeoutMS: 1000}
	tn := &store.Tenant{ID: "ten_null", Settings: store.TenantSettings{Hooks: store.HookSettings{BeforeRegistration: hc, BeforeToken: hc}}}
	traits, err := c.BeforeRegistration(context.Background(), tn, "sch_default", []byte(`{"email":"ada@example.com"}`), Context{})
	if err != nil || traits != nil {
		t.Fatalf("before_registration: traits %s err %v", traits, err)
	}
	res, err := c.BeforeToken(context.Background(), tn, TokenRequest{GrantType: "client_credentials"})
	if err != nil || len(res.AccessTokenClaims) != 0 || len(res.IDTokenClaims) != 0 {
		t.Fatalf("before_token: res %v err %v", res, err)
	}
}

// A response with the action deny never becomes an allow. If a different member does
// not agree with the schema, the result is a deny with the default message, also for
// a fail_open hook. The breaker does not count the response, and its state does not
// change. Thus such responses alone cannot open the breaker.
func TestDenyThatDoesNotAgreeWithItsSchema(t *testing.T) {
	bodies := map[string][]string{
		BeforeTokenHook: {
			`{"action":"deny","message":{"text":"x"}}`,
			`{"action":"deny","message":{"key":7}}`,
			`{"action":"deny","message":"No."}`,
			`{"action":"deny","access_token_claims":"tier=gold"}`,
			`{"action":"deny","access_token_claims":{"n":1e400}}`,
		},
		BeforeRegistrationHook: {
			`{"action":"deny","message":{"text":"x"}}`,
			`{"action":"deny","message":"No."}`,
			`{"action":"deny","traits":"Ada"}`,
		},
	}
	defaults := map[string]string{BeforeTokenHook: "error.token_denied", BeforeRegistrationHook: "error.registration_denied"}
	n := 0
	for hook, list := range bodies {
		for _, body := range list {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(body))
			}))
			for _, policy := range []string{"fail_open", "fail_closed"} {
				n++
				c := New(nil, testPolicy)
				tn := &store.Tenant{ID: fmt.Sprintf("ten_invalid_deny_%d", n)}
				tn.Settings.Hooks = hookSettings(hook, &store.HookConfig{URL: srv.URL, TimeoutMS: 1000, FailurePolicy: policy})
				for range 2 * breakerThreshold {
					var denied *ErrDenied
					if err := callHook(c, tn, hook); !errors.As(err, &denied) || denied.Message.Key != defaults[hook] {
						t.Fatalf("%s %s %s: err %v, want a deny with the default message", hook, policy, body, err)
					}
				}
				if g := breakerGauge(t, hook, tn.ID); g != breakerClosed {
					t.Fatalf("%s %s %s: breaker state %v, want closed", hook, policy, body, g)
				}
			}
			srv.Close()
		}
	}
}

// The members of a result have exact names, as in the schema. The decoder of
// encoding/json also accepts a different letter case. A member with a different
// case cannot change the action, and it cannot change a deny into a failure.
func TestExactMemberNames(t *testing.T) {
	for _, hook := range []string{BeforeTokenHook, BeforeRegistrationHook} {
		for _, body := range []string{
			`{"action":"deny","ACTION":"allow"}`,
			`{"action":"deny","MESSAGE":"No."}`,
			`{"action":"deny","Message":{"key":7}}`,
		} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(body))
			}))
			tn := &store.Tenant{ID: "ten_exact_names"}
			tn.Settings.Hooks = hookSettings(hook, &store.HookConfig{URL: srv.URL, TimeoutMS: 1000, FailurePolicy: "fail_open"})
			var denied *ErrDenied
			if err := callHook(New(nil, testPolicy), tn, hook); !errors.As(err, &denied) {
				t.Errorf("%s %s: err %v, want a deny", hook, body, err)
			}
			srv.Close()
		}
	}
	d, err := decodeDecision(BeforeRegistrationHook, []byte(`{"action":"allow","Action":"deny","message":{"key":"a","KEY":"b"},"Traits":{"x":1}}`))
	if err != nil || d.Action != "allow" || d.Message.Key != "a" || d.Traits != nil {
		t.Fatalf("decision %+v err %v", d, err)
	}
}

func hookSettings(hook string, hc *store.HookConfig) store.HookSettings {
	if hook == BeforeTokenHook {
		return store.HookSettings{BeforeToken: hc}
	}
	return store.HookSettings{BeforeRegistration: hc}
}

// callHook calls before_token or before_registration and returns the error.
func callHook(c *Client, tn *store.Tenant, hook string) error {
	if hook == BeforeTokenHook {
		_, err := c.BeforeToken(context.Background(), tn, TokenRequest{GrantType: "client_credentials"})
		return err
	}
	_, err := c.BeforeRegistration(context.Background(), tn, "sch_default", []byte(`{"email":"ada@example.com"}`), Context{})
	return err
}

// A deny that does not agree with the schema does not change the count of the
// failures in a row. It is not a success, and it is not a failure.
func TestDenyThatDoesNotAgreeWithItsSchemaKeepsTheCount(t *testing.T) {
	bs := newBreakers(time.Now)
	const tid, hook = "ten_invalid_deny_count", BeforeTokenHook
	report := func(err error) {
		ok, trial := bs.allow(tid, hook)
		if !ok {
			t.Fatal("the breaker refused a call")
		}
		bs.done(tid, hook, trial, outcomeOf(context.Background(), err))
	}
	for range breakerThreshold - 1 {
		report(errSchema)
	}
	report(fmt.Errorf("hooks: %s: %w", hook, errDenyNotValid))
	if g := breakerGauge(t, hook, tid); g != breakerClosed {
		t.Fatalf("breaker state %v, want closed", g)
	}
	report(errSchema)
	if g := breakerGauge(t, hook, tid); g != breakerOpen {
		t.Fatalf("breaker state %v after %d failures in a row, want open", g, breakerThreshold)
	}
}
