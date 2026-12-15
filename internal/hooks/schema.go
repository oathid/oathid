package hooks

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// responseSchemas are the JSON Schemas of the response bodies of the hooks, from
// api/openapi/hooks.yaml without the annotations (description and example). A test
// compares them with hooks.yaml. A hook without a schema here has no response body
// that OathID reads.
var responseSchemas = map[string]string{
	BeforeRegistrationHook: `{
		"type": "object",
		"required": ["action"],
		"properties": {
			"action": {"type": "string", "enum": ["allow", "deny"]},
			"traits": {"type": ["object", "null"], "additionalProperties": true},
			"message": {
				"type": ["object", "null"],
				"required": ["key"],
				"properties": {"key": {"type": "string"}, "text": {"type": "string"}}
			}
		}
	}`,
	BeforeTokenHook: `{
		"type": "object",
		"required": ["action"],
		"properties": {
			"action": {"type": "string", "enum": ["allow", "deny"]},
			"access_token_claims": {"type": ["object", "null"], "additionalProperties": true},
			"id_token_claims": {"type": ["object", "null"], "additionalProperties": true},
			"message": {
				"type": ["object", "null"],
				"required": ["key"],
				"properties": {"key": {"type": "string"}, "text": {"type": "string"}}
			}
		}
	}`,
	MigrateCredentialHook: `{
		"type": "object",
		"required": ["action"],
		"properties": {
			"action": {"type": "string", "enum": ["migrate", "reject", "not_found"]},
			"identity": {
				"type": ["object", "null"],
				"required": ["traits", "identifiers"],
				"properties": {
					"traits": {"type": "object", "additionalProperties": true},
					"identifiers": {
						"type": "array",
						"items": {
							"type": "object",
							"required": ["type", "value", "verified"],
							"properties": {
								"type": {"type": "string", "enum": ["email", "phone"]},
								"value": {"type": "string"},
								"verified": {"type": "boolean"}
							}
						}
					}
				}
			}
		}
	}`,
}

// compiledSchemas are the compiled responseSchemas.
var compiledSchemas = compileSchemas()

func compileSchemas() map[string]*jsonschema.Schema {
	out := map[string]*jsonschema.Schema{}
	for name, src := range responseSchemas {
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader([]byte(src)))
		if err != nil {
			panic(fmt.Sprintf("hooks: the response schema of %s is not valid JSON: %v", name, err))
		}
		c := jsonschema.NewCompiler()
		url := "oathid:///hooks/" + name + ".json"
		if err := c.AddResource(url, doc); err != nil {
			panic(fmt.Sprintf("hooks: the response schema of %s: %v", name, err))
		}
		s, err := c.Compile(url)
		if err != nil {
			panic(fmt.Sprintf("hooks: the response schema of %s does not compile: %v", name, err))
		}
		out[name] = s
	}
	return out
}

// errSchema tells that a response body does not agree with the schema of the hook.
// The error does not contain the body, because the body can contain personal data.
var errSchema = errors.New("the response body does not agree with the schema of the hook")

// errDecode tells that a response body agrees with the schema of the hook, but OathID
// cannot decode it. For example, a number is too large. The error does not contain
// the body.
var errDecode = errors.New("the response body agrees with the schema of the hook, but OathID cannot decode it")

// errDenyNotValid tells that a response body has the action deny, but does not agree
// with the schema of the hook. For the two failure policies, the result is a deny with
// the default message. The breaker does not count it, and its state does not change.
// A response with the action deny must never become an allow.
var errDenyNotValid = errors.New("the response body has the action deny, but does not agree with the schema of the hook")

// hasDeny tells if the hook has the action deny: before_registration and
// before_token. A deny that does not agree with the schema stays a deny only for
// these hooks.
func hasDeny(name string) bool { return name == BeforeRegistrationHook || name == BeforeTokenHook }

// isDeny tells if a response body is a JSON object with the member action (exact
// name) and the value deny.
func isDeny(body []byte) bool {
	var action string
	return decodeMembers(body, map[string]any{"action": &action}) == nil && action == "deny"
}

// validateResponse does a check of a response body against the schema of the hook.
func validateResponse(name string, body []byte) error {
	s, ok := compiledSchemas[name]
	if !ok {
		return fmt.Errorf("hooks: %s has no response schema", name)
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(body))
	if err != nil {
		return errors.New("the response body is not valid JSON")
	}
	if s.Validate(v) != nil {
		return errSchema
	}
	return nil
}
