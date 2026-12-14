package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/goccy/go-yaml"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// specURL is the resource URL of flow.yaml in the schema compiler.
const specURL = "https://oathid.dev/api/openapi/flow.yaml"

// operation is one operation of flow.yaml.
type operation struct {
	ID     string
	Method string
	Path   string
	// Body is the schema name of the request body, or an empty string.
	Body string
}

// spec is the content of flow.yaml that the vectors use.
type spec struct {
	// Version is the value of info.version.
	Version string
	// FlowTokenHeader is the header of the security scheme flowToken.
	FlowTokenHeader string
	ops             map[string]operation
	schemas         map[string]*jsonschema.Schema
	doc             map[string]any
}

// loadSpec reads flow.yaml and compiles the schemas of the vectors.
func loadSpec(path string) (*spec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	// The schema compiler takes the values of encoding/json.
	text, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(text))
	if err != nil {
		return nil, err
	}
	var plain map[string]any
	if err := json.Unmarshal(text, &plain); err != nil {
		return nil, err
	}
	s := &spec{ops: map[string]operation{}, schemas: map[string]*jsonschema.Schema{}, doc: plain}
	if s.Version, err = str(plain, "info", "version"); err != nil {
		return nil, err
	}
	if s.FlowTokenHeader, err = str(plain, "components", "securitySchemes", "flowToken", "name"); err != nil {
		return nil, err
	}
	if err := s.readOperations(); err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.AssertFormat()
	if err := c.AddResource(specURL, inst); err != nil {
		return nil, err
	}
	for _, name := range []string{"Flow", "Problem", "StartFlowRequest", "SubmitRequest"} {
		sch, err := c.Compile(specURL + "#/components/schemas/" + name)
		if err != nil {
			return nil, fmt.Errorf("schema %s: %w", name, err)
		}
		s.schemas[name] = sch
	}
	return s, nil
}

// str returns the string at the path of keys in v.
func str(v map[string]any, keys ...string) (string, error) {
	var cur any = v
	for _, k := range keys {
		m, ok := cur.(map[string]any)
		if !ok {
			return "", fmt.Errorf("flow.yaml: no object at %s", strings.Join(keys, "."))
		}
		cur = m[k]
	}
	out, ok := cur.(string)
	if !ok {
		return "", fmt.Errorf("flow.yaml: no string at %s", strings.Join(keys, "."))
	}
	return out, nil
}

// readOperations reads the operations of the paths of flow.yaml.
func (s *spec) readOperations() error {
	paths, ok := s.doc["paths"].(map[string]any)
	if !ok {
		return fmt.Errorf("flow.yaml: no paths")
	}
	for path, item := range paths {
		methods, ok := item.(map[string]any)
		if !ok {
			continue
		}
		for method, raw := range methods {
			op, ok := raw.(map[string]any)
			if !ok || method == "parameters" {
				continue
			}
			id, _ := op["operationId"].(string)
			o := operation{ID: id, Method: strings.ToUpper(method), Path: path}
			if rb, ok := op["requestBody"].(map[string]any); ok {
				ref, _ := str(rb, "content", "application/json", "schema", "$ref")
				o.Body = strings.TrimPrefix(ref, "#/components/schemas/")
			}
			s.ops[id] = o
		}
	}
	return nil
}

// validate validates the JSON value v against the schema name.
func (s *spec) validate(name string, v any) error {
	sch, ok := s.schemas[name]
	if !ok {
		return fmt.Errorf("no schema %s", name)
	}
	text, err := json.Marshal(v)
	if err != nil {
		return err
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(text))
	if err != nil {
		return err
	}
	return sch.Validate(inst)
}

// enum returns the enum values of the schema at the path of keys below
// components.schemas, for example "Flow", "properties", "state".
func (s *spec) enum(keys ...string) ([]string, error) {
	var cur any = s.doc["components"].(map[string]any)["schemas"]
	for _, k := range keys {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("flow.yaml: no schema at %s", strings.Join(keys, "."))
		}
		cur = m[k]
	}
	m, _ := cur.(map[string]any)
	list, ok := m["enum"].([]any)
	if !ok {
		return nil, fmt.Errorf("flow.yaml: no enum at %s", strings.Join(keys, "."))
	}
	out := make([]string, 0, len(list))
	for _, v := range list {
		if sv, ok := v.(string); ok {
			out = append(out, sv)
		}
	}
	return out, nil
}
