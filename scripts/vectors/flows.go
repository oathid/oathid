package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/oathid/oathid/internal/flow"
)

// response is an HTTP response of a vector. Body is the JSON body, or null.
// BodyText is the body that is not JSON. It is empty for a JSON body.
type response struct {
	Status   int               `json:"status"`
	Headers  map[string]string `json:"headers"`
	Body     any               `json:"body"`
	BodyText string            `json:"body_text,omitempty"`
}

// responseVector is a vector of flows.json, compat.json and problems.json.
type responseVector struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	// Source is the server part that sends the response: flow_api,
	// token_endpoint or resource_server.
	Source   string   `json:"source"`
	Response response `json:"response"`
	Expect   any      `json:"expect"`
}

// flowExpect is the expected result of a response with a flow.
type flowExpect struct {
	Outcome string      `json:"outcome"`
	Flow    flowSummary `json:"flow"`
	// Unknown are the JSON Pointers of the values that the contract does not
	// have. The SDK keeps each one as an unknown value.
	Unknown []string `json:"unknown"`
	// Ignored are the JSON Pointers of the members that the contract does not
	// have. The SDK ignores them.
	Ignored []string `json:"ignored"`
}

// flowSummary is the content of a flow that an SDK compares after the decode.
type flowSummary struct {
	ID        string       `json:"id"`
	Type      string       `json:"type"`
	Mode      string       `json:"mode"`
	State     string       `json:"state"`
	FlowToken *string      `json:"flow_token"`
	CSRFToken *string      `json:"csrf_token"`
	Step      *stepSummary `json:"step"`
	Result    *string      `json:"result"`
}

type stepSummary struct {
	Name     string        `json:"name"`
	Messages []string      `json:"messages"`
	Nodes    []nodeSummary `json:"nodes"`
}

type nodeSummary struct {
	Type     string   `json:"type"`
	Name     string   `json:"name"`
	Group    *string  `json:"group"`
	Messages []string `json:"messages"`
}

// decode returns the JSON value of raw, with numbers as json.Number.
func decode(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

func optString(m map[string]any, key string) *string {
	if v, ok := m[key].(string); ok {
		return &v
	}
	return nil
}

func messageKeys(v any) []string {
	out := []string{}
	list, _ := v.([]any)
	for _, item := range list {
		if m, ok := item.(map[string]any); ok {
			if k, ok := m["key"].(string); ok {
				out = append(out, k)
			}
		}
	}
	return out
}

// summarize makes the summary of a flow body.
func summarize(body any) (flowSummary, error) {
	m, ok := body.(map[string]any)
	if !ok {
		return flowSummary{}, fmt.Errorf("the body is not an object")
	}
	s := flowSummary{FlowToken: optString(m, "flow_token"), CSRFToken: optString(m, "csrf_token")}
	s.ID, _ = m["id"].(string)
	s.Type, _ = m["type"].(string)
	s.Mode, _ = m["mode"].(string)
	s.State, _ = m["state"].(string)
	if st, ok := m["step"].(map[string]any); ok {
		ss := &stepSummary{Messages: messageKeys(st["messages"]), Nodes: []nodeSummary{}}
		ss.Name, _ = st["name"].(string)
		nodes, _ := st["nodes"].([]any)
		for _, raw := range nodes {
			n, _ := raw.(map[string]any)
			ns := nodeSummary{Group: optString(n, "group"), Messages: messageKeys(n["messages"])}
			ns.Type, _ = n["type"].(string)
			ns.Name, _ = n["name"].(string)
			ss.Nodes = append(ss.Nodes, ns)
		}
		s.Step = ss
	}
	if r, ok := m["result"].(map[string]any); ok {
		s.Result = optString(r, "type")
	}
	return s, nil
}

// buildFlows makes the vectors of flows.json from the samples of the server.
func buildFlows(s *spec) (any, int, error) {
	samples, err := flow.ContractSamples()
	if err != nil {
		return nil, 0, err
	}
	seen := map[string]bool{}
	types, states, modes, nodeTypes, results := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	var out []responseVector
	for _, c := range samples {
		if seen[c.ID] {
			return nil, 0, fmt.Errorf("two samples have the ID %s", c.ID)
		}
		seen[c.ID] = true
		body, err := decode(c.Flow)
		if err != nil {
			return nil, 0, fmt.Errorf("%s: %w", c.ID, err)
		}
		if err := s.validate("Flow", body); err != nil {
			return nil, 0, fmt.Errorf("%s: the flow is not valid against the Flow schema: %w", c.ID, err)
		}
		v, err := flowVector(c.ID, c.Description, c.Status, body, c.Flow)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, v)
	}
	contract, err := contractVectors(s, samples, contractCases)
	if err != nil {
		return nil, 0, err
	}
	out = append(out, contract...)
	for _, v := range out {
		sum := v.Expect.(flowExpect).Flow
		types[sum.Type], states[sum.State], modes[sum.Mode] = true, true, true
		if sum.Step != nil {
			for _, n := range sum.Step.Nodes {
				nodeTypes[n.Type] = true
			}
		}
		if sum.Result != nil {
			results[*sum.Result] = true
		}
	}
	// Each value of the contract has at least one vector.
	need := []struct {
		what string
		keys []string
		got  map[string]bool
	}{}
	for _, e := range []struct {
		what string
		path []string
		got  map[string]bool
	}{
		{"flow type", []string{"FlowType"}, types},
		{"flow state", []string{"Flow", "properties", "state"}, states},
		{"flow mode", []string{"FlowMode"}, modes},
	} {
		keys, err := s.enum(e.path...)
		if err != nil {
			return nil, 0, err
		}
		need = append(need, struct {
			what string
			keys []string
			got  map[string]bool
		}{e.what, keys, e.got})
	}
	for _, e := range []struct {
		what, schema string
		got          map[string]bool
	}{{"node type", "Node", nodeTypes}, {"result type", "Result", results}} {
		keys, err := s.mapping(e.schema)
		if err != nil {
			return nil, 0, err
		}
		need = append(need, struct {
			what string
			keys []string
			got  map[string]bool
		}{e.what, keys, e.got})
	}
	var missing []string
	for _, n := range need {
		for _, k := range n.keys {
			if !n.got[k] {
				missing = append(missing, n.what+" "+k)
			}
		}
	}
	if len(missing) > 0 {
		return nil, 0, fmt.Errorf("no sample for: %s", strings.Join(missing, ", "))
	}
	return out, len(out), nil
}

// flowVector makes the vector of a flow response. body is the decoded flow, and raw
// is the value for the vector file.
func flowVector(id, desc string, status int, body, raw any) (responseVector, error) {
	if status != http.StatusOK && status != http.StatusCreated && status != http.StatusBadRequest {
		return responseVector{}, fmt.Errorf("%s: status %d is not a status of a flow response", id, status)
	}
	if err := checkRedirects(body); err != nil {
		return responseVector{}, fmt.Errorf("%s: %w", id, err)
	}
	sum, err := summarize(body)
	if err != nil {
		return responseVector{}, fmt.Errorf("%s: %w", id, err)
	}
	return responseVector{
		ID: id, Description: desc, Source: "flow_api",
		Response: response{Status: status, Headers: map[string]string{"Content-Type": "application/json"}, Body: raw},
		Expect:   flowExpect{Outcome: "flow", Flow: sum, Unknown: []string{}, Ignored: []string{}},
	}, nil
}

// checkRedirects makes sure that the url of each redirect node is the start URL of
// its connection in the flow: its path ends with /v1/flows/{flow_id}/connections/{value}.
// In native mode, the url has the query parameter start and no other parameter, each
// redirect node of the flow has the same start value, and the flow has a return_to.
// In browser mode, the url has no query.
func checkRedirects(body any) error {
	m, _ := body.(map[string]any)
	flowID, _ := m["id"].(string)
	mode, _ := m["mode"].(string)
	returnTo, _ := m["return_to"].(string)
	start := ""
	st, _ := m["step"].(map[string]any)
	nodes, _ := st["nodes"].([]any)
	for i, raw := range nodes {
		n, _ := raw.(map[string]any)
		if n["type"] != "redirect" {
			continue
		}
		value, _ := n["value"].(string)
		link, _ := n["url"].(string)
		u, err := url.Parse(link)
		if err != nil {
			return fmt.Errorf("redirect node %d: the url %q is not a URL: %w", i, link, err)
		}
		if want := "/v1/flows/" + flowID + "/connections/" + value; value == "" || !strings.HasSuffix(u.Path, want) {
			return fmt.Errorf("redirect node %d: the path of the url %q does not end with %q", i, link, want)
		}
		q := u.Query()
		switch {
		case strings.Contains(link, "#"):
			return fmt.Errorf("redirect node %d: the url %q has a fragment", i, link)
		case mode == "native" && (len(q) != 1 || len(q["start"]) != 1 || q.Get("start") == ""):
			return fmt.Errorf("redirect node %d: the url %q of a native flow must have the query parameter start only", i, link)
		case mode == "native" && returnTo == "":
			return fmt.Errorf("redirect node %d: a native flow with a redirect node must have a return_to", i)
		case mode == "native" && start != "" && q.Get("start") != start:
			return fmt.Errorf("redirect node %d: the start value of the url %q is not the start value of the other redirect nodes", i, link)
		case mode != "native" && (u.RawQuery != "" || u.ForceQuery):
			return fmt.Errorf("redirect node %d: the url %q of a browser flow must have no query", i, link)
		}
		start = q.Get("start")
	}
	return nil
}

// contractVectors makes the vectors of the contract cases from the samples of the
// server.
func contractVectors(s *spec, samples []flow.ContractSample, cases []contractCase) ([]responseVector, error) {
	bases := map[string]flow.ContractSample{}
	for _, c := range samples {
		bases[c.ID] = c
	}
	seen := map[string]bool{}
	var out []responseVector
	for _, c := range cases {
		if _, ok := bases[c.id]; ok {
			return nil, fmt.Errorf("%s: the server makes a sample with this ID. Remove the contract case", c.id)
		}
		if seen[c.id] {
			return nil, fmt.Errorf("two contract cases have the ID %s", c.id)
		}
		seen[c.id] = true
		doc, status, err := patchSample(bases, c.base, c.ops)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.id, err)
		}
		if c.status != 0 {
			status = c.status
		}
		if err := s.validate("Flow", doc); err != nil {
			return nil, fmt.Errorf("%s: the flow is not valid against the Flow schema: %w", c.id, err)
		}
		v, err := flowVector(c.id, c.desc, status, doc, doc)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// patchSample returns the decoded flow of the sample base after the patches, and the
// status of the sample.
func patchSample(bases map[string]flow.ContractSample, base string, ops []patch) (any, int, error) {
	b, ok := bases[base]
	if !ok {
		return nil, 0, fmt.Errorf("no sample %s", base)
	}
	doc, err := decode(b.Flow)
	if err != nil {
		return nil, 0, err
	}
	for _, op := range ops {
		if doc, err = apply(doc, op); err != nil {
			return nil, 0, err
		}
	}
	return doc, b.Status, nil
}

// mapping returns the keys of the discriminator mapping of a schema.
func (s *spec) mapping(schema string) ([]string, error) {
	sch, _ := s.doc["components"].(map[string]any)["schemas"].(map[string]any)[schema].(map[string]any)
	disc, _ := sch["discriminator"].(map[string]any)
	m, ok := disc["mapping"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("flow.yaml: schema %s has no discriminator mapping", schema)
	}
	return sortedKeys(m), nil
}

// propertyNames returns each property name of the schemas of flow.yaml.
func (s *spec) propertyNames() map[string]bool {
	out := map[string]bool{}
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			if props, ok := t["properties"].(map[string]any); ok {
				for k := range props {
					out[k] = true
				}
			}
			for _, child := range t {
				walk(child)
			}
		case []any:
			for _, child := range t {
				walk(child)
			}
		}
	}
	walk(s.doc["components"])
	return out
}

// pointerTokens splits a JSON Pointer (RFC 6901) into its tokens.
func pointerTokens(p string) ([]string, error) {
	if p == "" {
		return nil, nil
	}
	if !strings.HasPrefix(p, "/") {
		return nil, fmt.Errorf("the pointer %q does not start with /", p)
	}
	parts := strings.Split(p[1:], "/")
	for i, t := range parts {
		parts[i] = strings.ReplaceAll(strings.ReplaceAll(t, "~1", "/"), "~0", "~")
	}
	return parts, nil
}

// resolve returns the value at the pointer p in doc.
func resolve(doc any, p string) (any, error) {
	tokens, err := pointerTokens(p)
	if err != nil {
		return nil, err
	}
	cur := doc
	for _, t := range tokens {
		switch c := cur.(type) {
		case map[string]any:
			v, ok := c[t]
			if !ok {
				return nil, fmt.Errorf("no member %q at %s", t, p)
			}
			cur = v
		case []any:
			i, err := strconv.Atoi(t)
			if err != nil || i < 0 || i >= len(c) {
				return nil, fmt.Errorf("no item %q at %s", t, p)
			}
			cur = c[i]
		default:
			return nil, fmt.Errorf("no value at %s", p)
		}
	}
	return cur, nil
}

// apply applies one patch operation (RFC 6902, "add" and "replace" only) to doc.
func apply(doc any, op patch) (any, error) {
	tokens, err := pointerTokens(op.Path)
	if err != nil {
		return nil, err
	}
	if len(tokens) == 0 {
		return op.Value, nil
	}
	parentPtr := ""
	for _, t := range tokens[:len(tokens)-1] {
		parentPtr += "/" + strings.ReplaceAll(strings.ReplaceAll(t, "~", "~0"), "/", "~1")
	}
	parent, err := resolve(doc, parentPtr)
	if err != nil {
		return nil, err
	}
	last := tokens[len(tokens)-1]
	switch p := parent.(type) {
	case map[string]any:
		if _, exists := p[last]; op.Op == "replace" && !exists {
			return nil, fmt.Errorf("replace: no member at %s", op.Path)
		}
		p[last] = op.Value
	case []any:
		i, err := strconv.Atoi(last)
		if err != nil || i < 0 || i > len(p) || (op.Op == "replace" && i == len(p)) {
			return nil, fmt.Errorf("%s: no item at %s", op.Op, op.Path)
		}
		if op.Op == "replace" {
			p[i] = op.Value
			break
		}
		p = append(p[:i], append([]any{op.Value}, p[i:]...)...)
		// The parent array changed its length: set it again in its parent.
		return apply(doc, patch{Op: "replace", Path: parentPtr, Value: p})
	default:
		return nil, fmt.Errorf("no object or array at %s", parentPtr)
	}
	return doc, nil
}

// buildCompat makes the vectors of compat.json from the samples and the cases.
func buildCompat(s *spec) (any, int, error) { return compatFrom(s, compatCases) }

func compatFrom(s *spec, cases []compatCase) (any, int, error) {
	samples, err := flow.ContractSamples()
	if err != nil {
		return nil, 0, err
	}
	bases := map[string]flow.ContractSample{}
	for _, c := range samples {
		bases[c.ID] = c
	}
	props := s.propertyNames()
	var out []responseVector
	for _, c := range cases {
		doc, status, err := patchSample(bases, c.base, c.ops)
		if err != nil {
			return nil, 0, fmt.Errorf("%s: %w", c.id, err)
		}
		verr := s.validate("Flow", doc)
		switch {
		case len(c.unknown) > 0 && verr == nil:
			return nil, 0, fmt.Errorf("%s: the flow is valid against the Flow schema, thus its values are not unknown", c.id)
		case len(c.unknown) == 0 && verr != nil:
			return nil, 0, fmt.Errorf("%s: the flow is not valid against the Flow schema: %w", c.id, verr)
		}
		for _, p := range c.unknown {
			v, err := resolve(doc, p)
			if err != nil {
				return nil, 0, fmt.Errorf("%s: %w", c.id, err)
			}
			if _, ok := v.(string); !ok {
				return nil, 0, fmt.Errorf("%s: the unknown value at %s is not a string", c.id, p)
			}
		}
		for _, p := range c.ignored {
			if _, err := resolve(doc, p); err != nil {
				return nil, 0, fmt.Errorf("%s: %w", c.id, err)
			}
			tokens, _ := pointerTokens(p)
			if name := tokens[len(tokens)-1]; props[name] {
				return nil, 0, fmt.Errorf("%s: flow.yaml has a property %q, thus the member at %s is not unknown", c.id, name, p)
			}
		}
		sum, err := summarize(doc)
		if err != nil {
			return nil, 0, err
		}
		unknown, ignored := append([]string{}, c.unknown...), append([]string{}, c.ignored...)
		sort.Strings(unknown)
		sort.Strings(ignored)
		out = append(out, responseVector{
			ID: c.id, Description: c.desc, Source: "flow_api",
			Response: response{Status: status, Headers: map[string]string{"Content-Type": "application/json"}, Body: doc},
			Expect:   flowExpect{Outcome: "flow", Flow: sum, Unknown: unknown, Ignored: ignored},
		})
	}
	return out, len(out), nil
}
