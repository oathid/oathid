package main

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/oathid/oathid/internal/flow"
)

// headerExpect is the expected value of a request header: a fixed value or a
// pattern (a regular expression that matches the full value).
type headerExpect struct {
	Value   string `json:"value,omitempty"`
	Pattern string `json:"pattern,omitempty"`
}

// request is the expected HTTP request of a vector.
type request struct {
	Method  string                  `json:"method"`
	Path    string                  `json:"path"`
	Headers map[string]headerExpect `json:"headers"`
	// AbsentHeaders are the headers that the request must not have.
	AbsentHeaders []string `json:"absent_headers"`
	Body          any      `json:"body"`
}

// requestVector is a vector of requests.json.
type requestVector struct {
	ID          string         `json:"id"`
	Description string         `json:"description"`
	Operation   string         `json:"operation"`
	Params      map[string]any `json:"params"`
	Request     request        `json:"request"`
}

// traceparentPattern is the form of a W3C traceparent header of version 00.
const traceparentPattern = `^00-[0-9a-f]{32}-[0-9a-f]{16}-0[01]$`

// pkceChallengePattern is the check of the server for a code challenge
// (internal/flow, pkceChallenge).
var pkceChallengePattern = regexp.MustCompile(`^[A-Za-z0-9\-._~]{43,128}$`)

// startBody makes the body of a native start request from the parameters.
func startBody(p map[string]any) (map[string]any, error) {
	body := map[string]any{"type": p["type"], "mode": "native", "client_id": p["client_id"]}
	if v, ok := p["code_verifier"].(string); ok {
		// RFC 7636, section 4.1: 43 to 128 unreserved characters. The server
		// uses the same rule for the challenge.
		if !pkceChallengePattern.MatchString(v) {
			return nil, fmt.Errorf("the code verifier %q is not valid (RFC 7636, section 4.1)", v)
		}
		ch := s256(v)
		if !pkceChallengePattern.MatchString(ch) {
			return nil, fmt.Errorf("the code challenge %q does not agree with the check of the server", ch)
		}
		body["code_challenge"], body["code_challenge_method"] = ch, "S256"
	}
	for _, k := range []string{"scope", "state", "nonce", "redirect_uri", "locale", "acr_values", "max_age"} {
		if v, ok := p[k]; ok {
			body[k] = v
		}
	}
	return body, nil
}

// buildRequests makes the vectors of requests.json.
func buildRequests(s *spec) (any, int, error) { return requestsFrom(s, requestCases) }

func requestsFrom(s *spec, cases []requestCase) (any, int, error) {
	var out []requestVector
	seen := map[string]bool{}
	for _, c := range cases {
		if seen[c.id] {
			return nil, 0, fmt.Errorf("two request cases have the ID %s", c.id)
		}
		seen[c.id] = true
		op, ok := s.ops[c.operation]
		if !ok {
			return nil, 0, fmt.Errorf("%s: flow.yaml has no operation %s", c.id, c.operation)
		}
		path := op.Path
		for _, k := range []string{"flow_id", "session_id"} {
			if v, ok := c.params[k].(string); ok {
				path = strings.ReplaceAll(path, "{"+k+"}", v)
			}
		}
		if strings.Contains(path, "{") {
			return nil, 0, fmt.Errorf("%s: no parameter for the path %s", c.id, op.Path)
		}
		body := c.body
		if c.operation == "startFlow" {
			b, err := startBody(c.params)
			if err != nil {
				return nil, 0, fmt.Errorf("%s: %w", c.id, err)
			}
			body = b
		}
		if c.credential != "" {
			v, err := credentialJSON(c.credential)
			if err != nil {
				return nil, 0, fmt.Errorf("%s: %w", c.id, err)
			}
			b, _ := body.(map[string]any)
			values, _ := b["values"].(map[string]any)
			if values == nil {
				return nil, 0, fmt.Errorf("%s: the body has no values", c.id)
			}
			values[c.credentialValue] = v
		}
		switch {
		case op.Body != "" && body == nil:
			return nil, 0, fmt.Errorf("%s: the operation %s has a body", c.id, c.operation)
		case op.Body == "" && body != nil:
			return nil, 0, fmt.Errorf("%s: the operation %s has no body", c.id, c.operation)
		case body != nil:
			if err := s.validate(op.Body, body); err != nil {
				return nil, 0, fmt.Errorf("%s: the body is not valid against %s: %w", c.id, op.Body, err)
			}
		}
		headers := map[string]headerExpect{
			"Accept":      {Value: "application/json"},
			"traceparent": {Pattern: traceparentPattern},
		}
		absent := map[string]bool{"Cookie": true, "X-OathID-CSRF": true, "Authorization": true, s.FlowTokenHeader: true}
		if body != nil {
			headers["Content-Type"] = headerExpect{Value: "application/json"}
		} else {
			absent["Content-Type"] = true
		}
		if v, ok := c.params["flow_token"].(string); ok {
			headers[s.FlowTokenHeader] = headerExpect{Value: v}
			delete(absent, s.FlowTokenHeader)
		}
		if v, ok := c.params["access_token"].(string); ok {
			headers["Authorization"] = headerExpect{Value: "Bearer " + v}
			delete(absent, "Authorization")
		}
		if err := checkSessionRule(c); err != nil {
			return nil, 0, fmt.Errorf("%s: %w", c.id, err)
		}
		if _, ok := c.params["locale"]; ok && c.operation != "startFlow" {
			return nil, 0, fmt.Errorf("%s: only the start request sends the locale", c.id)
		}
		names := sortedKeys(absent)
		out = append(out, requestVector{
			ID: c.id, Description: c.desc, Operation: c.operation, Params: c.params,
			Request: request{Method: op.Method, Path: path, Headers: headers, AbsentHeaders: names, Body: body},
		})
	}
	return out, len(out), nil
}

// credentialJSON returns the JSON form of the credential case with the ID.
func credentialJSON(id string) (any, error) {
	for _, c := range credentialCases {
		if c.id == id {
			v, err := c.vector()
			if err != nil {
				return nil, err
			}
			return v.JSON, nil
		}
	}
	return nil, fmt.Errorf("no credential case %s", id)
}

// flowOperations are the operations of an active flow: they send the flow token.
var flowOperations = map[string]bool{"getFlow": true, "submitFlow": true, "cancelFlow": true}

// checkSessionRule makes sure that a request of an active flow names its flow type
// and sends the flow token. It sends the access token only for a flow type of the
// session: a flow type with session in the registry of the server.
func checkSessionRule(c requestCase) error {
	if !flowOperations[c.operation] {
		return nil
	}
	typ, _ := c.params["flow_type"].(string)
	if typ == "" {
		return fmt.Errorf("a request of %s must have the parameter flow_type", c.operation)
	}
	if _, ok := c.params["flow_token"]; !ok {
		return fmt.Errorf("a request of %s must have the flow token", c.operation)
	}
	_, hasToken := c.params["access_token"]
	switch session := slices.Contains(flow.SessionFlowTypes(), typ); {
	case session && !hasToken:
		return fmt.Errorf("a request of a %s flow must send the access token of the session", typ)
	case !session && hasToken:
		return fmt.Errorf("a request of a %s flow does not send an access token", typ)
	}
	return nil
}
