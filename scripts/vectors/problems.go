package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/oathid/oathid/internal/httpx"
)

// errorNames are the names of the typed error in native mode (the Swift, Kotlin,
// Flutter and React Native SDKs) and in browser mode (@oathid/flow).
type errorNames struct {
	Native  string `json:"native"`
	Browser string `json:"browser"`
}

// errorExpect is the expected result of an error response.
type errorExpect struct {
	Outcome string     `json:"outcome"`
	Error   errorNames `json:"error"`
	Code    string     `json:"code"`
	Status  int        `json:"status"`
	TraceID *string    `json:"trace_id"`
	// RetryAfter is the number of seconds of the Retry-After header.
	RetryAfter *int `json:"retry_after"`
	// MaxAge is the member max_age of reauthentication_required, or the
	// parameter max_age of the step-up challenge.
	MaxAge *int `json:"max_age"`
	// ACRValues is the parameter acr_values of the step-up challenge.
	ACRValues *string `json:"acr_values"`
	// RefreshFirst tells that an SDK with a refresh token refreshes the access
	// token and sends the request again one time before it gives the error.
	RefreshFirst bool `json:"refresh_first"`
}

// traceID is the trace ID of the problems of the server.
const traceID = "4bf92f3577b34da6a3ce929d0e0e4736"

// oauthErrorSchema is the error response of RFC 6749, section 5.2. flow.yaml does
// not contain the OAuth endpoints.
const oauthErrorSchema = `{
  "type": "object",
  "required": ["error"],
  "properties": {
    "error": {"type": "string", "pattern": "^[\\x20-\\x21\\x23-\\x5b\\x5d-\\x7e]+$"},
    "error_description": {"type": "string"},
    "error_uri": {"type": "string", "format": "uri"}
  }
}`

// typedError returns the names of the typed error of a code, and the refresh rule.
func typedError(code string) (errorNames, bool) {
	if e, ok := problemErrors[code]; ok {
		return e.names, e.refreshFirst
	}
	return errorNames{"ProblemError", "ProblemError"}, false
}

// serverProblem writes the error with the problem writer of the server and returns
// the response.
func serverProblem(e *httpx.Error) (response, error) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/flows", nil)
	req = req.WithContext(httpx.WithTraceID(req.Context(), traceID))
	httpx.WriteProblem(rec, req, e)
	body, err := decode(rec.Body.Bytes())
	if err != nil {
		return response{}, err
	}
	headers := map[string]string{}
	for _, h := range []string{"Content-Type", "Cache-Control", "Retry-After"} {
		if v := rec.Header().Get(h); v != "" {
			headers[h] = v
		}
	}
	return response{Status: rec.Code, Headers: headers, Body: body}, nil
}

func intPtr(v int) *int { return &v }

// buildProblems makes the vectors of problems.json: each code of the server,
// and the cases.
func buildProblems(s *spec) (any, int, error) {
	var out []responseVector
	for _, c := range httpx.AllCodes {
		e := &httpx.Error{Code: c}
		switch {
		case c.Status == http.StatusTooManyRequests:
			e.RetryAfter = 30
		case c == httpx.ErrReauthenticationRequired:
			e.MaxAge = 900
		case c == httpx.ErrValidationFailed:
			e.Fields = []httpx.FieldError{{Pointer: "/traits/name", Code: "invalid"}}
		case c == httpx.ErrStepMismatch:
			e.Detail = "the current step is code"
		}
		resp, err := serverProblem(e)
		if err != nil {
			return nil, 0, err
		}
		if err := s.validate("Problem", resp.Body); err != nil {
			return nil, 0, fmt.Errorf("problem %s: not valid against the Problem schema: %w", c.Name, err)
		}
		names, refresh := typedError(c.Name)
		x := errorExpect{Outcome: "error", Error: names, Code: c.Name, Status: c.Status, RefreshFirst: refresh}
		tid := traceID
		x.TraceID = &tid
		if e.RetryAfter > 0 {
			x.RetryAfter = intPtr(e.RetryAfter)
		}
		if e.MaxAge > 0 {
			x.MaxAge = intPtr(e.MaxAge)
		}
		out = append(out, responseVector{
			ID: "problem." + c.Name, Description: "The problem " + c.Name + " of the server: " + c.Title + " The list has each code of the server. Some codes come only from the Admin API.",
			Source: "flow_api", Response: resp, Expect: x,
		})
	}
	for name := range problemErrors {
		found := false
		for _, c := range httpx.AllCodes {
			found = found || c.Name == name
		}
		if !found {
			return nil, 0, fmt.Errorf("the error table has the code %s, but the server does not", name)
		}
	}
	oauth, err := compileOne(oauthErrorSchema)
	if err != nil {
		return nil, 0, err
	}
	for _, c := range errorCases {
		v, err := c.vector(s, oauth)
		if err != nil {
			return nil, 0, fmt.Errorf("%s: %w", c.id, err)
		}
		out = append(out, v)
	}
	return out, len(out), nil
}

// compileOne compiles one JSON Schema.
func compileOne(text string) (*jsonschema.Schema, error) {
	inst, err := jsonschema.UnmarshalJSON(strings.NewReader(text))
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.AssertFormat()
	if err := c.AddResource("https://oathid.dev/vectors/schema.json", inst); err != nil {
		return nil, err
	}
	return c.Compile("https://oathid.dev/vectors/schema.json")
}

// errorCase is an error response that the problem writer does not make.
type errorCase struct {
	id, desc string
	source   string
	status   int
	headers  map[string]string
	// body is the JSON body. text is a body that is not JSON.
	body any
	text string
	// notProblem tells that the JSON body of a flow_api case is not valid
	// against the Problem schema on purpose, for example the response of a proxy.
	notProblem bool
	want       errorExpect
}

// vector validates the case and returns its vector.
func (c errorCase) vector(s *spec, oauth *jsonschema.Schema) (responseVector, error) {
	ct := c.headers["Content-Type"]
	switch c.source {
	case "flow_api":
		if c.body == nil {
			break
		}
		err := s.validate("Problem", c.body)
		if err != nil && !c.notProblem {
			return responseVector{}, fmt.Errorf("not valid against the Problem schema: %w", err)
		}
		if err == nil && c.notProblem {
			return responseVector{}, fmt.Errorf("the body is valid against the Problem schema, but the case tells that it is not")
		}
		if err == nil && ct != "application/problem+json" {
			return responseVector{}, fmt.Errorf("a problem must have the media type application/problem+json")
		}
	case "token_endpoint":
		text, err := json.Marshal(c.body)
		if err != nil {
			return responseVector{}, err
		}
		inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(text))
		if err != nil {
			return responseVector{}, err
		}
		if err := oauth.Validate(inst); err != nil {
			return responseVector{}, fmt.Errorf("not an OAuth error response: %w", err)
		}
	case "resource_server":
		ch := parseStepUp([]string{c.headers["WWW-Authenticate"]})
		if !ch.StepUp {
			return responseVector{}, fmt.Errorf("the WWW-Authenticate header is not a step-up challenge")
		}
		if c.want.Code != "insufficient_user_authentication" || !equalStr(ch.ACRValues, c.want.ACRValues) || !equalInt(ch.MaxAge, c.want.MaxAge) {
			return responseVector{}, fmt.Errorf("the expected acr_values and max_age are not the parse result of the header")
		}
	default:
		return responseVector{}, fmt.Errorf("unknown source %q", c.source)
	}
	if c.want.RetryAfter != nil && c.headers["Retry-After"] == "" {
		return responseVector{}, fmt.Errorf("the case expects retry_after, but has no Retry-After header")
	}
	if ra := c.headers["Retry-After"]; ra != "" {
		n, err := strconv.Atoi(ra)
		if err != nil || c.want.RetryAfter == nil || *c.want.RetryAfter != n {
			return responseVector{}, fmt.Errorf("the expected retry_after is not the Retry-After header")
		}
	}
	want := c.want
	want.Outcome, want.Status = "error", c.status
	return responseVector{
		ID: c.id, Description: c.desc, Source: c.source,
		Response: response{Status: c.status, Headers: c.headers, Body: c.body, BodyText: c.text},
		Expect:   want,
	}, nil
}

func equalStr(a, b *string) bool { return (a == nil && b == nil) || (a != nil && b != nil && *a == *b) }
func equalInt(a, b *int) bool    { return (a == nil && b == nil) || (a != nil && b != nil && *a == *b) }
