// Package httpx contains the HTTP helpers of OathID: Problem Details, JSON, trace
// IDs and client addresses.
package httpx

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
)

// ProblemBase is the base of the "type" URL of each problem.
const ProblemBase = "https://docs.oathid.dev/errors/"

// FieldError is one item of the "errors" member of a problem.
type FieldError struct {
	Pointer string `json:"pointer"`
	Code    string `json:"code"`
	Detail  string `json:"detail,omitempty"`
	// Scheme, Pair, Ratio and Required are set only for the code contrast_too_low:
	// the color scheme, the foreground and background tokens, the contrast ratio of
	// the pair and the necessary ratio.
	Scheme   string   `json:"scheme,omitempty"`
	Pair     []string `json:"pair,omitempty"`
	Ratio    float64  `json:"ratio,omitempty"`
	Required float64  `json:"required,omitempty"`
}

// Problem is a Problem Details object (RFC 9457) with the members code and trace_id.
type Problem struct {
	Type    string       `json:"type"`
	Title   string       `json:"title"`
	Status  int          `json:"status"`
	Detail  string       `json:"detail,omitempty"`
	Code    string       `json:"code"`
	TraceID string       `json:"trace_id,omitempty"`
	Errors  []FieldError `json:"errors,omitempty"`
	// MaxAge is set only for the code reauthentication_required: the maximum age of
	// the last authentication of the session, in seconds.
	MaxAge *int `json:"max_age,omitempty"`
	// ClientID and ReturnTo are set only for the code flow_expired of POST /v1/links,
	// if OathID knows the flow of the token. ReturnTo is then a string or null.
	ClientID string          `json:"client_id,omitempty"`
	ReturnTo json.RawMessage `json:"return_to,omitempty"`
}

// FlowRef is the client and the return URL of a flow: the members client_id and
// return_to of a problem.
type FlowRef struct {
	ClientID string
	ReturnTo *string
}

// Code is a stable error code. Each code has a doc page in docs/errors.
type Code struct {
	Name   string
	Status int
	Title  string
}

// The error codes of OathID. Add a doc page docs/errors/<name>.md for each new code.
var (
	ErrInvalidRequest       = Code{"invalid_request", 400, "The request is not correct."}
	ErrValidationFailed     = Code{"validation_failed", 400, "One or more fields are not correct."}
	ErrInvalidClient        = Code{"invalid_client", 400, "The client is not known or not permitted."}
	ErrInvalidReturnTo      = Code{"invalid_return_to", 400, "The return URL is not permitted for the client."}
	ErrPKCERequired         = Code{"pkce_required", 400, "The request must contain a PKCE code challenge with the method S256."}
	ErrUnauthenticated      = Code{"unauthenticated", 401, "The request has no valid credentials."}
	ErrForbidden            = Code{"forbidden", 403, "The credentials do not let the client do this operation."}
	ErrCSRFInvalid          = Code{"csrf_invalid", 403, "The CSRF token of the flow is missing or not correct."}
	ErrFirstPartyRequired   = Code{"first_party_required", 403, "Only a first-party client can start a native flow."}
	ErrFlowDisabled         = Code{"flow_disabled", 403, "The tenant does not let clients use this flow type."}
	ErrNotFound             = Code{"not_found", 404, "The resource does not exist."}
	ErrMethodNotAllowed     = Code{"method_not_allowed", 405, "The resource does not accept this HTTP method."}
	ErrStepMismatch         = Code{"step_mismatch", 409, "The step is not the current step of the flow."}
	ErrFlowNotActive        = Code{"flow_not_active", 409, "The flow is completed or failed."}
	ErrIdentifierTaken      = Code{"identifier_taken", 409, "The identifier is already in use."}
	ErrConflict             = Code{"conflict", 409, "The state of the resource does not let the client do this operation."}
	ErrFlowExpired          = Code{"flow_expired", 410, "The flow expired."}
	ErrPreconditionFailed   = Code{"precondition_failed", 412, "The resource changed. Read it again."}
	ErrPayloadTooLarge      = Code{"payload_too_large", 413, "The request body is larger than the maximum of the endpoint."}
	ErrUnsupportedMediaType = Code{"unsupported_media_type", 415, "The media type of the request is not supported."}
	ErrIdempotencyKeyReused = Code{"idempotency_key_reused", 422, "The idempotency key was used with a different request."}
	ErrPreconditionRequired = Code{"precondition_required", 428, "The request must send the If-Match header."}
	ErrRateLimited          = Code{"rate_limited", 429, "Too many requests. Try again after some time."}
	ErrInternal             = Code{"internal_error", 500, "An internal error occurred."}
	ErrUnavailable          = Code{"service_unavailable", 503, "The service is not available at this time."}
	ErrConsentNotSupported  = Code{"consent_not_supported", 403, "Only a first-party client can get an authorization code, because release 0.1 has no consent screen."}
	ErrEmailCodeLocked      = Code{"email_code_locked", 429, "Too many incorrect codes for this email address. Sign in with a passkey, or try again after some time."}
	// ErrReauthenticationRequired tells that the last authentication of the session
	// is older than the maximum age of the tenant (record 0024).
	ErrReauthenticationRequired = Code{"reauthentication_required", 403, "The session must have a more recent sign-in for this operation."}
)

// AllCodes is the list of all error codes. A test makes sure that each code has a doc page.
var AllCodes = []Code{
	ErrInvalidRequest, ErrValidationFailed, ErrInvalidClient, ErrInvalidReturnTo, ErrPKCERequired,
	ErrUnauthenticated, ErrForbidden, ErrCSRFInvalid, ErrFirstPartyRequired, ErrFlowDisabled,
	ErrNotFound, ErrMethodNotAllowed, ErrStepMismatch, ErrFlowNotActive, ErrIdentifierTaken,
	ErrConflict, ErrFlowExpired, ErrPreconditionFailed, ErrPayloadTooLarge, ErrUnsupportedMediaType,
	ErrIdempotencyKeyReused, ErrPreconditionRequired, ErrRateLimited, ErrInternal, ErrUnavailable,
	ErrConsentNotSupported, ErrEmailCodeLocked, ErrReauthenticationRequired,
}

// Error is an error with a stable code. Handlers return it, and Render writes it.
type Error struct {
	Code       Code
	Detail     string
	Fields     []FieldError
	RetryAfter int
	// MaxAge is the member max_age of the problem reauthentication_required, in
	// seconds. Zero leaves out the member.
	MaxAge int
	// Flow gives the members client_id and return_to of the problem flow_expired of
	// POST /v1/links. Nil leaves out the members.
	Flow *FlowRef
}

func (e *Error) Error() string {
	if e.Detail != "" {
		return e.Code.Name + ": " + e.Detail
	}
	return e.Code.Name
}

// E makes an *Error.
func E(c Code, detail string, args ...any) *Error {
	if len(args) > 0 {
		detail = fmt.Sprintf(detail, args...)
	}
	return &Error{Code: c, Detail: detail}
}

// Invalid makes a validation_failed error with field errors.
func Invalid(fields ...FieldError) *Error {
	return &Error{Code: ErrValidationFailed, Fields: fields}
}

// WriteProblem writes the error as Problem Details. An error that is not an *Error
// becomes internal_error, and the log gets the error.
func WriteProblem(w http.ResponseWriter, r *http.Request, err error) {
	var e *Error
	if !errors.As(err, &e) {
		// The log has the route pattern, not the path: a path can contain a token,
		// for example the path of a sign-in link.
		slog.ErrorContext(r.Context(), "internal error", "err", err, "route", RoutePattern(r), "trace_id", TraceID(r.Context()))
		e = &Error{Code: ErrInternal}
	}
	p := Problem{
		Type:    ProblemBase + e.Code.Name,
		Title:   e.Code.Title,
		Status:  e.Code.Status,
		Detail:  e.Detail,
		Code:    e.Code.Name,
		TraceID: TraceID(r.Context()),
		Errors:  e.Fields,
	}
	if e.MaxAge > 0 {
		v := e.MaxAge
		p.MaxAge = &v
	}
	if e.Flow != nil {
		p.ClientID = e.Flow.ClientID
		p.ReturnTo, _ = json.Marshal(e.Flow.ReturnTo)
	}
	if e.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(e.RetryAfter))
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(p.Status)
	_ = json.NewEncoder(w).Encode(p)
}
