package main

import (
	"slices"

	"github.com/oathid/oathid/internal/flow"
)

// The cases of the contract test vectors. The program computes the expected
// values of each case, validates them against flow.yaml, and compares them with the
// literal values here.

// patch is one operation of RFC 6902: "add" or "replace".
type patch struct {
	Op    string
	Path  string
	Value any
}

// compatCase changes a flow sample. A case with unknown values must not be valid
// against the Flow schema. A case without unknown values must be valid.
type compatCase struct {
	id, desc string
	base     string
	ops      []patch
	unknown  []string
	ignored  []string
}

var compatCases = []compatCase{
	{id: "compat.member.flow", desc: "An unknown member of the flow. The SDK ignores it.",
		base: "sign_in.native.identifier", ops: []patch{{"add", "/risk_level", "low"}}, ignored: []string{"/risk_level"}},
	{id: "compat.member.step", desc: "An unknown member of the step. The SDK ignores it.",
		base: "sign_in.native.identifier", ops: []patch{{"add", "/step/layout", map[string]any{"columns": 2}}}, ignored: []string{"/step/layout"}},
	{id: "compat.member.node", desc: "An unknown member of a node. The SDK ignores it.",
		base: "sign_in.native.identifier", ops: []patch{{"add", "/step/nodes/0/autofocus", true}}, ignored: []string{"/step/nodes/0/autofocus"}},
	{id: "compat.member.result", desc: "An unknown member of the result. The SDK ignores it.",
		base: "sign_in.native.completed", ops: []patch{{"add", "/result/code_expires_in", 60}}, ignored: []string{"/result/code_expires_in"}},
	{id: "compat.node_type", desc: "An unknown node type, for example a node of a subsequent release. The SDK keeps the node as an unknown node with its type and its name.",
		base: "sign_in.native.identifier", ops: []patch{{"add", "/step/nodes/2", map[string]any{
			"type": "select", "name": "organization", "options": []any{map[string]any{"value": "org_01", "text": "Example Ltd"}},
			"label": map[string]any{"key": "field.organization", "text": "Organization"}, "messages": []any{},
		}}}, unknown: []string{"/step/nodes/2/type"}},
	{id: "compat.result_type", desc: "An unknown result type. The SDK keeps the result as an unknown result with its type.",
		base: "sign_in.native.completed", ops: []patch{{"replace", "/result", map[string]any{"type": "device_authorization", "user_code": "WDJB-MJHT"}}},
		unknown: []string{"/result/type"}},
	{id: "compat.enum.state", desc: "An unknown value of the flow state.",
		base: "sign_in.native.code", ops: []patch{{"replace", "/state", "paused"}}, unknown: []string{"/state"}},
	{id: "compat.enum.flow_type", desc: "An unknown flow type.",
		base: "sign_in.native.identifier", ops: []patch{{"replace", "/type", "link_account"}}, unknown: []string{"/type"}},
	{id: "compat.enum.mode", desc: "An unknown flow mode.",
		base: "sign_in.native.identifier", ops: []patch{{"replace", "/mode", "embedded"}}, unknown: []string{"/mode"}},
	{id: "compat.enum.input_type", desc: "An unknown input type.",
		base: "sign_in.native.identifier", ops: []patch{{"replace", "/step/nodes/0/input_type", "date"}}, unknown: []string{"/step/nodes/0/input_type"}},
	{id: "compat.enum.mediation", desc: "An unknown mediation value of a passkey node.",
		base: "sign_in.native.identifier", ops: []patch{{"replace", "/step/nodes/1/mediation", "immediate"}}, unknown: []string{"/step/nodes/1/mediation"}},
	{id: "compat.enum.ceremony", desc: "An unknown ceremony of a passkey node.",
		base: "sign_in.native.identifier", ops: []patch{{"replace", "/step/nodes/1/ceremony", "update"}}, unknown: []string{"/step/nodes/1/ceremony"}},
	{id: "compat.enum.message_type", desc: "An unknown message type.",
		base: "sign_in.native.code.invalid", ops: []patch{{"replace", "/step/nodes/1/messages/0/type", "warning"}}, unknown: []string{"/step/nodes/1/messages/0/type"}},
	{id: "compat.value.group", desc: "A new node group. The group is a free value: the flow is valid, and the SDK keeps the value.",
		base: "sign_in.native.identifier", ops: []patch{{"add", "/step/nodes/0/group", "organization"}}},
	{id: "compat.value.step", desc: "A new step name. The step name is a free value: the flow is valid, and the SDK keeps the value.",
		base: "sign_in.native.identifier", ops: []patch{{"replace", "/step/name", "select_organization"}}},
	{id: "compat.optional.label_context", desc: "A label with the optional member context.",
		base: "sign_in.native.identifier", ops: []patch{{"add", "/step/nodes/2/label/context", map[string]any{"client_name": "OathID"}}}},
}

// contractCase is a flow of the contract that the step builders of the server do not
// make at this time. An example is a step of a method that a subsequent change of the
// server adds. The program makes the flow from a sample of the server with patches.
// It validates the flow against flow.yaml and adds it to flows.json. If status is
// not 0, it replaces the status of the sample. When the server makes a sample with
// the same ID, remove the case: the program stops if the two exist.
type contractCase struct {
	id, desc string
	base     string
	status   int
	ops      []patch
}

// The values of the contract cases.
const (
	contractIssuer = "http://localhost:8000"
	contractFlowID = "flw_01KCQ0Z4G8V6M3T9R2B7N5W1XC"
	contractEmail  = "ada@example.com"
	// contractReturnTo is the return URI of a native flow with connections: a
	// redirect URI of the client with a private-use scheme.
	contractReturnTo = "dev.oathid.sample:/callback"
	// contractStart is the value of the query parameter start of a start URL in
	// native mode.
	contractStart = "c2FtcGxlLXN0YXJ0LXZhbHVlLTAwMDAwMDAwMDAwMDA"
)

// label returns a label, and a context if ctx is not nil.
func label(key, text string, ctx map[string]any) map[string]any {
	l := map[string]any{"key": key, "text": text}
	if ctx != nil {
		l["context"] = ctx
	}
	return l
}

func button(name, value, key, text string) map[string]any {
	return map[string]any{"type": "button", "name": name, "value": value, "label": label(key, text, nil), "messages": []any{}}
}

// redirectNode returns the redirect node of a connection of the flow contractFlowID.
func redirectNode(id, provider, name string) map[string]any {
	return map[string]any{
		"type": "redirect", "name": "connection", "value": id,
		"url":      contractIssuer + "/v1/flows/" + contractFlowID + "/connections/" + id,
		"provider": provider,
		"label":    label("button.connection", "Continue with "+name, map[string]any{"name": name}),
	}
}

// nativeRedirectNode returns the redirect node of a connection of the flow
// contractFlowID in native mode: the start URL has the query parameter start.
func nativeRedirectNode(id, provider, name string) map[string]any {
	n := redirectNode(id, provider, name)
	n["url"] = n["url"].(string) + "?start=" + contractStart
	return n
}

// textNode returns a text node with an info message, and a context if ctx is not
// nil.
func textNode(name, key, text string, ctx map[string]any) map[string]any {
	m := map[string]any{"key": key, "text": text, "type": "info"}
	if ctx != nil {
		m["context"] = ctx
	}
	return map[string]any{"type": "text", "name": name, "text": m, "messages": []any{}}
}

// input returns an input node without attributes.
func input(name, inputType string, required bool, key, text string) map[string]any {
	return map[string]any{
		"type": "input", "name": name, "input_type": inputType, "required": required,
		"label": label(key, text, nil), "messages": []any{},
	}
}

// withAttributes returns the node with the HTML attributes.
func withAttributes(n map[string]any, attrs map[string]any) map[string]any {
	n["attributes"] = attrs
	return n
}

// step returns a step with the nodes and no step messages.
func step(name string, nodes ...any) map[string]any {
	return map[string]any{"name": name, "nodes": nodes, "messages": []any{}}
}

var contractCases = []contractCase{
	{id: "sign_in.browser.identifier.connections", desc: "A browser sign-in with the method password and two connections: the password button, and a redirect node for each connection with its start URL.",
		base: "sign_in.browser.identifier", ops: []patch{
			{"add", "/step/nodes/3", button("method", "password", "button.password", "Sign in with a password")},
			{"add", "/step/nodes/4", redirectNode("con_01KCQ0Z4G8V6M3T9R2B7N5W1XN", "google", "Google")},
			{"add", "/step/nodes/5", redirectNode("con_01KCQ0Z4G8V6M3T9R2B7N5W1XP", "saml", "Example Corp")},
		}},
	{id: "sign_in.native.identifier.connections", desc: "A native sign-in with return_to and two connections: the start URL of each redirect node has the query parameter start, with one value for the flow. The app opens the URL in the system browser.",
		base: "sign_in.native.identifier", ops: []patch{
			{"replace", "/return_to", contractReturnTo},
			{"add", "/step/nodes/3", nativeRedirectNode("con_01KCQ0Z4G8V6M3T9R2B7N5W1XN", "google", "Google")},
			{"add", "/step/nodes/4", nativeRedirectNode("con_01KCQ0Z4G8V6M3T9R2B7N5W1XP", "saml", "Example Corp")},
		}},
	{id: "sign_in.native.connection_return", desc: "The step after the start URL in native mode: the app sends the one-time code of the return URI and the PKCE verifier in the hidden inputs.",
		base: "sign_in.native.code", ops: []patch{
			{"replace", "/return_to", contractReturnTo},
			{"replace", "/step", step("connection_return",
				textNode("connection_wait", "info.connection_wait", "Complete the sign-in with {name} in the browser.", map[string]any{"name": "Google"}),
				input("code", "hidden", true, "field.code", "Code"),
				input("code_verifier", "hidden", true, "field.code_verifier", "Code verifier"),
				button("action", "cancel", "button.use_other_method", "Use a different method"),
			)},
		}},
	{id: "sign_in.browser.connection", desc: "The domain routing: the email address has a domain of a connection. The UI opens the start URL of the redirect node without a click only in the response of the submit.",
		base: "sign_in.browser.identifier", status: 200, ops: []patch{{"replace", "/step", step("connection",
			textNode("connection_domain", "info.connection_domain", "Your organization uses {name} for the sign-in.", map[string]any{"name": "Example Corp"}),
			redirectNode("con_01KCQ0Z4G8V6M3T9R2B7N5W1XP", "saml", "Example Corp"),
			button("action", "back", "button.change_identifier", "Use a different email address"),
		)}}},
	{id: "sign_in.native.profile", desc: "The profile step: one input for each necessary trait of the identity schema that the identity does not have. A string trait gives text, and an integer trait gives text with inputmode numeric.",
		base: "sign_in.native.code", ops: []patch{{"replace", "/step", step("profile",
			textNode("profile_intro", "info.profile", "Complete your profile to continue.", nil),
			input("traits.name", "text", true, "field.name", "Name"),
			withAttributes(input("traits.customer_number", "text", true, "field.customer_number", "Customer number"), map[string]any{"inputmode": "numeric"}),
			button("action", "submit", "button.continue", "Continue"),
		)}}},
	{id: "sign_in.browser.link_connection", desc: "The link of a connection after a sign-in with a method of the identity: the text with the provider account, and the buttons link and skip.",
		base: "sign_in.browser.identifier", status: 200, ops: []patch{{"replace", "/step", step("link_connection",
			textNode("link_connection", "info.connection_link", "Link the {name} account {account} to your account? Then you can sign in with {name}.",
				map[string]any{"name": "Google", "account": contractEmail}),
			map[string]any{"type": "button", "name": "action", "value": "link",
				"label": label("button.connection_link", "Link Google", map[string]any{"name": "Google"}), "messages": []any{}},
			button("action", "skip", "button.skip", "Not now"),
		)}}},
}

// errorRule is the typed error of a problem code.
type errorRule struct {
	names        errorNames
	refreshFirst bool
}

// problemErrors are the problem codes with a typed error other than ProblemError
// (SDK plan, section 5.5, and the errors of @oathid/flow). A code that is not here
// gives ProblemError.
var problemErrors = map[string]errorRule{
	"unauthenticated":           {errorNames{"SessionEndedError", "SessionEndedError"}, true},
	"csrf_invalid":              {errorNames{"ProblemError", "CsrfInvalidError"}, false},
	"reauthentication_required": {errorNames{"ReauthenticationRequiredError", "ReauthenticationRequiredError"}, false},
	"step_mismatch":             {errorNames{"StepMismatchError", "StepMismatchError"}, false},
	"flow_expired":              {errorNames{"FlowExpiredError", "FlowExpiredError"}, false},
	"rate_limited":              {errorNames{"RateLimitedError", "RateLimitedError"}, false},
	"email_code_locked":         {errorNames{"EmailCodeLockedError", "EmailCodeLockedError"}, false},
}

func strPtr(v string) *string { return &v }

var (
	problemHeaders = map[string]string{"Content-Type": "application/problem+json", "Cache-Control": "no-store"}
	oauthHeaders   = map[string]string{"Content-Type": "application/json", "Cache-Control": "no-store"}
	stepUpHeader   = `Bearer error="insufficient_user_authentication", error_description="A different authentication level is required", acr_values="urn:oathid:aal2"`
)

var errorCases = []errorCase{
	{id: "problem.unknown_code", desc: "A problem code that the SDK does not know: ProblemError with the code.",
		source: "flow_api", status: 400, headers: problemHeaders,
		body: map[string]any{"type": "https://docs.oathid.dev/errors/organization_required", "title": "The flow must have an organization.",
			"status": 400, "code": "organization_required", "trace_id": traceID},
		want: errorExpect{Error: errorNames{"ProblemError", "ProblemError"}, Code: "organization_required", TraceID: strPtr(traceID)}},
	{id: "problem.unknown_member", desc: "A problem with an unknown member. The SDK ignores the member.",
		source: "flow_api", status: 410, headers: problemHeaders,
		body: map[string]any{"type": "https://docs.oathid.dev/errors/flow_expired", "title": "The flow expired.",
			"status": 410, "code": "flow_expired", "trace_id": traceID, "expired_at": "2026-12-14T09:15:00Z"},
		want: errorExpect{Error: errorNames{"FlowExpiredError", "FlowExpiredError"}, Code: "flow_expired", TraceID: strPtr(traceID)}},
	{id: "problem.without_code.410", desc: "A response 410 without the member code, for example from a proxy. The status selects FlowExpiredError, and the code is http_ with the status.",
		source: "flow_api", status: 410, headers: problemHeaders, notProblem: true,
		body: map[string]any{"title": "Gone", "status": 410},
		want: errorExpect{Error: errorNames{"FlowExpiredError", "FlowExpiredError"}, Code: "http_410"}},
	{id: "problem.without_code.429", desc: "A response 429 without the member code, with Retry-After. The status selects RateLimitedError.",
		source: "flow_api", status: 429, notProblem: true,
		headers: map[string]string{"Content-Type": "application/problem+json", "Retry-After": "12"},
		body:    map[string]any{"title": "Too Many Requests", "status": 429},
		want:    errorExpect{Error: errorNames{"RateLimitedError", "RateLimitedError"}, Code: "http_429", RetryAfter: intPtr(12)}},
	{id: "problem.not_json.502", desc: "A response that is not JSON, for example an error page of a gateway: ProblemError with the code http_ and the status.",
		source: "flow_api", status: 502, headers: map[string]string{"Content-Type": "text/html"},
		text: "<html><body><h1>502 Bad Gateway</h1></body></html>",
		want: errorExpect{Error: errorNames{"ProblemError", "ProblemError"}, Code: "http_502"}},
	{id: "oauth.invalid_grant", desc: "The token endpoint refuses the code or the refresh token. The SDK removes the tokens from the store and gives SessionEndedError.",
		source: "token_endpoint", status: 400, headers: oauthHeaders,
		body: map[string]any{"error": "invalid_grant", "error_description": "The refresh token is not valid."},
		want: errorExpect{Error: errorNames{"SessionEndedError", "SessionEndedError"}, Code: "invalid_grant"}},
	{id: "oauth.rate_limited", desc: "The token endpoint is over the rate limit: RateLimitedError with the wait time of Retry-After.",
		source: "token_endpoint", status: 429,
		headers: map[string]string{"Content-Type": "application/json", "Cache-Control": "no-store", "Retry-After": "30"},
		body:    map[string]any{"error": "rate_limited", "error_description": "Too many requests. Try again after some time."},
		want:    errorExpect{Error: errorNames{"RateLimitedError", "RateLimitedError"}, Code: "rate_limited", RetryAfter: intPtr(30)}},
	{id: "oauth.invalid_client", desc: "Another OAuth error: ProblemError with the error as the code.",
		source: "token_endpoint", status: 401, headers: oauthHeaders,
		body: map[string]any{"error": "invalid_client", "error_description": "The client is not known."},
		want: errorExpect{Error: errorNames{"ProblemError", "ProblemError"}, Code: "invalid_client"}},
	{id: "stepup.acr_values", desc: "An API of the enterprise asks for a higher acr value (RFC 9470): StepUpRequiredError with acr_values.",
		source: "resource_server", status: 401, headers: map[string]string{"WWW-Authenticate": stepUpHeader},
		want: errorExpect{Error: errorNames{"StepUpRequiredError", "StepUpRequiredError"}, Code: "insufficient_user_authentication", ACRValues: strPtr("urn:oathid:aal2")}},
	{id: "stepup.max_age", desc: "An API of the enterprise asks for a more recent authentication (RFC 9470): StepUpRequiredError with max_age.",
		source: "resource_server", status: 401,
		headers: map[string]string{"WWW-Authenticate": `Bearer error="insufficient_user_authentication", error_description="More recent authentication is required", max_age="300"`},
		want:    errorExpect{Error: errorNames{"StepUpRequiredError", "StepUpRequiredError"}, Code: "insufficient_user_authentication", MaxAge: intPtr(300)}},
}

// The values of the request cases.
const (
	reqFlowID      = "flw_01KCQ0Z4G8V6M3T9R2B7N5W1XC"
	reqFlowToken   = "c2FtcGxlLWZsb3ctdG9rZW4tMDAwMDAwMDAwMDAwMDA"
	reqAccessToken = "c2FtcGxlLWFjY2Vzcy10b2tlbi0wMDAwMDAwMDAwMDA"
)

// requestCase is a request of native mode. The program makes the body of a
// startFlow request from the parameters. For a submit with a credential, the
// program puts the JSON form of the credential case in the values.
type requestCase struct {
	id, desc  string
	operation string
	params    map[string]any
	body      any
	// credential is the ID of a credential case, and credentialValue is the
	// value name for it.
	credential, credentialValue string
}

// flowParams returns the parameters of a request of an active flow of the type. A
// request of a settings or step_up flow also sends the access token of the session
// of the flow.
func flowParams(flowType string) map[string]any {
	p := map[string]any{"flow_type": flowType, "flow_id": reqFlowID, "flow_token": reqFlowToken}
	if slices.Contains(flow.SessionFlowTypes(), flowType) {
		p["access_token"] = reqAccessToken
	}
	return p
}

func submit(step string, values map[string]any) map[string]any {
	return map[string]any{"step": step, "values": values}
}

var requestCases = []requestCase{
	{id: "start.sign_in", desc: "The start of a native sign-in, with PKCE, state, nonce, the scope offline_access and the locale of the device.",
		operation: "startFlow", params: map[string]any{
			"type": "sign_in", "client_id": "cli_sample", "code_verifier": rfc7636Verifier, "scope": "openid offline_access",
			"state": "af0ifjsldkj", "nonce": "n-0S6_WzA2Mj", "redirect_uri": "dev.oathid.sample:/callback", "locale": "fr-CA",
		}},
	{id: "start.registration", desc: "The start of a native registration.",
		operation: "startFlow", params: map[string]any{
			"type": "registration", "client_id": "cli_sample", "code_verifier": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
			"scope": "openid", "state": "c3RhdGUtcmVnaXN0cmF0aW9u", "nonce": "bm9uY2UtcmVnaXN0cmF0aW9u",
		}},
	{id: "start.verification", desc: "The start of a native verification. A native flow without a session must have PKCE.",
		operation: "startFlow", params: map[string]any{
			"type": "verification", "client_id": "cli_sample", "code_verifier": rfc7636Verifier,
		}},
	{id: "start.recovery", desc: "The start of a native recovery.",
		operation: "startFlow", params: map[string]any{
			"type": "recovery", "client_id": "cli_sample", "code_verifier": rfc7636Verifier, "scope": "openid offline_access",
			"state": "c3RhdGUtcmVjb3Zlcnk", "nonce": "bm9uY2UtcmVjb3Zlcnk",
		}},
	{id: "start.settings", desc: "The start of a settings flow with the access token of the session. The flow gives no code, thus the request has no PKCE.",
		operation: "startFlow", params: map[string]any{"type": "settings", "client_id": "cli_sample", "access_token": reqAccessToken}},
	{id: "start.step_up", desc: "The start of a step-up flow for an acr value, with the access token of the session and PKCE for the new code.",
		operation: "startFlow", params: map[string]any{
			"type": "step_up", "client_id": "cli_sample", "access_token": reqAccessToken, "code_verifier": rfc7636Verifier,
			"scope": "openid offline_access", "state": "c3RhdGUtc3RlcC11cA", "nonce": "bm9uY2Utc3RlcC11cA", "acr_values": "urn:oathid:aal2",
		}},
	{id: "get.flow", desc: "A read of the flow with the flow token.", operation: "getFlow", params: flowParams("sign_in")},
	{id: "submit.identifier", desc: "The identifier and the method email_code.", operation: "submitFlow", params: flowParams("sign_in"),
		body: submit("identifier", map[string]any{"identifier": "ada@example.com", "method": "email_code"})},
	{id: "submit.identifier.passkey", desc: "A passkey sign-in at the identifier step: the JSON form of the assertion.", operation: "submitFlow",
		params: flowParams("sign_in"), body: submit("identifier", map[string]any{}), credential: "credential.assertion", credentialValue: "passkey"},
	{id: "submit.code", desc: "The email code with the button action = submit.", operation: "submitFlow", params: flowParams("sign_in"),
		body: submit("code", map[string]any{"code": "123456", "action": "submit"})},
	{id: "submit.code.resend", desc: "A request for a new code.", operation: "submitFlow", params: flowParams("sign_in"),
		body: submit("code", map[string]any{"action": "resend"})},
	{id: "submit.passkey_enroll", desc: "A new passkey: the JSON form of the new credential.", operation: "submitFlow",
		params: flowParams("sign_in"), body: submit("passkey_enroll", map[string]any{}), credential: "credential.registration", credentialValue: "passkey"},
	{id: "submit.passkey_enroll.skip", desc: "No new passkey.", operation: "submitFlow", params: flowParams("sign_in"),
		body: submit("passkey_enroll", map[string]any{"action": "skip"})},
	{id: "submit.second_factor.totp", desc: "A TOTP code as the second factor.", operation: "submitFlow", params: flowParams("sign_in"),
		body: submit("second_factor", map[string]any{"method": "totp", "totp_code": "123456"})},
	{id: "submit.recovery_code", desc: "A recovery code.", operation: "submitFlow", params: flowParams("sign_in"),
		body: submit("recovery_code", map[string]any{"recovery_code": "4F7K-2M9Q", "action": "submit"})},
	{id: "submit.settings.save_profile", desc: "A change of the profile: the button and the traits inputs.", operation: "submitFlow", params: flowParams("settings"),
		body: submit("settings", map[string]any{"action": "save_profile", "traits.name": "Ada King"})},
	{id: "submit.settings.remove_credential", desc: "The removal of a credential: the button value is the credential ID.", operation: "submitFlow", params: flowParams("settings"),
		body: submit("settings", map[string]any{"remove_credential": "crd_01KCQ0Z4G8V6M3T9R2B7N5W1XH"})},
	{id: "submit.delete_account", desc: "The account deletion: the checkbox confirm as the JSON value true.", operation: "submitFlow", params: flowParams("settings"),
		body: submit("delete_account", map[string]any{"action": "delete", "confirm": true})},
	{id: "cancel.flow", desc: "The cancel of the flow.", operation: "cancelFlow", params: flowParams("sign_in")},
	{id: "submit.step_up.totp", desc: "A TOTP code at the step_up step, with the access token of the session of the flow.", operation: "submitFlow",
		params: flowParams("step_up"), body: submit("step_up", map[string]any{"method": "totp", "totp_code": "123456"})},
	{id: "get.flow.settings", desc: "A read of a settings flow: the flow token and the access token of the session of the flow.",
		operation: "getFlow", params: flowParams("settings")},
	{id: "cancel.flow.step_up", desc: "The cancel of a step-up flow: the flow token and the access token of the session of the flow.",
		operation: "cancelFlow", params: flowParams("step_up")},
	{id: "session.get", desc: "A read of the session with the access token.", operation: "getSession", params: map[string]any{"access_token": reqAccessToken}},
	{id: "session.delete", desc: "A sign-out with the access token. Native mode sends no CSRF header.", operation: "deleteSession",
		params: map[string]any{"access_token": reqAccessToken}},
}

// pkceCase is a PKCE verifier. octets is the hex form of the random octets, if the
// verifier is their base64url form.
type pkceCase struct {
	id, desc         string
	octets, verifier string
}

var pkceCases = []pkceCase{
	{id: "pkce.rfc7636", desc: "The example of RFC 7636, appendix B.",
		octets: "7418dfb49799e0254ffa607dd8adbbba16d4254d69d6bff05b58055853848d79", verifier: rfc7636Verifier},
	{id: "pkce.octets", desc: "The 32 octets 0x00 to 0x1f.",
		octets: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", verifier: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"},
	{id: "pkce.minimum", desc: "A verifier of the minimum length, 43 characters, with each unreserved punctuation character.",
		verifier: "abcdefghijklmnopqrstuvwxyz-._~0123456789ABC"},
	{id: "pkce.maximum", desc: "A verifier of the maximum length, 128 characters.",
		verifier: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"},
}

// base64urlCase gives bytes in hex, or a value that is not valid base64url.
type base64urlCase struct {
	id, desc     string
	hex, invalid string
}

var base64urlCases = []base64urlCase{
	{id: "base64url.empty", desc: "No bytes.", hex: ""},
	{id: "base64url.one", desc: "One byte: two characters, no padding.", hex: "00"},
	{id: "base64url.two", desc: "Two bytes: three characters, no padding.", hex: "0001"},
	{id: "base64url.three", desc: "Three bytes: four characters.", hex: "000102"},
	{id: "base64url.minus_underscore", desc: "Bytes that give - and _, not + and /.", hex: "fbff"},
	{id: "base64url.high", desc: "Bytes with the high bit.", hex: "ffefbe"},
	{id: "base64url.challenge", desc: "A challenge of 32 bytes.", hex: "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"},
	{id: "base64url.user_handle", desc: "A user handle: the bytes of an identity ID.", hex: "69646e5f30314b4351305a34473856364d335439523242374e3557315845"},
	{id: "base64url.invalid.length", desc: "Five characters: no bytes give this length. The decode fails.", invalid: "AAAAA"},
	{id: "base64url.invalid.character", desc: "A character that is not in the alphabet. The decode fails.", invalid: "AB*D"},
}

// optionCase selects the passkey node of a sample by its name.
type optionCase struct {
	id, desc     string
	sample, node string
}

var optionCases = []optionCase{
	{id: "options.request.discoverable", desc: "The request options of a passkey sign-in at the identifier step: no allowCredentials.",
		sample: "sign_in.native.identifier", node: "passkey"},
	{id: "options.request.allow", desc: "The request options of a second factor: allowCredentials with the transports.",
		sample: "sign_in.native.second_factor", node: "passkey"},
	{id: "options.creation.passkey", desc: "The creation options of a new passkey: a resident key, and the user ID.",
		sample: "sign_in.native.passkey_enroll", node: "passkey"},
	{id: "options.creation.security_key", desc: "The creation options of a new security key, with excludeCredentials.",
		sample: "settings.native.settings", node: "security_key"},
}

// credentialCase is a credential from the platform API. clientData is the text of
// clientDataJSON. The other parts are in hex.
type credentialCase struct {
	id, desc   string
	kind       string
	rawID      string
	clientData string
	// attestationObject is for a registration.
	attestationObject string
	// authenticatorData, signature and userHandle are for an assertion.
	authenticatorData, signature, userHandle string
	transports                               []string
}

var credentialCases = []credentialCase{
	{id: "credential.registration", desc: "A new passkey from the platform authenticator, as the value of a submit (RegistrationResponseJSON).",
		kind: "registration", rawID: "404142434445464748494a4b4c4d4e4f",
		clientData:        `{"type":"webauthn.create","challenge":"MDEyMzQ1Njc4OTo7PD0-P0BBQkNERUZHSElKS0xNTk8","origin":"http://localhost:8000","crossOrigin":false}`,
		attestationObject: "a363666d74646e6f6e656761747453746d74a0686175746844617461582549960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d97630500000001",
		transports:        []string{"internal", "hybrid"}},
	{id: "credential.assertion", desc: "A passkey sign-in, as the value of a submit (AuthenticationResponseJSON).",
		kind: "assertion", rawID: "404142434445464748494a4b4c4d4e4f",
		clientData:        `{"type":"webauthn.get","challenge":"EBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8","origin":"http://localhost:8000","crossOrigin":false}`,
		authenticatorData: "49960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d97630500000001",
		signature:         "3045022100c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf0220e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
		userHandle:        "69646e5f30314b4351305a34473856364d335439523242374e3557315845"},
}

// wwwCase is a WWW-Authenticate header and the expected parse result.
type wwwCase struct {
	id, desc string
	headers  []string
	want     stepUp
}

var wwwCases = []wwwCase{
	{id: "www.acr_values", desc: "The step-up challenge with acr_values.",
		headers: []string{stepUpHeader}, want: stepUp{StepUp: true, ACRValues: strPtr("urn:oathid:aal2")}},
	{id: "www.max_age.quoted", desc: "The example of RFC 9470, section 3: max_age as a quoted string.",
		headers: []string{`Bearer error="insufficient_user_authentication", error_description="More recent authentication is required", max_age="5"`},
		want:    stepUp{StepUp: true, MaxAge: intPtr(5)}},
	{id: "www.max_age.token", desc: "max_age as a token.",
		headers: []string{`Bearer error="insufficient_user_authentication", max_age=300`}, want: stepUp{StepUp: true, MaxAge: intPtr(300)}},
	{id: "www.both", desc: "acr_values with two values, and max_age 0.",
		headers: []string{`Bearer error="insufficient_user_authentication", acr_values="urn:oathid:aal2 urn:oathid:aal1", max_age="0"`},
		want:    stepUp{StepUp: true, ACRValues: strPtr("urn:oathid:aal2 urn:oathid:aal1"), MaxAge: intPtr(0)}},
	{id: "www.only_error", desc: "The step-up challenge without acr_values and max_age.",
		headers: []string{`Bearer error="insufficient_user_authentication"`}, want: stepUp{StepUp: true}},
	{id: "www.case", desc: "The scheme and the parameter names are not case-sensitive.",
		headers: []string{`bearer ERROR="insufficient_user_authentication", Acr_Values="urn:oathid:aal2"`},
		want:    stepUp{StepUp: true, ACRValues: strPtr("urn:oathid:aal2")}},
	{id: "www.spaces", desc: "Spaces around the equals signs and before the commas.",
		headers: []string{`Bearer error = "insufficient_user_authentication" , max_age = 120`}, want: stepUp{StepUp: true, MaxAge: intPtr(120)}},
	{id: "www.escaped", desc: "A quoted string with an escaped quote and a comma.",
		headers: []string{`Bearer error_description="The \"aal2\" level, or a higher level, is necessary", error="insufficient_user_authentication", acr_values="urn:oathid:aal2"`},
		want:    stepUp{StepUp: true, ACRValues: strPtr("urn:oathid:aal2")}},
	{id: "www.two_challenges", desc: "A DPoP challenge, then the Bearer challenge, in one header.",
		headers: []string{`DPoP algs="ES256 PS256", error="invalid_token", Bearer error="insufficient_user_authentication", max_age=60`},
		want:    stepUp{StepUp: true, MaxAge: intPtr(60)}},
	{id: "www.token68", desc: "A challenge with a token68, then the Bearer challenge.",
		headers: []string{`Negotiate a87421000492aa874209af8bc028==, Bearer error="insufficient_user_authentication", max_age=10`},
		want:    stepUp{StepUp: true, MaxAge: intPtr(10)}},
	{id: "www.two_lines", desc: "Two header lines. The SDK reads them as one list.",
		headers: []string{`Basic realm="api"`, `Bearer error="insufficient_user_authentication", acr_values="urn:oathid:aal2"`},
		want:    stepUp{StepUp: true, ACRValues: strPtr("urn:oathid:aal2")}},
	{id: "www.unquoted", desc: "An acr value without quotes. The value ends at the next comma or space.",
		headers: []string{`Bearer error=insufficient_user_authentication, acr_values=urn:oathid:aal2, max_age=30`},
		want:    stepUp{StepUp: true, ACRValues: strPtr("urn:oathid:aal2"), MaxAge: intPtr(30)}},
	{id: "www.max_age.not_number", desc: "A max_age that is not a number: no max_age.",
		headers: []string{`Bearer error="insufficient_user_authentication", max_age="ten"`}, want: stepUp{StepUp: true}},
	{id: "www.max_age.negative", desc: "A negative max_age: no max_age.",
		headers: []string{`Bearer error="insufficient_user_authentication", max_age="-5"`}, want: stepUp{StepUp: true}},
	{id: "www.invalid_token", desc: "A different error: no step-up challenge.",
		headers: []string{`Bearer error="invalid_token", error_description="The access token expired"`}, want: stepUp{}},
	{id: "www.no_error", desc: "A Bearer challenge without an error: no step-up challenge.",
		headers: []string{`Bearer realm="api"`}, want: stepUp{}},
	{id: "www.other_scheme", desc: "The error in a challenge of a different scheme: no step-up challenge.",
		headers: []string{`DPoP error="insufficient_user_authentication", max_age=60`}, want: stepUp{}},
	{id: "www.none", desc: "No WWW-Authenticate header: no step-up challenge.", headers: []string{}, want: stepUp{}},
}
