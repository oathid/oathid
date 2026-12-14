# Contract test vectors

The files in this folder are test vectors for the clients of the Flow API. Each OathID
SDK runs all vectors in its unit tests. These SDKs are the Swift, Kotlin, Flutter and
React Native SDKs, and `@oathid/flow`. Thus the SDKs decode the same responses, send the
same requests and give the same errors.

## Source

Do not edit the JSON files. The program `scripts/vectors` makes them from these
sources:

- The OpenAPI document `api/openapi/flow.yaml`
- The step builders of the server (`ContractSamples` in `internal/flow`)
- The cases in `scripts/vectors/cases.go`

The contract can have a step or a node before the server makes it. For such a flow,
`cases.go` has a contract case: a flow sample of the server with changes. The flow is
in `flows.json`, with the ID that the sample of the server will have. When the server
makes the sample, the contract case goes away and the ID does not change.

The program validates each vector against the schemas of `flow.yaml`. To make the files
again, run this command from the root of the repository:

```bash
go run ./scripts/vectors
```

CI runs `go run ./scripts/vectors -check`. The check stops the build if a file is
different from the result of the program. A change of `api/openapi/` makes the vectors
again in the same commit.

## Versions

- The vectors and the OpenAPI documents have the same version: the server release. An
  SDK copies `api/openapi/` and `api/vectors/` from the same tag, and writes the commit
  in `openapi/SOURCE`.
- `index.json` gives `format`, the version of the file format, and the version of
  `flow.yaml`. A change that an SDK cannot read with the earlier format increases
  `format`. A new member, a new vector or a new file does not change it.
- If the SDK does not know the `format` value, the test of the SDK must stop.
- The `id` of a vector does not change. A new release can add vectors.

## Files

| File | Vectors |
|---|---|
| `index.json` | The format, the version of `flow.yaml` and the list of files |
| `flows.json` | A flow object for each step of each flow type and each node type, and the completed and ended flows |
| `compat.json` | Flows with optional members, unknown members and unknown values |
| `problems.json` | Each problem code of the server, OAuth errors and the step-up challenge |
| `requests.json` | The requests of native mode: the start, the submits, the reads and the cancel |
| `pkce.json` | PKCE S256 challenges |
| `base64url.json` | base64url values without padding |
| `webauthn.json` | The binary members of the `options` of the passkey nodes, and the JSON form of the credentials |
| `www-authenticate.json` | The parse of the `WWW-Authenticate` header for the step-up challenge |

Each file has this form:

```json
{
  "format": 1,
  "kind": "response",
  "description": "...",
  "vectors": [{ "id": "...", "description": "..." }]
}
```

## Response vectors

`flows.json`, `compat.json` and `problems.json` contain responses. Each vector has these
members:

| Member | Content |
|---|---|
| `source` | `flow_api` (the Flow API), `token_endpoint` (`/oauth2/token`) or `resource_server` (an API of the enterprise) |
| `response.status` | The HTTP status |
| `response.headers` | The response headers |
| `response.body` | The JSON body, or `null` |
| `response.body_text` | A body that is not JSON. Only if `body` is `null` and the response has a body. |
| `expect` | The expected result |

Do the test of each response vector as follows:

1. Make an HTTP response from `response`.
2. Give the response to the decoder of the SDK for the `source`.
3. Compare the result with `expect`.

### Expected flow

If `expect.outcome` is `flow`, the SDK gives a flow and no error. A status 400 with a
flow is a flow: the nodes have the messages.

`expect.flow` gives the values to compare:

- `id`, `type`, `mode`, `state`, `flow_token` and `csrf_token`. `null` tells that the
  member is not in the body.
- `step`: `null`, or the step `name`, the keys of the step `messages` and the `nodes`.
- For each node, in sequence: `type`, `name`, `group` and the keys of its `messages`.
- `result`: `null`, or the type of the result.

`expect.unknown` gives the JSON Pointers of the values that the contract does not have,
for example a new node type or a new state. The SDK decodes the flow without an error,
and keeps each of these values as an unknown value with its text. A node with an unknown
type stays in the list of nodes with its `type` and its `name`.

`expect.ignored` gives the JSON Pointers of the members that the contract does not have.
The SDK decodes the flow without an error, and ignores these members.

### Expected error

If `expect.outcome` is `error`, the SDK gives a typed error:

| Member | Content |
|---|---|
| `error.native` | The error type of the Swift, Kotlin, Flutter and React Native SDKs |
| `error.browser` | The error type of `@oathid/flow` (browser mode) |
| `code` | The code of the error |
| `status` | The HTTP status |
| `trace_id` | The trace ID of the problem, or `null` |
| `retry_after` | The seconds of the `Retry-After` header, or `null` |
| `max_age` | The `max_age` of the problem or of the challenge, or `null` |
| `acr_values` | The `acr_values` of the challenge, or `null` |
| `refresh_first` | `true`: an SDK with a refresh token refreshes the access token and sends the request again one time. It gives the error only if the second response is also this error. |

The SDK gets the code from one of these items:

- The member `code` of a problem
- The member `error` of an OAuth error
- The parameter `error` of the challenge

If the response has no code, the code is `http_` and the status, for example `http_502`.

The SDK selects the type from the code. If the response has no code, the status 410
gives `FlowExpiredError`, and the status 429 gives `RateLimitedError`. Each other code
gives `ProblemError`.

## Request vectors

`requests.json` contains the requests of native mode. Each vector has these members:

| Member | Content |
|---|---|
| `operation` | The `operationId` in `flow.yaml` |
| `params` | The values that the test gives to the SDK |
| `request.method` and `request.path` | The method, and the path after the issuer URL |
| `request.headers` | Each header that the request must have: an exact `value`, or a `pattern` (a regular expression for the full value) |
| `request.absent_headers` | The headers that the request must not have |
| `request.body` | The JSON body, or `null` |

Do the test of each request vector as follows:

1. Give the `params` to the SDK. Use `code_verifier` in place of a random verifier.
2. Get the HTTP request that the SDK sends.
3. Compare the method, the path, the headers and the body.

Header names are not case-sensitive. The SDK can send more headers, but not the headers
of `absent_headers`. Compare the bodies as JSON values: the sequence of the members is
free.

The parameter names are `type`, `client_id`, `code_verifier`, `scope`, `state`,
`nonce`, `redirect_uri`, `locale`, `acr_values`, `max_age`, `flow_type`, `flow_id`,
`flow_token` and `access_token`. `flow_type` is the type of the flow of a read, a
submit or a cancel.

A `settings` or `step_up` flow belongs to the session that started it. Each request of
such a flow sends the access token of that session in `Authorization`, together with
the flow token. A request of a different flow type sends no access token. The program
compares each request with the flow types of the session in the server.

## Behavior vectors

### pkce.json

`code_challenge` is the S256 challenge of `code_verifier` (RFC 7636, section 4.2). If
`verifier_octets` is in the vector, the verifier is the base64url form of these octets
in hex. An SDK makes its verifiers in this way from 32 random octets.

### base64url.json

- If `valid` is `true`, the encode of `bytes` (hex) gives `base64url`, and the decode of
  `base64url` gives `bytes`. The value has no padding.
- If `valid` is `false`, the decode of `base64url` fails.

### webauthn.json

| `kind` | Test |
|---|---|
| `request_options` and `creation_options` | Decode `json`: the `options` of a `passkey` node. Each member in `binary` decodes to its `bytes` (hex). |
| `registration` and `assertion` | Make the JSON form of the credential (`PublicKeyCredential.toJSON()`) from the bytes in `binary`. Each member of `json` must have the same value. The SDK can add members. |

The JSON form is the value of the passkey node in a submit (`SubmitRequest` in
`flow.yaml`).

### www-authenticate.json

`headers` contains the values of the `WWW-Authenticate` header lines of one response.
Parse them and compare the result with `expect`:

- `step_up`: `true` if a challenge has the scheme `Bearer` and the parameter
  `error="insufficient_user_authentication"` (RFC 9470).
- `acr_values`: the value of the parameter `acr_values` of that challenge, or `null`.
- `max_age`: the value of the parameter `max_age` as a number, or `null`. A value that
  is not a decimal integer of 0 or more gives `null`.

The parse obeys RFC 9110, section 11.6.1:

- A header line contains one or more challenges. Commas separate the parameters and
  the challenges.
- The scheme and the parameter names are not case-sensitive.
- A parameter value is a token or a quoted string. A backslash in a quoted string
  escapes the next character. A value without quotes ends at the next comma or space.
- Two or more header lines are one list, in their sequence.
