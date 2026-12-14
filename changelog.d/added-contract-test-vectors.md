- `api/vectors/` contains the contract test vectors of the Flow API. All SDKs run them in
  their unit tests. The vectors give a flow object for each step of each flow type, each
  problem code and the requests of native mode. They also give PKCE, base64url and
  WebAuthn values, and the step-up challenge of RFC 9470. `go run ./scripts/vectors`
  makes them from `api/openapi/flow.yaml` and the step builders of the server. CI stops
  if they are not current.
