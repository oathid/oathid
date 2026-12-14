- OathID validates the response body of the hooks `before_registration` and
  `before_token` against the JSON Schema in `api/openapi/hooks.yaml`. A response
  that does not agree with the schema is a failure of the hook, and the failure
  policy of the hook applies. For example, a response without `action` or with an
  unknown `action` is a failure. Before this change, OathID used such a response as
  `allow`.
- A response with status 200 and `action` set to `deny` always stops the operation,
  also if a different member does not agree with the schema. Then OathID uses the default
  message and writes a warning to the log. Such a response is not a failure, and it
  does not change the state of the circuit breaker of the hook.
- In a hook response, `null` in the optional members `traits`, `message`,
  `access_token_claims` and `id_token_claims` is the same as no member.
