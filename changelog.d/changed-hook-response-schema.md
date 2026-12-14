- OathID validates the response body of the hooks `before_registration` and
  `before_token` against the JSON Schema in `api/openapi/hooks.yaml`. A response
  that does not agree with the schema is a failure of the hook, and the failure
  policy of the hook applies. For example, a response without `action`, with an
  unknown `action`, or with `null` in place of an object (`traits`, `message`,
  `access_token_claims` or `id_token_claims`) is a failure. Before this change,
  OathID used such a response as `allow`.
