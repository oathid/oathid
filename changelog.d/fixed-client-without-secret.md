- A client on `client_secret_basic` or `client_secret_post` can have no stored
  secret. For such a client, a `PATCH` that sends `token_endpoint_auth_method` with
  one of these methods makes a new secret, also with the current method. The
  response contains `client_secret` one time only, and the audit event records
  `secret`: `created`. A `PATCH` without `token_endpoint_auth_method` changes
  nothing about the secret. The secret rotation also gives such a client a secret.
