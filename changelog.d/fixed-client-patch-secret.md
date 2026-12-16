- A `PATCH` of a client that changes `token_endpoint_auth_method` from `none` or
  `private_key_jwt` to `client_secret_basic` or `client_secret_post` makes a client
  secret. The response contains `client_secret` one time only. Before this change,
  the client had no secret until a secret rotation.
- A change between `client_secret_basic` and `client_secret_post` keeps the secret.
  A change to `none` or `private_key_jwt` deletes the secret.
- The audit event `client.updated` records the change of the method (`method_from`
  and `method_to`) and the action on the secret (`secret`: `created` or `deleted`).
  It never contains the secret.
