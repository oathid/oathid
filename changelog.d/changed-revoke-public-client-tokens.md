- A change of `token_endpoint_auth_method` to `none` makes a public client. This
  change revokes the refresh tokens of the client and removes its codes, in the same
  transaction.
- The audit event `client.updated` records each revoke of the tokens of a client.
  `revoke_causes` gives the causes, and `tokens_revoked` gives the count of the
  revoked refresh tokens. The causes are `public_client`, `first_party_removed` and
  `refresh_token_grant_removed`.
- Only the removal of the `refresh_token` grant revokes the tokens. A change of a
  client that did not have this grant keeps its codes.
