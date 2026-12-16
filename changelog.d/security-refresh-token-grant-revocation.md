- The revocation endpoint (`/oauth2/revoke`) revokes the grant of a refresh token:
  each refresh token of the same session for the client. Before this change, it
  revoked only the token of the request, and a newer refresh token of the same grant
  stayed valid. A refresh token that was used for a refresh can come back to the
  revocation endpoint. Then the response is the response of a refresh with that
  token: OathID revokes the session and records the cause code
  `refresh_token_reuse`. The status is `200`, as before.
- An issue of a refresh token and a revocation of refresh tokens occur one after the
  other. Thus a revocation also revokes a refresh token that a refresh or an exchange
  of an authorization code issues at the same time. This applies to these
  revocations:
  - The revocation endpoint.
  - The revocation of sessions.
  - Each change of a client in the Admin API that revokes its refresh tokens.
- A token request that authenticated the client gets `invalid_client` and no
  refresh token in these conditions:
  - The authentication method, the secret or the JWKS of the client changed after
    the authentication.
  - The client was deleted after the authentication, and a new client has the same
    ID.
