- The revocation endpoint (`/oauth2/revoke`) revokes the grant of a refresh token:
  each refresh token of the same session for the client. Before this change, it
  revoked only the token of the request, and a newer refresh token of the same grant
  stayed valid. A refresh token that was used for a refresh can come back to the
  revocation endpoint. Then the response is the response of a refresh with that
  token: OathID revokes the session and records the cause code
  `refresh_token_reuse`. The status is `200`, as before. A used refresh token of a
  revoked session, for example after a sign-out, records nothing.
- A used code of a revoked session records no risk decision, for each cause of the
  revocation. This is the rule of a used refresh token. Before this change, a used
  code after a sign-out recorded the cause code `authorization_code_reuse`.
- A used refresh token without a session gives `invalid_grant`. It revokes nothing
  and records no risk decision. Before this change, it revoked the refresh tokens of
  the identity for the client and recorded the cause code `refresh_token_reuse`.
- An issue of a refresh token and a revocation of refresh tokens occur one after the
  other. Thus a revocation also revokes a refresh token that a refresh or an exchange
  of an authorization code issues at the same time. This applies to these
  revocations:
  - The revocation endpoint.
  - The revocation of sessions.
  - Each change of a client in the Admin API that revokes its refresh tokens.
- The revocation endpoint does not revoke a newer grant when it gets a revoked
  refresh token that was not used.
- A token request gets `invalid_client` and no token in these conditions:
  - The authentication method, the secret or the JWKS of the client changed after
    the authentication.
  - The client was deleted after the authentication, and a new client has the same
    ID.
- A change of a client in the Admin API waits only for the token requests of the
  client that started before it. This includes a rotation of the secret and a
  deletion.
- A change of the scopes of a client also removes the scopes from the used codes.
  An exchange of such a code can be in progress. The audit detail
  `codes_scope_reduced` counts these codes too.
- The authorization endpoint does not send a response to a redirect URI that the
  client lost during the request. It gives a problem `invalid_request`. A deleted
  client and a new client with the same ID also give this problem. A database error
  during the issue of a code gives a problem and no redirect.
