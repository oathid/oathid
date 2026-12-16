- The token endpoint and the userinfo endpoint apply the current scopes of the
  client. An administrator can remove a scope from a client. After the removal, an
  older code or refresh token gives no token for that scope. The userinfo endpoint
  gives no claim for that scope to an older access token. An access token keeps its
  `scope` claim until it expires.
- A refresh after the removal stores only the remaining scopes in the new refresh
  token. Thus the subsequent refreshes of that token do not get the scope again
  when the client gets it again.
- A refresh token is not valid when its client does not have the scope
  `offline_access`. Then the token endpoint gives `invalid_grant`. A code also gives
  `invalid_grant` when its client has none of its scopes.
- A refresh with a `scope` parameter gets only the requested scopes that the client
  has. If the client has none of them, the token endpoint gives `invalid_scope`.
