- A `PATCH` of a client can remove a redirect URI. In the same transaction, it
  also removes the codes of the client for that URI that the client did not
  exchange. The refresh tokens of the client stay. The audit event
  `client.updated` records `codes_removed`, the count of the removed codes, if the
  count is more than 0.
- The token endpoint refuses a code whose redirect URI the client does not have at
  the time of the exchange.
- A logout flow redirects to its post-logout redirect URI only if the client has
  the URI when the flow completes.
