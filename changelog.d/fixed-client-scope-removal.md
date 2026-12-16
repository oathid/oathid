- A removal of scopes from a client with
  `PATCH /admin/v1/tenants/{tenant_id}/clients/{client_id}` also applies to the
  active refresh tokens, the pending codes and the consents of the client. In the
  same transaction, these records lose the removed scopes. A consent without
  scopes is revoked.
- Thus a refresh token that the client did not use during the removal does not
  get the scope again when the client gets it again. For a client without the
  first-party flag, the next authorization request with that scope shows the
  consent step.
- A consent step that is open during the removal stores only the scopes that the
  client has at the time of the accept.
- A removal of client scopes from before this release takes effect on a refresh
  token or a code at the next request with it.
- A removal of `offline_access` from the scopes of a client revokes its refresh
  tokens and removes its codes. The removal of the `refresh_token` grant has the
  same effect. The audit event `client.updated` records the cause
  `refresh_token_grant_removed`.
- The audit event `client.updated` records `tokens_scope_reduced`,
  `codes_scope_reduced` and `consents_reduced`. These are the counts of the changed
  refresh tokens, codes and consents. Each count is in the event only if it is more
  than 0.
