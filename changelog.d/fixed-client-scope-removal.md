- A change of client scopes with
  `PATCH /admin/v1/tenants/{tenant_id}/clients/{client_id}` also applies to the
  active refresh tokens, the pending codes and the consents of the client. In the
  same transaction, these records lose each scope that the client loses. A consent
  without scopes is revoked.
- An addition of a scope also removes that scope from these records of the client.
  While the client does not have a scope, no grant can hold it correctly. Thus a
  scope that the client gets again does not come back through an earlier refresh
  token, code or consent. This also applies to records from before this release.
- For a client without the first-party flag, the next authorization request with
  such a scope shows the consent step. A consent step that is open during the change
  stores only the scopes that the client has at the time of the accept.
- The scopes of the client include `offline_access` only with the `refresh_token`
  grant. Thus a change of this grant has the same effects for `offline_access`.
- If the client has the `refresh_token` grant, a removal of `offline_access`
  revokes the refresh tokens of the client. The codes stay, and the pending codes
  lose `offline_access`. The audit event `client.updated` records the cause
  `refresh_token_grant_removed`.
- A refresh with a `scope` parameter ignores a scope that the client does not have.
- The audit event `client.updated` records `tokens_scope_reduced`,
  `codes_scope_reduced`, `consents_reduced` and `consents_revoked`. These are the
  counts of the changed refresh tokens and codes, of the consents that keep a scope,
  and of the revoked consents. Each count is in the event only if it is more than 0.
