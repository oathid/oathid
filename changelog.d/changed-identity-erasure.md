- The deletion of an identity removes more rows with its personal data. These are
  its refresh tokens, its authorization requests and its flows. These are also the
  risk signals and the outbox emails of its current and previous addresses. A
  previous address that is an identifier of a different identity stays. The audit
  events of the identity lose their IP addresses. Only the audit events of staff
  keep them. This applies also to
  `DELETE /admin/v1/tenants/{tenant_id}/identities/{identity_id}`. Before, the
  refresh tokens stayed in the database as revoked tokens.
