- The audit log of a tenant shows the events `api_key.created` and
  `api_key.revoked` of each API key that can use the tenant. That is each key with
  `tenant_ids` = `["*"]` and each owner key, also a key that is older than the
  tenant. Before, these events were only in the audit log of the install. In the
  log of a tenant, the `details` of these events have only the member `role`, and
  the events have no `ip_address` and no `trace_id`.
  `GET /admin/v1/audit-events?tenant_id=...` gives the same events for a tenant that
  exists.
