- In the audit log of a tenant, each event `api_key.created` and `api_key.revoked`
  has no `ip_address` and no `trace_id`. Before, the copies of the events of a key
  with a list of tenants showed these values. This rule also applies to the copies
  that the store has from before this release. The stored events do not change:
  `GET /admin/v1/audit-events` without `tenant_id` shows these values.
