- An API key of the role `tenant_admin`, `support_agent` or `auditor` gets access to
  all tenants only with the value `tenant_ids` = `["*"]`. `"*"` must be the only
  item. A key without tenants gets no tenant: `GET /admin/v1/tenants` gives an empty
  list, and a request to a tenant gives `404 not_found`. `GET /admin/v1/api-keys`,
  `GET /admin/v1/me` and the audit events of the keys give `["*"]` for such a key.
- `POST /admin/v1/api-keys` refuses a key of these roles without tenants (`400`,
  code `required`). It also refuses `"*"` together with a tenant ID (code
  `not_permitted`). An owner key does not change. A client that makes keys of
  these roles without tenants must send `["*"]` or a list of tenants.
- Migration 0015 gives the value `["*"]` to each existing key of these roles with an
  empty list, also to a revoked key. Thus no key loses access. After the migration,
  the database refuses a key of these roles without tenants.
- After a rollback to an earlier release, the database refuses a new API key of
  the roles `tenant_admin`, `support_agent` or `auditor` with an empty
  `tenant_ids`. Thus that release cannot make such a key. Give a list of tenants,
  or install this release again.
