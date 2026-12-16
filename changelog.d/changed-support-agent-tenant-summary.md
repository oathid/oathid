- An API key with the role `support_agent` reads only a summary of each tenant:
  `id`, `slug`, `name`, `issuer` and `ui_url` (schema `TenantSummary`). The summary
  has no `settings`, no `warnings`, no `domain` and no times. The read of one tenant by
  this role has no `ETag` header. The roles `owner`, `tenant_admin` and `auditor`
  read the full tenant as before.
