- An API key with the role `support_agent` can list and read tenants
  (`GET /admin/v1/tenants` and `GET /admin/v1/tenants/{tenant_id}`). A key with
  assigned tenants gets only these tenants. For a different tenant, the response is
  `404 not_found`, as for the role `tenant_admin`. The role cannot make, change or
  delete a tenant.
