- Each module declares the data that it can access, and the core enforces each
  declaration. A module reads a tenant secret only through `module.Context.Secret`, and
  only a secret that its configuration names in a member with `"x-oathid-secret": true`.
  The HTTP client of `module.Context.HTTPClient` refuses each host that the module did
  not declare in `module.Info.Hosts`. A module reads personal data only through
  `module.Context.PII`, and only the fields of `module.Info.PII`. Each other access gets
  `module.ErrNotPermitted`. Core API 1.2 adds these declarations and methods. A module is
  Go code in the process of OathID, thus the core cannot stop a module that does not use
  these methods. When you review a module, make sure that it uses only these methods.
- Each read of a tenant secret by a module writes the audit event `module.secret_read`.
  Each read of a PII field writes `module.pii_read`. The events have the module ID and
  the name of the secret or of the field. The audit events and the logs never contain
  the value.
- The Admin API keeps the secrets of a tenant for its modules.
  `GET /admin/v1/tenants/{tenant_id}/secrets` lists the names and the times.
  `PUT /admin/v1/tenants/{tenant_id}/secrets/{name}` makes or replaces a secret, and
  `DELETE` removes it. OathID encrypts each value with the master key, and no response
  gives a value. The Admin API refuses to delete a secret that a module configuration
  names (`409 conflict`). The audit events `secret.created`, `secret.updated` and
  `secret.deleted` record the changes. Read `docs/how-to/tenant-secrets.md`.
- `GET /admin/v1/modules` lists the modules of the binary with their slot, display name,
  interface and configuration schema. `permitted` is `false` for a module that the
  deployment refuses, for example `sms.console` outside the dev role.
- Migration `0013_tenant_secrets` adds the table `tenant_secrets`.
