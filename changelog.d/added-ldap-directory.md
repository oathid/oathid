- A tenant can connect to LDAP or Active Directory with the module `directory.ldap` in
  the new slot `directory`. The module uses only connections with TLS (LDAPS or
  StartTLS). Only the `dev` role accepts LDAP without TLS. The password of the service
  account is a tenant secret.
- `POST /tenants/{tenant_id}/identity-imports` with the JSON body
  `{"source": "directory"}` imports the accounts of the directory, without passwords.
- The `migrate_credential` hook accepts `"module": "directory"` in place of a URL.
  Then OathID does a check of the password with a bind to the directory, and makes the
  identity at the first sign-in.
- The core API version 1.4 adds the interface `directory.Directory/v1` for directory
  modules.
