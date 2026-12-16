# Connect to LDAP and Active Directory

This guide shows how to connect a tenant to an LDAP directory or to Active Directory
with the module `directory.ldap`. OathID uses the directory for two operations:

- It imports the accounts of the directory as identities.
- At the first sign-in of a person who is not in OathID, it does a check of the
  password in the directory. If the password is correct, OathID makes the identity
  (the `migrate_credential` hook).

## Prerequisites

- A directory server with LDAPS (`ldaps://`, port 636 by default) or with StartTLS
  (`ldap://`, port 389 by default).
- A service account in the directory that can read the accounts.
- An API key with the role `owner` or `tenant_admin`.

## 1. Put the password of the service account

The module configuration holds no password. Keep the password of the service account
as a tenant secret (see [Keep the secrets of a module](tenant-secrets.md)):

```bash
curl -X PUT "https://admin.example.com/admin/v1/tenants/$TENANT/secrets/directory-password" \
  -H "Authorization: Bearer $OATHID_API_KEY" \
  -H "Content-Type: application/json" \
  -d "{\"value\": \"$DIRECTORY_PASSWORD\"}"
```

## 2. Select the module and give its configuration

Set the module of the slot `directory` and its configuration in the `settings` of the tenant:

```bash
curl -X PATCH "https://admin.example.com/admin/v1/tenants/$TENANT" \
  -H "Authorization: Bearer $OATHID_API_KEY" \
  -H "Content-Type: application/merge-patch+json" \
  -H "If-Match: $ETAG" \
  -d '{
    "settings": {
      "modules": {"directory": "directory.ldap"},
      "module_config": {
        "directory": {
          "url": "ldaps://ldap.example.com",
          "base_dn": "ou=people,dc=example,dc=com",
          "bind_dn": "cn=oathid,ou=services,dc=example,dc=com",
          "bind_password": "directory-password",
          "user_filter": "(objectClass=inetOrgPerson)",
          "login_attribute": "mail",
          "mapping": {"email": "mail", "name": "cn"}
        }
      }
    }
  }'
```

| Member | Content |
|---|---|
| `url` | The directory server: `ldaps://host[:port]`, or `ldap://host[:port]` with `start_tls`. Necessary. |
| `start_tls` | `true` starts TLS on an `ldap://` connection before the bind (StartTLS). Default `false`. |
| `base_dn` | The base DN of the search for the accounts. Necessary. |
| `bind_dn` | The DN of the service account. Necessary. |
| `bind_password` | The name of the tenant secret with the password of the service account. Necessary. |
| `user_filter` | The LDAP filter of the accounts, for example `(objectClass=inetOrgPerson)`. Necessary. |
| `login_attribute` | The attribute that holds the identifier of the sign-in, for example `mail` or `userPrincipalName`. Necessary. |
| `mapping` | An object from a trait to an attribute. A trait gets the first value of its attribute. Necessary. |
| `ca_pem` | The CA certificates of the directory server in PEM. Optional. |
| `timeout_ms` | The maximum time of one operation with the server, from 100 to 60000. Default 5000. |

The module connects to the server for each operation, and binds as the service account.

### TLS

- The module accepts only a connection with TLS: `ldaps://`, or `ldap://` with
  `start_tls` = `true`. The minimum version is TLS 1.2.
- Only the `dev` role accepts `ldap://` without `start_tls`, for a local test stack.
  In a different role, each operation stops with an error, and the module sends no
  password.
- The certificate of the server must agree with the host of `url`. Without `ca_pem`,
  the module uses the CA certificates of the system. With `ca_pem`, it uses only the
  certificates of `ca_pem`.

### Private networks

The module connects only to the host of `url`. The core examines the address of each
connection after the DNS lookup. It refuses loopback, link-local and private addresses,
also in the `dev` role. A directory is often in a private network. Then the operator
sets `OATHID_OUTBOUND_ALLOWED_NETWORKS` to the networks of the directory servers, for
example `10.20.0.0/16`. The same variable applies to each outbound connection (read
[Permit outbound connections to private networks](outbound-networks.md)).

## 3. Import the accounts

Start an import job with the source `directory`:

```bash
curl -sS -X POST "https://admin.example.com/admin/v1/tenants/$TENANT/identity-imports" \
  -H "Authorization: Bearer $OATHID_API_KEY" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: directory-import-2026-12-16" \
  -d '{"source": "directory"}'
```

- OathID reads the accounts of `user_filter` in the subtree of `base_dn`, page by
  page, with the paged results control (RFC 2696). Then it returns `202` with the job
  in the state `queued`. A process with the role `worker` (or `all`) runs the job.
- Each account becomes one line of the job, in the sequence of the directory. The line
  has the traits of `mapping`, and an identifier for each identifier trait of the
  default identity schema that has a value. The rules of an NDJSON line apply to each
  account. See [Import identities](import-identities.md).
- Each identifier has the source `import` and does not have the verified state: the
  directory does not prove that the person owns the address.
- A directory gives no password hashes. Thus an imported identity has no password.
- A second import makes no duplicate identities: an account whose identifiers all
  belong to one identity counts as `skipped`.

If OathID cannot read the directory, it makes no job:

| Status | Problem | Cause |
|---|---|---|
| `409` | [`conflict`](../errors/conflict.md) | The tenant has no module in the slot `directory`. |
| `409` | [`conflict`](../errors/conflict.md) | The configuration is not usable. The detail tells the cause. |
| `409` | [`conflict`](../errors/conflict.md) | The tenant secret of `bind_password` does not exist. |
| `409` | [`conflict`](../errors/conflict.md) | The deployment does not let OathID connect to the host or to the address of the server. |
| `409` | [`conflict`](../errors/conflict.md) | The directory gave no accounts. Examine `base_dn` and `user_filter`. |
| `503` | [`service_unavailable`](../errors/service_unavailable.md) | The directory server did not give a correct response. Try again after some time. |

## 4. Check passwords at the first sign-in

Set the `migrate_credential` hook with the module `directory` in place of a URL:

```bash
curl -X PATCH "https://admin.example.com/admin/v1/tenants/$TENANT" \
  -H "Authorization: Bearer $OATHID_API_KEY" \
  -H "Content-Type: application/merge-patch+json" \
  -H "If-Match: $ETAG" \
  -d '{"settings": {"hooks": {"migrate_credential": {"module": "directory", "timeout_ms": 3000, "failure_policy": "fail_closed"}}}}'
```

- The hook is possible only with a module in the slot `directory`. It has no `url` and
  no `secret`.
- The sign-in flow must have the method `password`.
- The hook runs only for an identifier that is not in OathID. The risk engine examines
  the attempt first.

OathID finds the account whose `login_attribute` is the identifier, and binds as that
account with the password:

| Result in the directory | Result in OathID |
|---|---|
| The password is correct. | OathID makes the identity from the traits of `mapping`, with an Argon2id hash of the password. The sign-in continues. |
| The password is not correct. | `error.password_invalid` |
| No account has the identifier. | As the action `not_found` of the hook. |
| More than one account has the identifier, or a different error. | The failure policy of the hook. |

- The traits must contain the identifier of the sign-in. Thus the mapping of the
  identifier trait must give the same value as `login_attribute`.
- The identifier of the sign-in gets the source `import`. The other identifiers of the
  traits get the source `hook`. No identifier has the verified state.
- At the next sign-in, OathID does a check of the password with its own hash, without
  the directory.
- The module never sends a bind with an empty password: a directory server can accept
  such a bind as an anonymous bind. The filter escapes the identifier (RFC 4515).
- An imported identity has no password, and its identifier is in OathID. Thus the hook
  does not run for it. Such a person signs in with a different method, for example an
  email code.

## Active Directory

Use the same module. An example configuration:

```json
{
  "url": "ldaps://dc1.corp.example.com",
  "base_dn": "DC=corp,DC=example,DC=com",
  "bind_dn": "CN=oathid,OU=Service Accounts,DC=corp,DC=example,DC=com",
  "bind_password": "directory-password",
  "user_filter": "(&(objectCategory=person)(objectClass=user))",
  "login_attribute": "userPrincipalName",
  "mapping": {"email": "userPrincipalName", "name": "displayName"}
}
```

Active Directory gives the result "invalid credentials" also for a locked or disabled
account. Thus OathID refuses the sign-in of such an account as an incorrect password.
