# Keep the secrets of a module

A module configuration (`settings.module_config`) holds no secret value. Keep each
secret value of a module, for example the API token of an SMS gateway, as a tenant
secret. Then give the name of the secret in the module configuration. The module reads
the value through the core, and only a secret that its configuration names. The
[interface catalog](../reference/interface-catalog.md#permissions-of-a-module) gives the
rules for the modules.

## Prerequisites

- An API key with the role `owner` or `tenant_admin`. The role `auditor` can only list
  the secrets.
- A module in the binary that reads a tenant secret.

## 1. Find the members that name a secret

Read the module catalog:

```bash
curl "https://admin.example.com/admin/v1/modules" \
  -H "Authorization: Bearer $OATHID_API_KEY"
```

In the `config_schema` of the module, each member with `"x-oathid-secret": true` names
a tenant secret. For example, the member `api_token` of this module names a secret:

```json
{
  "id": "sms.acme",
  "slot": "sms.provider",
  "config_schema": {
    "type": "object",
    "properties": {
      "account": {"type": "string"},
      "api_token": {"type": "string", "x-oathid-secret": true}
    }
  }
}
```

## 2. Put the secret

Send the value to the name of the secret:

```bash
curl -X PUT "https://admin.example.com/admin/v1/tenants/$TENANT/secrets/sms_api_token" \
  -H "Authorization: Bearer $OATHID_API_KEY" \
  -H "Content-Type: application/json" \
  -d "{\"value\": \"$SMS_API_TOKEN\"}"
```

The response is `200` with the name and the times. It does not have the value.

- The name has the pattern `^[a-z][a-z0-9_.-]{0,62}$`.
- The value has a maximum of 8 KiB (8192 bytes).
- OathID encrypts the value with the master key. The encryption binds the value to the
  tenant ID and the name.
- No response of the Admin API gives the value.

## 3. Name the secret in the module configuration

Select the module. Give the name of the secret in the member of step 1. Send the ETag of
the tenant in `If-Match`:

```bash
curl -X PATCH "https://admin.example.com/admin/v1/tenants/$TENANT" \
  -H "Authorization: Bearer $OATHID_API_KEY" \
  -H "Content-Type: application/merge-patch+json" \
  -H "If-Match: \"v7\"" \
  -d '{
    "settings": {
      "modules": {"sms.provider": "sms.acme"},
      "module_config": {
        "sms.provider": {"account": "acme", "api_token": "sms_api_token"}
      }
    }
  }'
```

The value of a member that names a secret must be a valid secret name. Thus a secret
value in that member gets [`validation_failed`](../errors/validation_failed.md).

## 4. Make sure that the module reads the secret

- `GET /admin/v1/tenants/{tenant_id}/secrets` lists the names and the times of the
  secrets.
- Each read of a secret by a module writes the audit event `module.secret_read`. The
  target is the secret, and the details have the module ID. Read the events with
  `GET /admin/v1/tenants/{tenant_id}/audit-events?action=module.secret_read`.

## Replace a secret value

Send `PUT` to the same name with the new value. The module reads the new value at its
next read. The response keeps `created_at` and changes `updated_at`.

## Delete a secret

1. Remove the name from the module configuration. In a merge patch, `null` removes a
   member:

   ```json
   {"settings": {"module_config": {"sms.provider": {"api_token": null}}}}
   ```

2. Delete the secret:

   ```bash
   curl -X DELETE "https://admin.example.com/admin/v1/tenants/$TENANT/secrets/sms_api_token" \
     -H "Authorization: Bearer $OATHID_API_KEY"
   ```

   The response is `204`. If a module configuration of the tenant names the secret, the
   response is [`conflict`](../errors/conflict.md) (`409`), and the secret stays.

## Audit events

| Action | Cause |
|---|---|
| `secret.created` | A `PUT` made the secret. |
| `secret.updated` | A `PUT` replaced the value. |
| `secret.deleted` | A `DELETE` removed the secret. |
| `module.secret_read` | A module read the secret. The details have `module_id`. |

The target of each event is the secret. No event has the value.
