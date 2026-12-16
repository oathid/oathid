# conflict

| Item | Value |
|---|---|
| HTTP status | 409 |
| Title | The state of the resource does not let the client do this operation. |
| Type | `https://docs.oathid.dev/errors/conflict` |

## Meaning

The operation conflicts with the state of the resource, for example a duplicate ID or a secret rotation for a client without a secret.

## Causes

- A resource with the same ID or slug exists.
- The operation does not apply to this resource.
- A module configuration of the tenant names the tenant secret that the request deletes.
  Remove the name from `settings.module_config` first.
- An email domain of the connection belongs to a different connection of the tenant.
  One domain goes to one connection only. The detail gives the domain and the other
  connection. Remove the domain from the other connection first.

## What to do

- Read the resource, and change the request.
