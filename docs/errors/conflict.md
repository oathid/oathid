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

## What to do

- Read the resource, and change the request.
