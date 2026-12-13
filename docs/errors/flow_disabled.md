# flow_disabled

| Item | Value |
|---|---|
| HTTP status | 403 |
| Title | The tenant does not let clients use this flow type. |
| Type | `https://docs.oathid.dev/errors/flow_disabled` |

## Meaning

The flow definition of this flow type has `enabled` set to `false`.

## Causes

- An administrator disabled the flow type.

## What to do

- Use a different flow type.
- Enable the flow type with the Admin API (`/flow-definitions/{type}`).
