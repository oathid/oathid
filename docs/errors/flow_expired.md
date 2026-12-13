# flow_expired

| Item | Value |
|---|---|
| HTTP status | 410 |
| Title | The flow expired. |
| Type | `https://docs.oathid.dev/errors/flow_expired` |

## Meaning

Each flow has a lifetime. After `expires_at`, OathId does not accept the flow.

## Causes

- The person did not complete the flow in time.

## What to do

- Start a new flow.
