# flow_not_active

| Item | Value |
|---|---|
| HTTP status | 409 |
| Title | The flow is completed or failed. |
| Type | `https://docs.oathid.dev/errors/flow_not_active` |

## Meaning

A submit can only change an active flow. This flow has the state `completed` or `failed`.

## Causes

- The flow completed in a different request.
- The flow failed or was cancelled.

## What to do

- Start a new flow.
