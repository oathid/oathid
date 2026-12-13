# forbidden

| Item | Value |
|---|---|
| HTTP status | 403 |
| Title | The credentials do not let the client do this operation. |
| Type | `https://docs.oathid.dev/errors/forbidden` |

## Meaning

The credentials are valid, but they do not let the client do this operation. For a flow, the request does not have the flow cookie or the flow token of the flow.

## Causes

- The role of the API key does not let the client do the operation.
- The request uses a flow of a different browser or app.

## What to do

- Use an API key with a role that lets the client do the operation.
- Start a new flow in this browser or app.
