# csrf_invalid

| Item | Value |
|---|---|
| HTTP status | 403 |
| Title | The CSRF token of the flow is missing or not correct. |
| Type | `https://docs.oathid.dev/errors/csrf_invalid` |

## Meaning

In browser mode, each submit must send the `csrf_token` of the flow in the `X-OathId-CSRF` header.

## Causes

- The header `X-OathId-CSRF` is missing.
- The value is not the `csrf_token` of this flow.

## What to do

- Read the flow, and send its `csrf_token` in the `X-OathId-CSRF` header.
