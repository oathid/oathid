# internal_error

| Item | Value |
|---|---|
| HTTP status | 500 |
| Title | An internal error occurred. |
| Type | `https://docs.oathid.dev/errors/internal_error` |

## Meaning

OathID could not complete the request because of an error in the server.

## Causes

- A dependency, for example PostgreSQL, had an error.
- An error in OathID.

## What to do

- Try again after some time.
- If the error continues, give the `trace_id` of the problem to the operator. The operator finds the error in the logs with it.
