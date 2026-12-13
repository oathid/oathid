# invalid_request

| Item | Value |
|---|---|
| HTTP status | 400 |
| Title | The request is not correct. |
| Type | `https://docs.oathid.dev/errors/invalid_request` |

## Meaning

OathID cannot read the request. The body is not valid JSON, the body is empty or too large, or a parameter is missing.

## Causes

- The body is not valid JSON.
- The body is larger than 1 MiB.
- A necessary parameter is missing.

## What to do

- Read the `detail` member of the problem.
- Correct the request and send it again.
