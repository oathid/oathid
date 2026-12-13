# method_not_allowed

| Item | Value |
|---|---|
| HTTP status | 405 |
| Title | The resource does not accept this HTTP method. |
| Type | `https://docs.oathid.dev/errors/method_not_allowed` |

## Meaning

The URL exists, but it does not accept the HTTP method of the request.

## Causes

- The request uses a method that the API does not give for this URL.

## What to do

- Use a method that the OpenAPI document gives for this URL.
