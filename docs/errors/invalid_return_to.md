# invalid_return_to

| Item | Value |
|---|---|
| HTTP status | 400 |
| Title | The return URL is not permitted for the client. |
| Type | `https://docs.oathid.dev/errors/invalid_return_to` |

## Meaning

The `return_to` URL of a browser flow has an origin that the client does not permit.

## Causes

- The origin of `return_to` is not in the `allowed_origins` of the client.
- The origin is not the origin of a redirect URI of the client.

## What to do

- Use a `return_to` URL with an allowed origin.
- Add the origin to the `allowed_origins` of the client with the Admin API.
