# invalid_client

| Item | Value |
|---|---|
| HTTP status | 400 |
| Title | The client is not known or not permitted. |
| Type | `https://docs.oathid.dev/errors/invalid_client` |

## Meaning

The `client_id` of the request does not identify a client of the tenant, or the client cannot do this operation.

## Causes

- The client ID is not correct.
- The client is in a different tenant.
- The client was deleted.

## What to do

- Make sure that the client ID is correct for the tenant.
- Examine the client with the Admin API.
