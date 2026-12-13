# first_party_required

| Item | Value |
|---|---|
| HTTP status | 403 |
| Title | Only a first-party client can start a native flow. |
| Type | `https://docs.oathid.dev/errors/first_party_required` |

## Meaning

Native mode gives the app the sign-in screens. Only a client with the first-party flag can use it.

## Causes

- The client does not have the flag `first_party`.

## What to do

- Use browser mode, or the authorization code flow with a browser.
- If the app belongs to the enterprise, set `first_party` on the client with the Admin API.
