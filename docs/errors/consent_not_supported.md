# consent_not_supported

| Item | Value |
|---|---|
| HTTP status | 403 |
| Title | Only a first-party client can get an authorization code, because release 0.1 has no consent screen. |
| Type | `https://docs.oathid.dev/errors/consent_not_supported` |

## Meaning

Release 0.1 has no consent screen. Thus OathID gives the codes and the tokens of a person only to a first-party client. The authorize endpoint returns the OAuth error `unauthorized_client` with this page as `error_uri`. The Admin API refuses a client with the grant `authorization_code` without `first_party`.

## Causes

- The client does not have the flag `first_party`.
- The admin request sets `first_party` to `false` for a client with the grant `authorization_code`.

## What to do

- If the app belongs to the enterprise, set `first_party` to `true` on the client with the Admin API.
- For a machine client, use only the grant `client_credentials`.
