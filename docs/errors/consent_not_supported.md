# consent_not_supported

| Item | Value |
|---|---|
| HTTP status | 403 |
| Title | Only a first-party client can get an authorization code, because release 0.1 has no consent screen. |
| Type | `https://docs.oathid.dev/errors/consent_not_supported` |

## Status

This release does not send this error. Only the previous releases without the consent step send it. In this release, a client without the flag `first_party` gets the codes and the tokens of a person after the consent of the person. The sign-in flow then has the step `consent`. The code stays in the list of error codes, because clients of the previous releases can use it.

## Meaning

The previous releases have no consent screen. Thus they give the codes and the tokens of a person only to a first-party client. The authorize endpoint returns the OAuth error `unauthorized_client` with this page as `error_uri`. The Admin API refuses a client with the grant `authorization_code` without `first_party`.

## Causes

- On a previous release: the client does not have the flag `first_party`.
- On a previous release: the admin request sets `first_party` to `false` for a client with the grant `authorization_code`.

## What to do

- Upgrade OathID to a release with the consent step.
- On a previous release: for an app of the enterprise, use the Admin API to set `first_party` to `true`.
- On a previous release: for a machine client, use only the grant `client_credentials`.
