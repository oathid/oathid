# Changelog

This file gives all notable changes of the OathID server.

The format obeys [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/). The
versions obey [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html). Each
`feat`, `fix` or `perf` commit, and each breaking change, adds an entry in the section
"Unreleased". The release workflow moves these entries to the new version.

## [Unreleased]

### Added

- An authenticator app (TOTP, RFC 6238) as a second factor. The `settings` flow adds
  the app with a QR code and a confirmation code. OathID refuses a code that it
  accepted before. After 5 incorrect codes in 15 minutes, the risk engine blocks the
  codes of that identity with the cause code `totp_guessing`.
- The `second_factor` step in the `sign_in` and `registration` flows. If the identity
  has a second factor, OathID makes the session only after the second factor. The
  session then has the `amr` value `mfa` and the `acr` value `urn:oathid:aal2`.
- The `settings` flow, which starts only with the current session. It lists, adds and
  removes passkeys and the authenticator app. A change of a credential must have a
  recent sign-in. The tenant value `reauthentication_max_age_seconds` (default 900)
  gives the maximum age. If the last sign-in is older, the step `step_up` asks for a
  sign-in method first.
- Each session keeps the list of its sign-in methods (`methods`).
- With the flow type `logout`, the person confirms a sign-out. Only the end session
  endpoint starts it, in browser mode. `POST /v1/flows` refuses the type. The step
  `logout` has the buttons `action` = `logout` and `action` = `cancel`. After `logout`,
  the result is `signed_out`, and the response removes the session cookie.
  `redirect_to` is the `post_logout_redirect_uri` of the request with `state`, if the
  client registered the URI, else `null`. After `cancel`, the result is `redirect` with
  `redirect_to` = `null`, and the session stays. The events `oathid.flow.completed` and
  `oathid.flow.failed` can have the `flow_type` value `logout`. In the event schema, the
  values of `flow_type` are the flow types of the Flow API. The risk engine does not
  evaluate the submits of the `logout` flow. Thus a block of an address cannot stop a
  sign-out.

### Changed

- A passkey sign-in without user verification gives the `amr` value `hwk` only. The
  value `user` occurs only after user verification.
- The end session endpoint (`GET` and `POST /oauth2/end_session`) ends the session
  without a screen only for a request with a valid `id_token_hint`. For a request
  without `id_token_hint`, it starts a `logout` flow and sends the browser to
  `{ui_url}/logout?flow={id}`. The person confirms the sign-out there. A client that
  calls the endpoint without a hint gets this confirmation screen. To keep the
  sign-out without a screen, send `id_token_hint`. Without a hint, an unknown
  `client_id` and a `post_logout_redirect_uri` that the client did not register give
  no error. The flow then has no client or no redirect URI. Without a hint, `state`
  must have 1024 characters or fewer.
- With a valid `id_token_hint`, the end session endpoint ends the session of the hint
  (the `sid` claim). If the session cookie is a different session of the same identity,
  that session also ends. A session cookie of a different identity stays. A
  `post_logout_redirect_uri` that the client did not register no longer gives an error:
  the session ends, and the response is `{"signed_out": true}` without a redirect. The
  same applies if the client of the hint does not exist.

### Security

- The `acr` value of a passkey sign-in comes from the user verification of that
  sign-in. Before, a passkey that did user verification one time always gave
  `urn:oathid:aal2`, also without user verification.
- A different site cannot sign a person out (logout CSRF). Before this change, a
  request to the end session endpoint without `id_token_hint` ended the session of the
  browser immediately. With this change, the person must confirm the sign-out in the
  `logout` flow, which uses the CSRF token of the flow. An `id_token_hint` that is not
  an ID token of the tenant gets `400`, and the session stays. Examples are an ID token
  of a different tenant, a changed signature and an access token. A `client_id` that is
  not the audience of the hint also gets `400`.

## [0.2.0] - 2026-12-14

### Added

- The Flow API has the self-service session endpoints. `GET /v1/sessions` lists the
  active sessions of the current identity, with the device, the authentication methods,
  the times and a mark for the current session. `DELETE /v1/sessions/{session_id}`
  revokes one session of the current identity and all its refresh tokens.
- `GET /v1/session` gives `csrf_token` in browser mode. A browser sends it in the header
  `X-OathID-CSRF` with `DELETE /v1/session` and `DELETE /v1/sessions/{session_id}`.
  `DELETE /v1/sessions/{session_id}` refuses a request without it. `DELETE /v1/session`
  refuses an incorrect value, but accepts a request without the header.
- The Admin API endpoint `GET /admin/v1/audit-events` lists the audit events that have
  no tenant, for example the creation and the revocation of API keys. Only the role
  `owner` can use it. It has the same filters as the audit events of a tenant. The
  filter `tenant_id` selects the events of one tenant. For a deleted tenant, only the
  event `tenant.deleted` stays.
- A client can select ES256 for its ID tokens and access tokens with the field
  `id_token_signed_response_alg`. RS256 stays the default. Each tenant has an ES256 key
  (curve P-256) and an RS256 key. The JWKS endpoint, the key list of the Admin API and
  the key rotation include the keys of the two algorithms. At the start, OathID makes
  the ES256 keys of each tenant that does not have them. During a rolling upgrade from
  0.1.0, processes of 0.1.0 can sign tokens with RS256 only. Thus, do not start a key
  rotation and do not select ES256 for a client before the upgrade is completed.
- A theme can have the optional member `tokens_dark`, with the colors for the dark
  color scheme. The Admin API resource `themes` accepts it, and `GET /v1/theme`
  returns it. A theme without `tokens_dark` stays valid.

### Changed

- The Admin API refuses a theme whose color pairs do not have the contrast of WCAG 2.2
  level AA. The check applies to the light and the dark color scheme, also when a
  theme changes. The response is `400` with `validation_failed`. It has one field
  error `contrast_too_low` for each pair with too little contrast. The field error
  gives the scheme, the two tokens, the ratio and the necessary ratio.
- The 13 color tokens of the first-party UIs must have the form `#rgb` or `#rrggbb`.
  Other forms get the field error `color_format`.
- A theme of release 0.1 that does not pass these checks keeps its colors. Its next
  update must correct the colors.
- The Compose stack runs the two UI images of `oathid/sdk-node` in place of the service
  `proxy`. `account-ui` on port 8000 has the account app and the public API paths.
  `admin-ui` on port 8001 has the admin app and the Admin API.

### Fixed

- The lists of the Admin API use the primary key index on each database collation.
  Before this change, on a database with a linguistic default collation (for example
  `en_US.UTF-8`), the database sorted all rows of the tenant for each page. The
  migration `0003_id_collation` sets the collation "C" on the text ID columns. It
  builds each index of these columns again, and it locks each table until it
  commits. If it cannot get a lock in 5 seconds, it stops and changes nothing. Then
  apply it again. During the upgrade, a process of release 0.1.0 can return an error
  (SQLSTATE `0A000`) one time for each query on each database connection. To prevent
  these errors, stop the processes of release 0.1.0 before the migration.
- The audit events `api_key.created` and `api_key.revoked` of an API key with tenants
  are also in the audit events of each of these tenants. Thus the staff of a
  tenant can find the keys that can use the tenant. This applies to the events after
  the update to this version.

## [0.1.0] - 2026-12-13

### Added

- The Flow API: the `sign_in`, `registration` and `verification` flows, in browser mode
  and native mode, with passkeys (also with browser autofill) and email codes.
- An OAuth 2.1 and OpenID Connect provider:
  - Authorization code with PKCE, and client credentials
  - Refresh tokens with rotation and reuse detection
  - `private_key_jwt` with replay protection
  - JWT access tokens (RFC 9068), userinfo, revocation and logout
- The Admin API, with API keys and four roles. It manages tenants, clients,
  identities, sessions, schemas, flow definitions, themes, the risk policy, keys,
  webhooks and audit events.
- A risk engine with velocity signals, cause codes and the actions `allow`, `delay` and
  `block`. After code guesses, a lock of email codes for that identifier.
- Webhooks with Standard Webhooks signatures, synchronous hooks, and CloudEvents for
  identity, credential, session, flow and risk events.
- A locale for each flow, and email templates in English, French and German.
- Prometheus metrics, OpenTelemetry traces and JSON logs without personal data.
- A Compose stack with an observability profile, and the quickstart.
- Binaries for Linux and macOS, the image `ghcr.io/oathid/oathid` and SBOMs.

[Unreleased]: https://github.com/oathid/oathid/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/oathid/oathid/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/oathid/oathid/releases/tag/v0.1.0
