# Changelog

This file gives all notable changes of the OathID server.

The format obeys [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/). The
versions obey [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html). Each
`feat`, `fix` or `perf` commit, and each breaking change, adds an entry in the section
"Unreleased". The release workflow moves these entries to the new version.

## [Unreleased]

### Added

- The risk policy section `code_guessing` has two optional fields: `free_codes`
  (default 3) and `max_code_wait_seconds` (default 7200, 0 gives no wait). They set
  the wait between the codes of one identifier (see "Security").
- The metric `oathid_forwarded_header_ignored_total` (label `listener`) counts the
  requests with `X-Forwarded-For` from a loopback, private or link-local peer that is
  not in `OATHID_TRUSTED_PROXIES`. After such a request, `GET /health/ready` gives the
  optional list `warnings` with `x_forwarded_for_ignored`.
- The Flow API message `error.code_wait` (context `minutes`). The message
  `error.resend_limit` can have the context `minutes`.

### Changed

- The default risk policy has `code_guessing.max_failures` 10 (before: 5). The
  incorrect codes of an authenticator app and the incorrect recovery codes (cause
  codes `totp_guessing` and `recovery_code_guessing`) use the same number. The risk
  policy of a tenant that has a stored policy keeps its value.
- The rule `identifier_velocity` of the risk policy never blocks a submit that can
  sign in. From `block_threshold`, its action is `delay`, as from `delay_threshold`.
  A block of an identifier for all sources can stop the sign-ins of its owner. Only
  the request of the `settings` flow that sends a code to a new email address keeps
  the block, because it stops no sign-in.
- Each deployment behind a reverse proxy or a load balancer must set the new
  variable `OATHID_TRUSTED_PROXIES` to the addresses of its proxies. Without it,
  OathID ignores `X-Forwarded-For`, and all clients have the address of the proxy.
  Read `docs/how-to/trusted-proxies.md`. The development stack sets the subnet
  `172.30.58.0/24` and trusts only the two UI proxies.
- OathID does not send the problem `email_code_locked`. The code stays in the
  contract, because UIs of earlier releases know it. A lock of an identity
  that an earlier release set does not stop the email codes. The Admin API shows the
  lock until it ends, and `POST /admin/v1/tenants/{t}/identities/{i}/unlock` removes
  it.

### Security

- Anybody who knew an email address could lock the email codes of its owner for 15
  minutes with 5 incorrect codes. The risk engine does not lock an identifier:
  - An email code stops after 5 incorrect tries. Then the flow has the state
    `failed`, as before.
  - After 3 incorrect codes for an email address in `lock_seconds` (default 15
    minutes), each code submit for that address gets the action `delay`. The cause
    code is `code_guessing`. The delay starts at `delay_ms` and doubles for each more
    incorrect code, to a maximum of 10 seconds. The owner can continue to sign in.
  - After `max_failures` incorrect codes from one IP address in `lock_seconds`
    (default 10 in 15 minutes), the risk engine blocks that IP address for
    `lock_seconds`. After 3 x `max_failures` incorrect codes from one network (the /24
    of an IPv4 address, the /64 of an IPv6 address), it blocks that network. The
    block applies to each code submit and each resend of a code from that source:
    `429` `rate_limited` with `Retry-After`. The start of a flow, the identifier step,
    passkeys and the other methods stay possible. The decision has the cause code
    `code_guessing`, and its audit event has `details.blocked_until`. Other sources
    stay possible for the same email address.
- OathID reads `X-Forwarded-For` only from a TCP peer in the new list
  `OATHID_TRUSTED_PROXIES` (default: empty). Before, OathID read it from each peer
  on a loopback, private or link-local address. Thus a client on such an address
  could select its address, for example to escape a block of the risk engine. With
  a trusted peer, the client address is the rightmost address of the header that is
  not in the list. If the header comes from a loopback, private or link-local peer
  that is not in the list, OathID logs one warning.
- Each identifier (an email address, known or unknown) gets 3 codes in 24 hours
  without a wait. Before each more code, a wait applies after the previous code: 2,
  4, 8, 16, 32 and 64 minutes, then 120 minutes. This applies to these codes:
  - the code of a new flow, and each resend
  - a code as a second factor
  - the code of a change of the email address.

  During the wait, the request gets `400` with the message
  `error.code_wait` (or `error.resend_limit` for a resend) and OathID sends no email.
  Passkeys stay possible. Thus one identifier gets at most 19 codes in 24 hours. With
  5 tries for each code, a person can guess at most 95 times in 24 hours, from
  1,000,000 possible codes. When an identifier gets more than the free number of
  codes, the risk engine records the action `delay` with the new cause code
  `code_send_velocity`.

## [0.5.0] - 2026-12-14

### Added

- The `settings` flow changes the profile and the email address. The group `profile`
  has one input for each trait of the identity schema that is not an identifier. The
  identity schema validates the new traits. A change of the email address must have a
  recent sign-in. OathID sends a code to the new address, and it changes the address
  only after the correct code. The previous address then gets a notice email. Each
  change writes the event `oathid.identity.updated` and the audit event
  `identity.updated`.

### Fixed

- The authorization endpoint accepts POST with a form body, as OpenID Connect Core 1.0,
  section 3.1.2.1 requires. Before, a POST request got the status 405. The endpoint
  sends a 303 redirect to the same request with GET. Thus the browser sends the session
  cookie also after a POST from a different site. If the redirect URL is longer than
  8 KiB, the POST gets the problem `invalid_request`.

### Security

- If a client sends an authorization code a second time, OathID revokes the tokens of
  the code (RFC 6749, section 4.1.2). It revokes the session of the code with its
  refresh tokens. The access tokens of the code then stop at the userinfo endpoint and
  at `/v1/session`. The risk engine records a `block` decision with the cause code
  `authorization_code_reuse` in the audit event and in the event
  `oathid.risk.decision`. The request gets `invalid_grant`, as before. Only the client
  of the code, with the correct code verifier, can cause the revocation. A code after a
  failed check does not revoke the session.

## [0.4.0] - 2026-12-14

### Added

- Security keys as a second factor. The `settings` flow adds and removes security keys.
  The steps `second_factor` and `step_up` accept each passkey and security key of the
  identity, also from a phone with the hybrid transport.
- Recovery codes: 10 codes, and each code works one time. OathID makes them with the
  first second factor and on request, and shows them one time. The database keeps only
  hashes. A new set makes the previous set invalid. Incorrect codes count for each
  identity. The rule `code_guessing` of the risk policy gives the limit. Then the risk
  engine blocks the codes of that identity with the cause code `recovery_code_guessing`.
- The support task "reset MFA" (`POST /admin/v1/tenants/{tenant_id}/identities/{identity_id}/reset-mfa`)
  removes the authenticator apps, the security keys and the recovery codes of an
  identity. The passkeys stay.
- The Admin API tenant field `reauthentication_max_age_seconds` (60 to 86400, default
  900), and the flow definition of the `settings` flow, with the methods `passkey`,
  `security_key`, `totp` and `recovery_code`.

## [0.3.0] - 2026-12-14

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

### Changed

- A passkey sign-in without user verification gives the `amr` value `hwk` only. The
  value `user` occurs only after user verification.

### Security

- The `acr` value of a passkey sign-in comes from the user verification of that
  sign-in. Before, a passkey that did user verification one time always gave
  `urn:oathid:aal2`, also without user verification.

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

[Unreleased]: https://github.com/oathid/oathid/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/oathid/oathid/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/oathid/oathid/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/oathid/oathid/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/oathid/oathid/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/oathid/oathid/releases/tag/v0.1.0
