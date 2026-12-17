# Changelog

This file gives all notable changes of the OathID server.

The format obeys [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/). The
versions obey [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html). Each
`feat`, `fix` or `perf` commit, and each breaking change, adds a fragment in
`changelog.d/`. The release workflow moves the fragments to the new version.

## [Unreleased]

## [0.38.0] - 2026-12-17

### Changed

- `GET /health/ready` has the checks `database`, `migrations` and `keys`:
  - `migrations`: the database has the last migration of the release.
  - `keys`: each key driver that a tenant of the database selects started, and no
    start of such a driver runs for longer than 10 seconds.
  - At the start, the process starts these drivers, for a maximum of 10 seconds. A
    start that runs at the end of this time makes the process unavailable until the
    start ends.
  - Every 10 seconds, the process starts again each failed driver of a tenant whose
    last start ended 10 seconds or more before. It reads the drivers of the tenants
    again at most every 5 minutes. After a failed start of a driver that no tenant
    selects, it reads them at most one time in a minute. After a read that gives an
    error, it reads them again after one minute. A driver that no tenant selects does
    not count.
  - A panic in the start of a driver is a failed start.
  - An error of a key driver for the key of one tenant does not make the process
    unavailable.
- Each check has the value `ok`, `unavailable`, `pending` or `unknown`. A request
  waits for a maximum of 2 seconds for a check, and then gets the status 503.
- The first migration file has the new table `master_key_canary`. OathID refuses each
  database of an earlier release. Make a new database for this release.

### Security

- The readiness endpoint `GET /health/ready` has a constant cost:
  - Concurrent requests on the two listeners make one check. A result stays valid
    for 2 seconds.
  - A check makes one database query. The number of tenants does not change it.
  - The data of one tenant does not change the result.
  - A check has a time limit of 1.5 seconds. A check that does not end 100 ms after
    the limit gives the status 503 at that time. The metric
    `oathid_ready_check_timeouts_total` counts these checks.
- The first start on a new database stores a canary that the master key seals. At
  each start, OathID opens the canary with the master key. The process does not
  start in these cases:
  - The canary does not open.
  - The database has tenants or idempotent responses, but no canary.
- The metric `oathid_key_signer_errors_total` counts the errors of a key driver with
  the signing key of a tenant. The log has a maximum of one warning in a minute for
  each driver and tenant.

## [0.37.2] - 2026-12-16

### Fixed

- The Admin API error `taken` for a domain or an issuer gives the ID of the tenant
  that holds the host. Only a key with the role `owner` gets the ID. The quickstart
  tells how to add a second tenant on the dev stack with its own host, for example
  `acme.localhost`.

## [0.37.1] - 2026-12-16

### Fixed

- OathID refuses a domain in Unicode when the IDNA rules refuse its ASCII form. The
  Admin API gives a field error. Before, the request could cause an internal error.
- OathID accepts a valid host name in Unicode that has more than 253 bytes in UTF-8
  and 253 bytes or less in ASCII. This applies to the Admin API and to the host rules.
- OathID refuses a host of more than 1024 bytes before the IDNA conversion.
- OathID refuses a host with two dots at the end in all forms. The Admin API gives
  the same case mapping for a domain in Unicode as a browser.

## [0.37.0] - 2026-12-16

### Changed

- The outbox worker stops a delivery after 30 seconds and records a failed attempt. An
  email or SMS module must stop `Send` when its context ends.
- If the OathID process stops unexpectedly, the outbox entries that its worker claimed
  are due again after 65 seconds or less.
- If the delivery of a message starts before the deletion of the identity, the message
  can go out up to 30 seconds after the deletion.
- Without `OATHID_SMTP_URL` outside the dev role, the worker examines each email that it
  keeps in the outbox again after 10 minutes. After a change of the configuration, the
  worker sends these emails in 10 minutes or less.

### Security

- The outbox worker delivers the emails, the SMS messages and the webhooks outside its
  claim transaction. Thus the deletion of an identity does not wait for a delivery.

## [0.36.0] - 2026-12-16

### Changed

- Breaking change of the Admin API: only the role `owner` can change the `domain`
  and the `issuer` of a tenant. For a different role, such a change gives
  `validation_failed` with the code `not_permitted`. A domain cannot have the
  default port of the scheme of the issuer (`443` with `https`, `80` with `http`).
  A `Host` header with that port agrees with the domain without the port.
- Breaking change of the schema: the table `tenants` has the columns `domain_host`
  (unique) and `issuer_host` in `migrations/0001_init.sql`. A check of the schema
  makes sure that only a tenant with a domain has `domain_host`, and that the two
  columns are not empty. OathID stores each domain in the canonical form. The file `0001_init.sql` changed, thus OathID
  refuses a database of an earlier release. Make a new database for this release.
  The guide `docs/how-to/database-migrations.md` gives the steps.
- Breaking change of the cookie names: each tenant without a domain has the slug
  in the names of its cookies. Before, only a tenant with the `/t/{slug}` path had
  it. The sessions of a tenant without a domain and without that path stop at the
  upgrade.
- Each transaction of the store of OathID sets the isolation level `read committed`,
  also if the default of the server is a different level. The migrations and the
  single statements on the pool use the default of the server. The advisory locks of OathID
  operate correctly only at that level. A write of a tenant in a transaction with a
  different level gives an error.
- The audit event `tenant.updated` of a change of the domain or the issuer records
  `previous_domain`, `domain`, `previous_issuer` and `issuer`.

### Security

- OathID compares the hosts of tenants in a canonical form: lower case, the IDNA
  ASCII form, no dot at the end and no port. Each spelling of an IPv6 address has
  one form. A host that ends in a number must be an IPv4 address in the dotted
  decimal form. The domain and the issuer of a tenant cannot be on a host of a
  different tenant with a domain. Tenants without a domain can share a host. The
  store applies these rules to each write of a tenant: the Admin API, the flag
  `--seed-dev` and all other writers.
- A host of a tenant with a domain serves only that tenant, also on a different
  port. A host of a tenant with a domain is the host of its domain or of its
  issuer. Such a host does not serve the `/t/{slug}` path of a different tenant or
  the fallback tenant of `oathid dev`. A `Host` header that is not a host name
  serves no tenant.
- Each server instance keeps the tenant of a host for up to 10 seconds. After a
  change of a domain or an issuer, a different instance can serve the earlier
  tenant on that host for up to 10 seconds.

## [0.35.0] - 2026-12-16

### Changed

- The variable `OATHID_UPSTREAM_ALLOWED_NETWORKS` is renamed to
  `OATHID_OUTBOUND_ALLOWED_NETWORKS`. The previous name has no effect. Hooks and
  webhooks to loopback, private and other special addresses go out only with this
  variable.
- One outbound rule applies to each connection to a server that tenant staff or a
  module configures. OathID examines the address of each connection after the DNS
  lookup. The rule applies to these connections:
  - Hooks and webhooks
  - Identity provider calls: discovery, JWKS, token, userinfo and SAML metadata
  - The HTTP clients and connections of the modules, for example `sms.http`,
    `sms.twilio`, `sms.smpp` and `directory.ldap`
- By default, the rule refuses loopback, private, shared (`100.64.0.0/10`), unique
  local, link-local, multicast and other special addresses. The variable
  `OATHID_OUTBOUND_ALLOWED_NETWORKS` permits networks. A self-hosted install with
  hooks or webhooks on its private network must set this variable.
- These addresses stay blocked, also in a permitted network: the metadata
  addresses of the clouds (for example `169.254.169.254`, `fd00:ec2::254` and
  `100.100.100.200`), the link-local ranges, `0.0.0.0/8`, `::`, and `64:ff9b::/32`
  except `64:ff9b::/96`. OathID does not support local-use NAT64.
- By default, the rule also refuses an IPv6 address outside `2000::/3`. An IPv6
  address that contains an IPv4 address (NAT64, 6to4, Teredo) must contain a
  permitted IPv4 address.
- `sms.smpp`: the rule for a connection without TLS does not include a link-local
  SMSC. The outbound rule always refuses a link-local address.

## [0.34.1] - 2026-12-16

### Changed

- The public and admin listeners refuse a request if its request line and headers
  are larger than 68 KiB. This is the limit of 64 KiB and a buffer of 4 KiB in Go.
  The status is `431`. Before this change, the limit was approximately 1 MiB. A
  client with very large headers, for example many large cookies, gets `431`.
- The public and admin listeners close a keep-alive connection after 120 seconds
  without a request. Before this change, such a connection stayed open. A proxy with
  a longer keep-alive time can send a request on a connection that OathID closes.
  Set the keep-alive time of the proxy to less than 120 seconds.

### Security

- The tenant resolver of the public listener keeps only limited data in its cache:
  - A host or a `/t/{slug}` path segment that is not valid for a tenant gets no
    database query and no cache entry. The rules are the rules of the Admin API.
  - A host or a slug without a tenant stays in the cache for 10 seconds. The cache
    keeps a maximum of 1024 of these entries.
  - The resolver removes the expired entries.
  - Concurrent requests for the same host or slug make one database query.
- At the start, OathID writes a warning for each tenant with a domain that is not a
  valid host in lower case. The tenant resolver does not find such a tenant by its
  host.

## [0.34.0] - 2026-12-16

### Changed

- OathID records the SHA-256 checksum of each applied migration file in the table
  `schema_migrations`. At each start, and in `oathid migrate up`, it compares the
  checksums with the files of the release. OathID does not start in these cases: a
  file changed, an applied migration has no file, or an applied migration has no
  checksum. The error names each file.
- Each database from an earlier release has no checksums. Make a new database for
  this release. The guide `docs/how-to/database-migrations.md` gives the steps.

## [0.33.13] - 2026-12-16

### Changed

- `oathid build` with `GOTOOLCHAIN=local` needs Go 1.27.5 or a newer version, the
  version of the `go` line of the OathID release.

### Security

- OathID builds with Go 1.27.5, golang.org/x/net v0.64.0 and golang.org/x/crypto
  v0.60.0. These versions contain the corrections of the public Go advisories
  GO-2026-7037, GO-2026-7038, GO-2026-7039, GO-2026-7049, GO-2026-7051 and
  GO-2026-7052.

## [0.33.12] - 2026-12-16

### Security

- The revocation endpoint (`/oauth2/revoke`) revokes the grant of a refresh token:
  each refresh token of the same session for the client. Before this change, it
  revoked only the token of the request, and a newer refresh token of the same grant
  stayed valid. A refresh token that was used for a refresh can come back to the
  revocation endpoint. Then the response is the response of a refresh with that
  token: OathID revokes the session and records the cause code
  `refresh_token_reuse`. The status is `200`, as before. A used refresh token of a
  revoked session, for example after a sign-out, records nothing.
- A used code of a revoked session records no risk decision, for each cause of the
  revocation. This is the rule of a used refresh token. Before this change, a used
  code after a sign-out recorded the cause code `authorization_code_reuse`.
- A used refresh token without a session gives `invalid_grant`. It revokes nothing
  and records no risk decision. Before this change, it revoked the refresh tokens of
  the identity for the client and recorded the cause code `refresh_token_reuse`.
- An issue of a refresh token and a revocation of refresh tokens occur one after the
  other. Thus a revocation also revokes a refresh token that a refresh or an exchange
  of an authorization code issues at the same time. This applies to these
  revocations:
  - The revocation endpoint.
  - The revocation of sessions.
  - Each change of a client in the Admin API that revokes its refresh tokens.
- The revocation endpoint does not revoke a newer grant when it gets a revoked
  refresh token that was not used.
- A token request gets `invalid_client` and no token in these conditions:
  - The authentication method, the secret or the JWKS of the client changed after
    the authentication.
  - The client was deleted after the authentication, and a new client has the same
    ID.
- A change of a client in the Admin API waits only for the token requests of the
  client that started before it. This includes a rotation of the secret and a
  deletion.
- A change of the scopes of a client also removes the scopes from the used codes.
  An exchange of such a code can be in progress. The audit detail
  `codes_scope_reduced` counts these codes too.
- The authorization endpoint does not send a response to a redirect URI that the
  client lost during the request. It gives a problem `invalid_request`. A deleted
  client and a new client with the same ID also give this problem. A database error
  during the issue of a code gives a problem and no redirect.

## [0.33.11] - 2026-12-16

### Fixed

- A change of client scopes with
  `PATCH /admin/v1/tenants/{tenant_id}/clients/{client_id}` also applies to the
  active refresh tokens, the pending codes and the consents of the client. In the
  same transaction, these records lose each scope that the client loses. A consent
  without scopes is revoked.
- An addition of a scope also removes that scope from these records of the client.
  While the client does not have a scope, no grant can hold it correctly. Thus a
  scope that the client gets again does not come back through an earlier refresh
  token, code or consent. This also applies to records from before this release.
- For a client without the first-party flag, the next authorization request with
  such a scope shows the consent step. A consent step that is open during the change
  stores only the scopes that the client has at the time of the accept.
- The scopes of the client include `offline_access` only with the `refresh_token`
  grant. Thus a change of this grant has the same effects for `offline_access`.
- If the client has the `refresh_token` grant, a removal of `offline_access`
  revokes the refresh tokens of the client. The codes stay, and the pending codes
  lose `offline_access`. The audit event `client.updated` records the cause
  `refresh_token_grant_removed`.
- A refresh with a `scope` parameter ignores a scope that the client does not have.
- The audit event `client.updated` records `tokens_scope_reduced`,
  `codes_scope_reduced`, `consents_reduced` and `consents_revoked`. These are the
  counts of the changed refresh tokens and codes, of the consents that keep a scope,
  and of the revoked consents. Each count is in the event only if it is more than 0.

## [0.33.10] - 2026-12-16

### Fixed

- Each operation of a flow on a session must have a factor of the identity of that
  session. The session must also belong to the identity of the flow. Else the flow
  gives `flow_not_active` and makes no session and no change of a session. These are
  the operations:
  - A new session: the sign-in, the registration, the recovery and the sign-in
    through a connection
  - A higher level of a session: the `step_up` flow and the step-up of the
    `settings` flow
  - The authorization code of a native flow
- The level, the AMR values and the methods of the session come only from the factors
  of its identity. The rule of each flow, the methods that a step offers, the profile
  step and the `recovery_code` step also count only these factors. The methods in the
  events and in the audit records of a flow also come only from these factors.
- A factor of an earlier release has no identity. Thus a flow that started before the
  upgrade cannot make or raise a session or give an authorization code. Each submit
  of such a flow gives `flow_not_active`. The person must start a new flow.

## [0.33.9] - 2026-12-16

### Fixed

- A `PATCH` of a client can remove a redirect URI. In the same transaction, it
  also removes the codes of the client for that URI that the client did not
  exchange. The refresh tokens of the client stay. The audit event
  `client.updated` records `codes_removed`, the count of the removed codes, if the
  count is more than 0.
- The token endpoint refuses a code whose redirect URI the client does not have at
  the time of the exchange.
- A logout flow redirects to its post-logout redirect URI only if the client has
  the URI when the flow completes.

## [0.33.8] - 2026-12-16

### Fixed

- OathID writes the copy of an event `api_key.created` or `api_key.revoked` in a
  tenant without the IP address and the trace ID. The audit record of the install
  keeps these values. The copies from before this release keep the values in the
  database. The audit lists of a tenant do not show them. The audit lists show the
  same events as before.

## [0.33.7] - 2026-12-16

### Fixed

- The token endpoint and the userinfo endpoint apply the current scopes of the
  client. An administrator can remove a scope from a client. After the removal, an
  older code or refresh token gives no token for that scope. The userinfo endpoint
  gives no claim for that scope to an older access token. An access token keeps its
  `scope` claim until it expires.
- A refresh after the removal stores only the remaining scopes in the new refresh
  token. Thus the subsequent refreshes of that token do not get the scope again
  when the client gets it again.
- A refresh token is not valid when its client does not have the scope
  `offline_access`. Then the token endpoint gives `invalid_grant`. A code also gives
  `invalid_grant` when its client has none of its scopes.
- A refresh with a `scope` parameter gets only the requested scopes that the client
  has. If the client has none of them, the token endpoint gives `invalid_scope`.

## [0.33.6] - 2026-12-16

### Fixed

- Each step of a flow that adds, replaces or removes a credential requires that the
  flow authenticated the identity. One of these conditions must be true:
  - The person completed a factor of that identity in the flow.
  - The flow belongs to a session of the identity (the `settings` flow).
  - The flow made the identity (a registration or a sign-up through a connection).
- Without this, the step gives its error and writes no credential.
- Each factor of a flow records its identity. A factor of an earlier release has no
  identity. Thus a flow that started before the upgrade must authenticate again
  before it adds a credential.

## [0.33.5] - 2026-12-16

### Fixed

- In the audit log of a tenant, each event `api_key.created` and `api_key.revoked`
  has no `ip_address` and no `trace_id`. Before, the copies of the events of a key
  with a list of tenants showed these values. This rule also applies to the copies
  that the store has from before this release. The stored events do not change:
  `GET /admin/v1/audit-events` without `tenant_id` shows these values.

## [0.33.4] - 2026-12-16

### Fixed

- The audit log of a tenant shows the events `api_key.created` and
  `api_key.revoked` of each API key that can use the tenant. That is each key with
  `tenant_ids` = `["*"]` and each owner key, also a key that is older than the
  tenant. Before, these events were only in the audit log of the install. In the
  log of a tenant, the `details` of these events have only the member `role`, and
  the events have no `ip_address` and no `trace_id`.
  `GET /admin/v1/audit-events?tenant_id=...` gives the same events for a tenant that
  exists.

## [0.33.3] - 2026-12-16

### Changed

- A change of `token_endpoint_auth_method` to `none` makes a public client. This
  change revokes the refresh tokens of the client and removes its codes, in the same
  transaction.
- The audit event `client.updated` records each revoke of the tokens of a client.
  `revoke_causes` gives the causes, and `tokens_revoked` gives the count of the
  revoked refresh tokens. The causes are `public_client`, `first_party_removed` and
  `refresh_token_grant_removed`.
- Only the removal of the `refresh_token` grant revokes the tokens. A change of a
  client that did not have this grant keeps its codes.

### Fixed

- A client on `client_secret_basic` or `client_secret_post` can have no stored
  secret. For such a client, a `PATCH` that sends `token_endpoint_auth_method` with
  one of these methods makes a new secret, also with the current method. The
  response contains `client_secret` one time only, and the audit event records
  `secret`: `created`. A `PATCH` without `token_endpoint_auth_method` changes
  nothing about the secret. The secret rotation also gives such a client a secret.

## [0.33.2] - 2026-12-16

### Fixed

- A `PATCH` of a client that changes `token_endpoint_auth_method` from `none` or
  `private_key_jwt` to `client_secret_basic` or `client_secret_post` makes a client
  secret. The response contains `client_secret` one time only. Before this change,
  the client had no secret until a secret rotation.
- A change between `client_secret_basic` and `client_secret_post` keeps the secret.
  A change to `none` or `private_key_jwt` deletes the secret.
- The audit event `client.updated` records the change of the method (`method_from`
  and `method_to`) and the action on the secret (`secret`: `created` or `deleted`).
  It never contains the secret.

## [0.33.1] - 2026-12-16

### Changed

- An API key of the role `tenant_admin`, `support_agent` or `auditor` gets access to
  all tenants only with the value `tenant_ids` = `["*"]`. `"*"` must be the only
  item. A key without tenants gets no tenant: `GET /admin/v1/tenants` gives an empty
  list, and a request to a tenant gives `404 not_found`. `GET /admin/v1/api-keys`,
  `GET /admin/v1/me` and the audit events of the keys give `["*"]` for such a key.
- `POST /admin/v1/api-keys` refuses a key of these roles without tenants (`400`,
  code `required`). It also refuses `"*"` together with a tenant ID (code
  `not_permitted`). An owner key does not change. A client that makes keys of
  these roles without tenants must send `["*"]` or a list of tenants.
- Migration 0015 gives the value `["*"]` to each existing key of these roles with an
  empty list, also to a revoked key. Thus no key loses access. After the migration,
  the database refuses a key of these roles without tenants.
- After a rollback to an earlier release, the database refuses a new API key of
  the roles `tenant_admin`, `support_agent` or `auditor` with an empty
  `tenant_ids`. Thus that release cannot make such a key. Give a list of tenants,
  or install this release again.

## [0.33.0] - 2026-12-16

### Added

- Clients can use the authentication method `client_secret_post` (RFC 6749, section
  2.3.1). The client sends `client_id` and `client_secret` in the form body of the
  token request and of the revocation request. The Admin API accepts
  `client_secret_post` in `token_endpoint_auth_method`. A client with this method
  gets a secret one time in the create response, and the secret rotation works. The
  discovery document lists the method. As for each client, PKCE (S256) is necessary.

### Changed

- A client must use the authentication method of its registration. A different
  method gets `invalid_client`. A token request or a revocation request with more
  than one method gets `invalid_request` with status 400. An example is an HTTP
  Basic header and a `client_secret` in the form body. Before this change, that
  request got `invalid_client` with status 401. A `client_secret` in the URL gets
  `invalid_request`.

## [0.32.1] - 2026-12-16

### Changed

- Each release also writes its cosign signatures to Rekor, the public transparency log
  of Sigstore. Next to each `.sig` file, the release has a `.bundle` file with the proof
  of the log entry. The guide `docs/how-to/verify-signatures.md` tells how to examine a
  signature with the public key and with its log entry.
- An API key with the role `support_agent` reads only a summary of each tenant:
  `id`, `slug`, `name`, `issuer` and `ui_url` (schema `TenantSummary`). The summary
  has no `settings`, no `warnings`, no `domain` and no times. The read of one tenant by
  this role has no `ETag` header. The roles `owner`, `tenant_admin` and `auditor`
  read the full tenant as before.

## [0.32.0] - 2026-12-16

### Changed

- An API key with the role `support_agent` can list and read tenants
  (`GET /admin/v1/tenants` and `GET /admin/v1/tenants/{tenant_id}`). A key with
  assigned tenants gets only these tenants. For a different tenant, the response is
  `404 not_found`, as for the role `tenant_admin`. The role cannot make, change or
  delete a tenant.

## [0.31.1] - 2026-12-16

### Security

- An identity can have an unverified identifier from an import, from the Admin API,
  from the hook `migrate_credential` or of unknown source. A code or a sign-in link to
  such an identifier signs in alone only if the identity has no credential and no
  verified identifier. A link to an account at a provider is also a credential. Else
  the `sign_in` flow shows the step `second_factor` with the first factors of the
  identity, also the password. The code is not a factor. After the factors of the
  identity, the code proves the identifier.
- The email code of the steps `second_factor` and `step_up` goes only to a verified
  email address of the identity. The check of the last sign-in method in the
  `settings` flow (`error.last_method`) has the same rule. There, an email code or an
  SMS code is a sign-in method only with a verified identifier.
- The `verification` flow proves such an identifier only with an active session of the
  identity. The `registration` flow takes such an identifier from an active identity
  with a credential or a verified identifier: the new identity gets it. The sign-in
  link of such a registration works only in the browser of the flow.
- The proof of an unverified identifier gives it the source `person`.

## [0.31.0] - 2026-12-16

### Added

- A person can link an account at a provider to an identity. OathID never links an
  account automatically. After `error.connection_account_exists`, the `sign_in` flow
  keeps the account. The person signs in with a method of the identity, and with the
  second factor if the identity has one. Then the new step `link_connection` shows
  the link.
- The `settings` flow has the group `connection`. It shows the linked accounts with a
  remove button. In browser mode, it has a `redirect` node `link_connection` for each
  enabled connection that the identity does not have. A recent sign-in is necessary
  for a link. One account at a provider links to one identity only. The removal of
  the last sign-in method gets `error.last_method`.

## [0.30.0] - 2026-12-16

### Added

- Three SMS connectors for the slot `sms.provider`:
  - `sms.http` sends each SMS to the HTTP API of an SMS gateway, from a request
    template.
  - `sms.smpp` sends each SMS to the SMS center of a network operator with SMPP 3.4,
    also in an air gap.
  - `sms.twilio` sends each SMS through the Messaging API of Twilio.
- The password or the token of an SMS connector is a tenant secret. Each connector
  connects only to the host of its configuration. It refuses loopback, link-local and
  private addresses, unless `OATHID_UPSTREAM_ALLOWED_NETWORKS` lets OathID use the
  network. The HTTP connectors use `https` only (`http` also in the `dev` role).
- `sms.smpp` uses TLS by default. With `"tls": false`, it sends only to an SMS center
  at a private, loopback, link-local or unique local address. The read of the tenant
  then gives the warning `sms_smpp_plaintext`, and the server writes a warning to its
  log when it starts.

## [0.29.0] - 2026-12-16

### Added

- Enterprise providers through OpenID Connect: a connection of the type `oidc` signs
  in the people of an organization through its provider. OathID reads the discovery
  document of the issuer. The connection member `mapping` gives the claim for each
  trait, and the identity schema validates the traits.
- Email domains: the connection members `button` and `domains`. In the identifier
  step, an email address with a domain of an enabled connection goes to the new step
  `connection`, for each method. A connection with `button` = `false` has no button
  in the identifier step. One domain belongs to one connection of the tenant only.
- Native apps can use the connections: a native flow with `return_to` (a redirect URI
  of the client) has the `redirect` nodes. The app opens the start URL in the system
  browser. OathID sends the browser back to `return_to` with a one-time code. The app
  sends the code and the PKCE verifier in the new step `connection_return`.
- The step `step_up` offers the OpenID Connect connections of the identity when a recent
  sign-in is necessary. The provider must sign in the person again (`max_age=0`).

## [0.28.0] - 2026-12-16

### Added

- A tenant can connect to LDAP or Active Directory with the module `directory.ldap` in
  the new slot `directory`. The module uses only connections with TLS (LDAPS or
  StartTLS). Only the `dev` role accepts LDAP without TLS. The password of the service
  account is a tenant secret.
- `POST /tenants/{tenant_id}/identity-imports` with the JSON body
  `{"source": "directory"}` imports the accounts of the directory, without passwords.
- The `migrate_credential` hook accepts `"module": "directory"` in place of a URL.
  Then OathID does a check of the password with a bind to the directory, and makes the
  identity at the first sign-in.
- The core API version 1.4 adds the interface `directory.Directory/v1` for directory
  modules.

## [0.27.1] - 2026-12-16

### Fixed

- The flow type `settings` counts a password or an email code as a sign-in method only with an address that can sign in with it. Thus a person cannot remove the last passkey when the password or the email code cannot sign in.
- The flow type `settings` counts a passkey as a sign-in method only if the sign_in flow has the passkey method. A person can remove a passkey or a password that cannot sign in.
- The step_up step of the flow types `settings` and `step_up` sends the email code to the email address that the identity has at that time. Without such an address, the step offers no email code.

## [0.27.0] - 2026-12-16

### Added

- SAML 2.0 identity providers: a connection of the type `saml` signs in a person
  through the identity provider of an enterprise. OathID is the service provider. The
  connection reads the metadata of the identity provider from `saml.idp_metadata_url`
  or `saml.idp_metadata_xml`. `GET /v1/connections/{connection_id}/saml/metadata`
  gives the metadata of OathID for the connection. Each connection has its own key
  pair: OathID signs each AuthnRequest, and the identity provider can encrypt the
  assertion. The map `mapping` gives the traits from the attributes. A missing
  necessary trait gives the step `profile`.
- OathID accepts a SAML response only for the AuthnRequest of the flow: it refuses an
  IdP-initiated response and an incorrect `InResponseTo`. It also refuses an assertion
  without its own signature, a SHA-1 signature and an expired assertion. It refuses
  a replayed assertion and an assertion for a different audience or recipient. The
  email address of a SAML connection is an unverified identifier, except with
  `trust_email_verified`.

## [0.26.0] - 2026-12-16

### Added

- Core API 1.3 for modules: a member of a configuration schema with
  `"x-oathid-host": true` gives an endpoint of a module for a tenant. An example is
  the URL of a gateway. The methods `TenantHTTPClient` and `Dial` of `module.Context`
  connect only to the declared hosts of the module and to these endpoints of the
  tenant.
- These connections use the rules of the connections to upstream providers:
  - `https` only (`http` also in the `dev` role).
  - No loopback, link-local or private address, unless
    `OATHID_UPSTREAM_ALLOWED_NETWORKS` lets OathID use the network.
- Outside the `dev` role, the Admin API refuses an `http` URL in a member with
  `"x-oathid-host": true`.

## [0.25.0] - 2026-12-16

### Added

- Social sign-in: a person can sign in through a different identity provider. The
  Admin API resource `/tenants/{tenant_id}/connections` lists, makes, reads, updates
  and deletes the connections of a tenant. A connection uses the generic OpenID
  Connect connector or the generic OAuth 2.0 connector, or a preset for Google, Apple,
  Microsoft, Facebook or GitHub. A read never gives the client secret or the private
  key: OathID keeps them encrypted with the master key. A connection with accounts
  keeps its issuer and the hosts of its token endpoint and its userinfo endpoint.
- The identifier step of the `sign_in` and `registration` flows has a `redirect` node
  for each enabled connection, in browser mode. The first sign-in through a
  connection makes an identity with a credential of the type `connection`. The next
  sign-in with the same account at the provider uses the same identity. If the
  provider does not give a trait that the identity schema makes necessary, the flow
  goes to the step `profile`. OathID makes the identity after that step. The session
  gets the `amr` values of the provider that RFC 8176 registers, except `mfa`, and
  the `acr` value `urn:oathid:aal1`.
- The connection member `trust_email_verified` tells if OathID trusts the email
  claim of the provider. The default is `true` for the presets `google` and `apple`,
  else `false`. The new identity gets a verified email identifier only if the
  connection trusts the claim and the provider marks the address as verified. Else
  the address is an unverified identifier with the source `connection`. Such an
  identifier gives no sign-in with a code or a password. A person who proves the
  address with a code takes it.
- OathID calls the servers of a connection with `https` only, and refuses loopback,
  link-local and private addresses. The variable `OATHID_UPSTREAM_ALLOWED_NETWORKS`
  gives the private networks that OathID can call. In the dev role only, a connection
  can also use `http`, for example for a local test stack with a second tenant as
  the provider.

## [0.24.1] - 2026-12-16

### Fixed

- The email codes and the notices of an identity go only to an address that the
  person proved. An address from an operator or from an import also gets them. For
  an identity without such an email address, the steps `second_factor` and `step_up`
  do not show the method `email_code`.
- An unverified phone number from a hook, a connection or the step `profile` is not a
  sign-in method in the flow `settings`. Thus the flow does not remove the last
  passkey or password of an identity that has no other sign-in method.

## [0.24.0] - 2026-12-16

### Added

- The preview of a sign-in link (`POST /v1/links` without `confirm`) also gives `client_id` and `return_to` of the flow. Thus the link page can start a new sign-in after a reload.

## [0.23.0] - 2026-12-16

### Added

- The `sign_in` and `registration` flows have the new step `profile`. After a sign-in
  or a registration, the step shows an input for each necessary trait of the identity
  schema that the identity does not have. The keyword `required` of the schema marks
  the necessary traits. The identity schema validates the values. After a sign-in,
  the step comes before the session.
- The flow definitions of `sign_in` and `registration` have the new member
  `profile_step`. With `missing_traits` (the default), the step occurs after each
  sign-in and each registration. With `registration`, the step occurs after a
  registration only.
- A registration that does not give a necessary trait gets the step before OathID
  makes the identity. In earlier releases, OathID refused such a registration.
- An identifier from the step stays unverified and gives no sign-in, as an identifier
  from a hook. A registration that proves the address removes it from the identity.

### Changed

- The Admin API refuses a `sign_in` or `registration` flow definition if its identity
  schema has a necessary trait of the type `object` or `array`. The response is `400`
  with the problem `validation_failed` and the pointer `/schema_id`.
- In a registration with a password, the `before_registration` hook runs after the
  code, before the step `password_create`. The hook gets one call for each
  registration. The profile step does not show a necessary trait that the hook gives.

## [0.22.0] - 2026-12-15

### Added

- The new hook `migrate_credential` moves the accounts of an earlier store into
  OathID. Add the hook to `settings.hooks.migrate_credential` of the tenant. When a
  person signs in with a password and OathID does not have the identifier, the hook
  gets the identifier and the password. The identifier can be an email address or a
  phone number. If the earlier store accepts the password, OathID makes the identity
  with an Argon2id hash of the password, and the sign-in continues. The
  `after_registration` hook then gets the new identity. If the earlier store does not
  accept the password, OathID gives the same result as for an incorrect password. If
  the hook does not send a response, its failure policy applies. The hook URL must
  use `https`.
- The identifier of the sign-in gets the source `import`. It gets the state
  `verified` only if the hook response gives it that state. Each other identifier of
  the new identity gets the source `hook` and stays unverified. Such an identifier
  gives no sign-in until a person proves the address with a code.
- The read of a tenant gives the warning `migrate_credential_timing` when the tenant
  has the hook `migrate_credential` and the sign-in form `uniform`.

## [0.21.0] - 2026-12-15

### Added

- Sign-in links (the method `magic_link`). A tenant adds the method to the `sign_in` or
  `registration` flow definition. The email has a sign-in link and a code. The person
  can use one of them, one time. The device that continues the sign-in from the link
  gets the session. Mail security gateways can open the link: only the button of the
  link page of the UI (`POST /v1/links`) uses the token. An expired or used link gives
  `410 flow_expired` with `client_id` and `return_to` of the flow. In native mode, the
  email has the code only.

## [0.20.0] - 2026-12-15

### Added

- OathID refuses a new password that is in a list of breached passwords. OathID ships
  no list: the command `oathid intel build` makes a signed bundle from the SHA-1 file
  of Pwned Passwords, and `oathid intel keygen` makes the signing keys. The server
  loads the bundles of `OATHID_INTEL_DIR` and examines their signatures with the keys
  of `OATHID_INTEL_PUBLIC_KEYS`. An air-gapped site carries the bundle file.
- The read of one tenant in the Admin API gives the member `warnings`. The code
  `breached_passwords_missing` tells that a flow of the tenant has passwords and no
  list of breached passwords is loaded.

## [0.19.0] - 2026-12-15

### Security

- Each module declares the data that it can access, and the core enforces each
  declaration. A module reads a tenant secret only through `module.Context.Secret`, and
  only a secret that its configuration names in a member with `"x-oathid-secret": true`.
  The HTTP client of `module.Context.HTTPClient` refuses each host that the module did
  not declare in `module.Info.Hosts`. A module reads personal data only through
  `module.Context.PII`, and only the fields of `module.Info.PII`. Each other access gets
  `module.ErrNotPermitted`. Core API 1.2 adds these declarations and methods. A module is
  Go code in the process of OathID, thus the core cannot stop a module that does not use
  these methods. When you review a module, make sure that it uses only these methods.
- Each read of a tenant secret by a module writes the audit event `module.secret_read`.
  Each read of a PII field writes `module.pii_read`. The events have the module ID and
  the name of the secret or of the field. The audit events and the logs never contain
  the value.
- The Admin API keeps the secrets of a tenant for its modules.
  `GET /admin/v1/tenants/{tenant_id}/secrets` lists the names and the times.
  `PUT /admin/v1/tenants/{tenant_id}/secrets/{name}` makes or replaces a secret, and
  `DELETE` removes it. OathID encrypts each value with the master key, and no response
  gives a value. The Admin API refuses to delete a secret that a module configuration
  names (`409 conflict`). The audit events `secret.created`, `secret.updated` and
  `secret.deleted` record the changes. Read `docs/how-to/tenant-secrets.md`.
- `GET /admin/v1/modules` lists the modules of the binary with their slot, display name,
  interface and configuration schema. `permitted` is `false` for a module that the
  deployment refuses, for example `sms.console` outside the dev role.
- Migration `0013_tenant_secrets` adds the table `tenant_secrets`.

## [0.18.0] - 2026-12-15

### Added

- A person can sign in, register and prove a phone number with a one-time code in an
  SMS. Add the method `sms_code` to the `sign_in`, `registration` or `verification`
  flow. The tenant member `settings.sms_countries` gives the regions that can get an
  SMS. It is empty by default. A phone number of a different region gets
  `error.phone_country`.
- A phone number is an identifier in the E.164 format. An identity schema marks a phone
  trait with `"x-oathid": {"identifier": "phone"}`. The flows, the Admin API and the
  identity import use the same check of a phone number. The Admin API refuses
  `sms_code` in a flow definition if the tenant has no SMS region. It also refuses
  `sms_code` if the schema of the flow has no phone trait.
- The SMS has a template for each locale (`en`, `fr` and `de`), with English as the
  fallback. The `dev` role writes each SMS to the console.
- The guesses of SMS codes get the rules of the email codes, with the cause code
  `sms_code_guessing`. An SMS code gives the `amr` value `sms`.
- OathID removes the phone number, the text and the code of an SMS from the outbox
  after the delivery. If the delivery does not occur after the last try, OathID also
  removes them.

## [0.17.1] - 2026-12-15

### Security

- After a registration with an email code, only the email address that the person
  proved is a verified identifier of the new identity. Before this change, OathID
  gave the state "verified" to each identifier of the new identity. This included an
  identifier that a `before_registration` hook added to the traits, for example a
  second email address. Thus a person could get an address of a different person
  as a verified identifier. With this change:
  - An identifier that a hook adds stays unverified until a person proves it with
    a code.
  - An unverified identifier from a hook gives no sign-in with a code or a
    password, no recovery and no verification. For these flows, the address is
    unknown.
  - It does not stop a registration of the same address. A registration or an
    email change can prove the address with a code. Then OathID removes the
    identifier and its trait from the other identity. The audit event
    `identifier.removed` and the event `oathid.identity.updated` record this.
  - The erasure of an identity keeps the flows, the risk signals and the emails of
    an unverified address from a hook. The unlock of an identity keeps the
    counters of that address.
  - The migration `0009_identifier_origin` adds the column `source` to the table
    `identifiers`: the origin of each new identifier. The rows that exist get
    `NULL` (unknown), and OathID uses them as before. The migration
    `0011_identifier_verified_index` builds the unique index
    `identifiers_verified_key` without a lock for the writes.
  The identifiers of the identities that exist do not change. If a
  `before_registration` hook of a tenant sets an identifier trait, examine the
  identities of the earlier registrations. The `verified` field of the Admin API
  identity create does not change: it gives the state "verified" to each
  identifier from the traits.

## [0.17.0] - 2026-12-15

### Added

- `oathid build` makes a custom binary with more modules, as `xcaddy` does for Caddy.
  Give each module with `--with <package>@<version>`, or with `--with <package>=<folder>`
  for a module in a local folder. `--oathid` sets the OathID release, and `--output` sets the file.
  The Go toolchain must be on the computer. The command can operate without access to
  the internet, with `GOPROXY=off` and a local Go module cache. If a module must have a
  core API version that the OathID release does not have, the build stops. The message
  gives the module and the core API versions. The enterprise binary uses the same
  command. Read `docs/how-to/custom-binary.md`.
- `oathid version` also lists the modules of the binary, with their interfaces and
  their core API versions, and shows the warnings of the modules. The first line of the
  output does not change. A binary from
  `go install github.com/oathid/oathid/cmd/oathid@<version>` shows its release, not
  `dev`.
- The new public package `github.com/oathid/oathid/oathidcmd` has the command line of
  the server. A custom binary imports it.
- The Admin API imports identities with their password hashes from an NDJSON file
  (`/admin/v1/tenants/{tenant_id}/identity-imports`). A worker runs the job. The job
  gives the number of lines with each result (`passed`, `failed` and `skipped`), and the
  line number of each error. A second run of the same file makes no duplicate identities.
- The password sign-in accepts imported Argon2id, PBKDF2-SHA256, scrypt and bcrypt
  (`$2a$`, `$2b$`, `$2y$`) hashes. After a correct password, OathID replaces the
  imported hash with an Argon2id hash.
- The tenant value `sign_in_form` selects the sign-in form: `combined` (the default) or
  `uniform`. With `uniform`, the responses for a known and an unknown identifier have
  the same status, body and time. The `sign_in` flow does not register: an unknown
  identifier gets the same `code` or `password` step, and OathID refuses each code and
  each password. The `registration` flow sends the new email `account_exists` to a
  known address in place of a code, and shows the same `code` step. The rate limits
  and the risk engine apply as with `combined`.

## [0.16.1] - 2026-12-14

### Fixed

- The step `step_up` of the `settings` and `step_up` flows offers the password if the
  request must have only a recent sign-in. Thus a customer who has only a password can
  change the account after the maximum age. A request for `urn:oathid:aal2` does not
  offer the password. If the customer has a second factor, the password alone does not
  confirm a change in the `settings` flow.

### Security

- A password reset in the `recovery` flow revokes all other sessions of the customer
  and their refresh tokens. A change or a removal of the password in the `settings`
  flow does the same. The current session stays. Each revoked session gets the audit
  event and the webhook event of a sign-out. The new audit event
  `identity.password_changed` records the change.
- A password and an email code together give the `acr` value `urn:oathid:aal1`, and
  the `amr` values have no `mfa`. NIST SP 800-63B-4 does not accept email as an
  out-of-band authenticator. A password with an authenticator app or a security key
  gives `urn:oathid:aal2`.

## [0.16.0] - 2026-12-14

### Added

- The interface catalog has the connector interfaces `email.Sender/v1`,
  `sms.Sender/v1` and `social.Provider/v1`, with the core API version 1.1. The slot
  `email.sender` selects the email sender of a tenant, and the slot `sms.provider`
  selects its SMS gateway. Thus one server can send the messages of each tenant
  through a different connector.
- The built-in email module `email.smtp` contains the SMTP sender. Its behavior does
  not change: it sends through `OATHID_SMTP_URL`, and in the dev role without SMTP it
  writes each email to the standard output. The new module `sms.console` writes each
  SMS to the standard output, only in the dev role.
- The member `settings.module_config` of a tenant gives the configuration of the
  module of a slot. Each module gives a JSON Schema for its configuration, and the
  Admin API refuses a configuration that does not agree with it.
- An error of the SMTP server in the log of the worker contains only the status code,
  not the text of the reply. Thus the log does not contain the address of the
  recipient.

## [0.15.0] - 2026-12-14

### Added

- A tenant can let customers sign in with a password. Passwords are off by default: add
  the method `password` to the `sign_in` or `registration` flow definition. The new
  steps are `password` and `password_create`. A new customer sets a password after the
  code to the new email address. The `recovery` flow shows the step `password_create`
  (the password reset). The `settings` flow sets, changes and removes the password.
- OathID keeps each password as an Argon2id hash in the PHC string format. It
  normalizes each password with Unicode NFKC. The tenant value `password_min_length`
  (8 to 64, default 15) gives the minimum length. The maximum length is 128
  characters. OathID refuses a password that contains the email address of the
  customer.
- The risk engine adds the cause codes `password_guessing` and `password_spraying`.
  Incorrect passwords for one identifier add a delay. Incorrect passwords from one
  source block the password submits of that source with `429 rate_limited`.

## [0.14.0] - 2026-12-14

### Added

- Each hook of each tenant has a circuit breaker. After 5 failures in a row, the
  breaker opens. For 30 seconds, OathID then applies the failure policy of the hook
  (`fail_closed` or `fail_open`) immediately, without a call. Then one trial call goes
  to the hook, and a success closes the breaker. Thus a hook that is slow or does not
  operate does not make each flow and each token request slow. The metric
  `oathid_hook_breaker_state` gives the state of each breaker, by hook and tenant ID.

### Changed

- OathID validates the response body of the hooks `before_registration` and
  `before_token` against the JSON Schema in `api/openapi/hooks.yaml`. A response
  that does not agree with the schema is a failure of the hook, and the failure
  policy of the hook applies. For example, a response without `action` or with an
  unknown `action` is a failure. Before this change, OathID used such a response as
  `allow`.
- A response with status 200 and `action` set to `deny` always stops the operation,
  also if a different member does not agree with the schema. Then OathID uses the default
  message and writes a warning to the log. Such a response is not a failure, and it
  does not change the state of the circuit breaker of the hook.
- In a hook response, `null` in the optional members `traits`, `message`,
  `access_token_claims` and `id_token_claims` is the same as no member.

### Security

- OathID reads the result of a hook only with the exact member names of its JSON
  Schema in `api/openapi/hooks.yaml`. OathID ignores a member with a different
  letter case, for example `ACTION` or `Message`.

## [0.13.1] - 2026-12-14

### Fixed

- The account deletion, the data export and the cleanup of the expired rows use new
  indexes. Thus they stay fast on a tenant with many identities. Migration 0008 builds
  these indexes with `CREATE INDEX CONCURRENTLY`. The build does not lock the tables
  for writes: the queries and the writes continue during the build. On a large table,
  the build can take a long time. If the build stops, the next run of the migrations
  builds the index again.
- A process of the previous release can start during the build of migration 0008.
  Then PostgreSQL can stop the build or that process with a deadlock error (SQLSTATE
  40P01). In this case, apply the migrations again.

## [0.13.0] - 2026-12-14

### Added

- The interface catalog gives the extension points of OathID as Go interfaces with a
  version: `keys.Driver/v1`, `intelligence.Source/v1`, `audit.Sink/v1` and
  `replication.Replicator/v1`. A module registers itself in the package
  `github.com/oathid/oathid/module` at compile time. If a newer core API version is
  necessary for a module, the Go compiler stops the build.
- The member `settings.modules` of a tenant selects a module for a slot by its module
  ID, for example `{"keys.driver": "keys.local"}`. The built-in key driver `keys.local`
  keeps the signing keys as before. The Admin API refuses an unknown module, and a
  change of the key driver of a tenant.

## [0.12.0] - 2026-12-14

### Added

- The Admin API endpoint `GET /admin/v1/me` gives the API key of the request: its ID,
  name, role and tenants. All roles can use it. An admin UI can use the role to hide
  the operations that the role cannot do. The response has no secret.
- Each operation in the OpenAPI document of the Admin API has the extension
  `x-oathid-roles`: the list of the roles that can use the operation.

### Changed

- The queries of the lists use the collation "C" of the text ID columns, and do not
  set a collation of their own. The migration `0003_id_collation` of release 0.2.0
  sets this collation. The order of the lists and the query plans do not change.
  `oathid serve` applies the pending migrations before it starts. Thus an update
  from a release before 0.2.0 also gives the lists in byte order. No operator action
  is necessary.

## [0.11.1] - 2026-12-14

### Fixed

- The Flow API contract gives the real rule of the `settings` and `step_up` flows. Each
  read, submit and cancel of these flows must also send the session of the flow. In
  native mode, this is the bearer access token, together with the flow token. A flow
  token alone never changes an account. `flow.yaml` gives the rule and the `401`
  response. The contract test vectors send the bearer token for these flows.

## [0.11.0] - 2026-12-14

### Added

- Native apps can use the passkeys of a tenant. A first-party client has the new
  fields `ios_app_ids` and `android_apps` in the Admin API. The server serves
  `/.well-known/apple-app-site-association` and `/.well-known/assetlinks.json` with
  the apps of the first-party clients of the tenant. The WebAuthn check accepts the
  origin `android:apk-key-hash:` of each Android app, together with the web origins.
  The guide `docs/how-to/native-app-passkeys.md` gives the steps.

## [0.10.0] - 2026-12-14

### Added

- `api/vectors/` contains the contract test vectors of the Flow API. All SDKs run them in
  their unit tests. The vectors give a flow object for each step of each flow type, each
  problem code and the requests of native mode. They also give PKCE, base64url and
  WebAuthn values, and the step-up challenge of RFC 9470. `go run ./scripts/vectors`
  makes them from `api/openapi/flow.yaml` and the step builders of the server. CI stops
  if they are not current.

## [0.9.2] - 2026-12-14

### Fixed

- The button `action` = `back` of the step `recovery_code` has its own message key
  `button.use_other_method` ("Use a different method"). Before this change, it used the
  key `button.back`, which UIs also use for a history "Back" button. A UI that translates
  `button.back` adds a text for the new key.

## [0.9.1] - 2026-12-14

### Fixed

- The cleanup of the worker deletes in batches of 1,000 rows. It waits 50 milliseconds
  between two batches of one table, and each batch has a time limit of 30 seconds.
  Thus one long statement does not hold locks or write much WAL on a large database.
  One run deletes at most 1,000 batches for each table. Thus the first cleanup after
  the upgrade deletes the expired rows of all earlier runs in batches, over one or
  more runs. An error of one table does not stop the cleanup of the other tables. The
  cleanup stops when the process stops. The repair of the signing keys runs before the
  deletes.

## [0.9.0] - 2026-12-14

### Added

- With the flow type `logout`, the person confirms a sign-out. Only the end session
  endpoint starts it, in browser mode. `POST /v1/flows` refuses the type. The step
  `logout` has the buttons `action` = `logout` and `action` = `cancel`. After `logout`,
  the result is `signed_out`, and the response removes the session cookie. The cookie
  of a known device stays. `redirect_to` is the `post_logout_redirect_uri` of the
  request with `state`, if the client registered the URI, else `null`. After `cancel`,
  the result is `redirect` with `redirect_to` = `null`, and the session stays.
- The risk engine does not evaluate the submits of the `logout` flow. Thus a block of an
  address cannot stop a sign-out.
- The events `oathid.flow.completed` and `oathid.flow.failed` can have the `flow_type`
  value `logout`. In the event schema, the values of `flow_type` are the flow types of
  the Flow API.

### Changed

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

- A different site cannot sign a person out (logout CSRF). Before this change, a
  request to the end session endpoint without `id_token_hint` ended the session of the
  browser immediately. With this change, the person must confirm the sign-out in the
  `logout` flow, which uses the CSRF token of the flow. An `id_token_hint` that is not
  an ID token of the tenant gets `400`, and the session stays. Examples are an ID token
  of a different tenant, a changed signature and an access token. A `client_id` that is
  not the audience of the hint also gets `400`.

## [0.8.0] - 2026-12-14

### Added

- `GET /v1/devices` lists the known devices of the current identity, and
  `DELETE /v1/devices/{device_id}` revokes one of them (with the header
  `X-OathID-CSRF` in browser mode). The audit event of a revocation is
  `device.revoked`. An identity has at most 50 active devices: a new device revokes
  the device with the oldest last use.
- The data export of an identity has the list `devices`. The deletion of an identity
  removes its devices and the counters of its devices.
- The metric `oathid_device_cookie_checks_total` counts the device cookies that the
  flows examine, by `result` (`valid`, `invalid`, `revoked`, `expired`, `mismatch`).
- The flow type `recovery` gives a person access to the account again, in browser mode
  and in native mode. The person gets a code to a verified email address, or uses a
  recovery code. After an email code, a person with a second factor must also use the
  second factor or a recovery code. After the recovery, OathID sends a notice to the
  verified address, and the flow offers a new passkey.
- In the `recovery` flow, the rule of the email codes applies to incorrect recovery
  codes. The risk engine blocks the source and adds a delay for the identifier, with
  the cause code `recovery_code_guessing`. It never blocks the identifier.
- The Admin API accepts the flow definition of the type `recovery`. The default methods
  are `email_code` and `recovery_code`.

### Changed

- `DELETE /v1/session` with the session cookie (a browser sign-out) must send the
  header `X-OathID-CSRF` with the `csrf_token` of `GET /v1/session`. Without the header,
  the response is `403` with the problem `csrf_invalid`, and the session stays active.
  A request with a bearer token does not send the header. A custom UI must read
  `csrf_token` from `GET /v1/session` and send it with the sign-out. `@oathid/flow`
  0.8.0 and the account UI 0.8.0 do this.

### Fixed

- The periodic cleanup of the worker did not run: each run stopped with a database
  error. The cleanup removes these items again:
  - the expired flows, authorization requests, refresh tokens and client assertions
  - the risk signals after one day
  - the outbox entries after 7 days, when they are delivered or stopped
  - the stored idempotent responses after 24 hours.

### Security

- During an attack on an email address, its owner keeps email codes on a known device.
  After each sign-in in a browser, OathID sets the device cookie
  `__Host-oathid_device` (`oathid_device` with an `http` issuer) for 365 days. A
  browser with a valid device cookie of the identity of the address uses the counters
  of the device for these rules:
  - the wait between codes
  - the delay after incorrect codes
  - the `identifier_velocity` count.
- The block of a source after incorrect codes does not stop a known device. The codes
  and the incorrect codes of the device do not count for the shared budget of the
  address. They also do not count for the source. The limit of 5 tries for each code
  stays.
- A device has a budget of the same size as an address: at most 19 codes and 95
  guesses in 24 hours. Each new sign-in in the same browser gives the device a new
  secret, thus a stolen copy of the previous cookie stops. A forged, unknown,
  expired, revoked or foreign device cookie gets the shared budget. A code to a new
  address (the change of the email address) always uses the shared budget. The
  unlock of the Admin API also removes the counters of the devices of the identity.
- A different site cannot sign a person out through `DELETE /v1/session` with a
  cross-site request. The endpoint refuses a browser request without the CSRF token
  of the session.

## [0.7.0] - 2026-12-14

### Added

- The account deletion in the `settings` flow: the group `delete`, then the step
  `delete_account` with a confirmation. The deletion must have a recent sign-in. It
  removes the identity and its personal data, ends all its sessions, and writes the
  event `oathid.identity.deleted`. The audit events keep only the identity ID, without
  the IP addresses of the person. The result is `signed_out`, and the response
  removes the session cookie.
- The data export. `GET /v1/session/export` gives all data of the current identity as
  a JSON file. The file has the traits, the identifiers, the credentials without
  secrets, the sessions, the consents and the audit events. It must have a recent
  sign-in. Else the response is `403` with the problem `reauthentication_required`
  and the member `max_age`. Staff get the same document with
  `GET /admin/v1/tenants/{tenant_id}/identities/{identity_id}/export` (roles `owner`,
  `tenant_admin` and `support_agent`). Each export writes the audit event
  `identity.exported`.
- The risk policy section `code_guessing` has two optional fields: `free_codes`
  (default 3, from 0 to 1000000) and `max_code_wait_seconds` (default 7200, from 0
  to 86400, 0 gives no wait). They set the wait between the codes of one identifier.
- The Flow API message `error.code_wait` (context `minutes`). The message
  `error.resend_limit` can have the context `minutes`.
- The metric `oathid_forwarded_header_ignored_total` (label `listener`) counts the
  requests with `X-Forwarded-For` from a loopback, private or link-local peer that is
  not in `OATHID_TRUSTED_PROXIES`. After such a request, `GET /health/ready` gives the
  optional list `warnings` with `x_forwarded_for_ignored`.
- Step-up authentication (RFC 9470). The authorize endpoint accepts `acr_values`,
  `max_age` and `prompt=login`. The known `acr` values are `urn:oathid:aal1` and
  `urn:oathid:aal2`, and the discovery document gives them in `acr_values_supported`.
  OathID ignores unknown values. The first value in the list that the person can get
  applies. Without a session, the `sign_in` flow adds the step `second_factor` if the
  first factor does not give the requested level. If a session does not satisfy the
  request, the browser goes to a new `step_up` flow at `{ui_url}/step-up?flow={id}`.
  The person adds a method to the current session. Then the session and the new tokens
  get the new `auth_time`, `amr` and `acr` values.
- The flow type `step_up`. A first-party client starts it with `POST /v1/flows`, with
  the session cookie or the access token of the session, and the optional fields
  `acr_values` and `max_age`. The person must complete at least one new factor. The
  new factors must give the requested level, and the level of the session if the
  person can get it. The result is `session` in browser mode and `authorization_code`
  in native mode. The `sign_in` flow also accepts `acr_values`.
- If the person can get no requested level, the step shows only the message
  `error.acr_unavailable` and a cancel button. After the cancel, a client of the
  authorize endpoint gets the OAuth error `unmet_authentication_requirements`. A cancel
  when the person has a method gives `access_denied`. A browser `step_up` flow of an
  app goes back to its `return_to` value.
- The guide `docs/how-to/step-up.md` shows how an API tells the app with
  `insufficient_user_authentication` that the level is too low.

### Changed

- The default risk policy has `code_guessing.max_failures` 10 (before: 5). The
  incorrect codes of an authenticator app and the incorrect recovery codes (cause
  codes `totp_guessing` and `recovery_code_guessing`) use the same number. The risk
  policy of a tenant that has a stored policy keeps its value. With the value 5, the
  5th incorrect code from one IP address blocks the email codes of that address:
  set 10.
- The rule `identifier_velocity` of the risk policy never blocks a submit that can
  sign in. From `block_threshold`, its action is `delay`, as from `delay_threshold`.
  A block of an identifier for all sources can stop the sign-ins of its owner. Only
  the request of the `settings` flow that sends a code to a new email address keeps
  the block, because it stops no sign-in.
- OathID does not send the problem `email_code_locked`. The code stays in the
  contract, because UIs of earlier releases know it. A lock of an identity that an
  earlier release set does not stop the email codes. The Admin API shows the lock
  until it ends, and `POST /admin/v1/tenants/{t}/identities/{i}/unlock` removes it.
- The deletion of an identity removes more rows with its personal data. These are
  its refresh tokens, its authorization requests and its flows. These are also the
  risk signals and the outbox emails of its current and previous addresses. A
  previous address that is an identifier of a different identity stays. The audit
  events of the identity lose their IP addresses. Only the audit events of staff
  keep them. This applies also to
  `DELETE /admin/v1/tenants/{tenant_id}/identities/{identity_id}`. Before, the
  refresh tokens stayed in the database as revoked tokens.
- Each deployment behind a reverse proxy or a load balancer must set the new
  variable `OATHID_TRUSTED_PROXIES` to the addresses of its proxies. Without it,
  OathID ignores `X-Forwarded-For`, and all clients have the address of the proxy.
  Read `docs/how-to/trusted-proxies.md`. The development stack sets the subnet
  `172.30.58.0/24` and trusts only the two UI proxies.

### Fixed

- The cancel action of the step `second_factor` did not stop the flow: the flow stayed
  active in the database.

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
- Each identifier (an email address, known or unknown) gets 3 codes in 24 hours
  without a wait. Before each more code, a wait applies after the previous code: 2,
  4, 8, 16, 32 and 64 minutes, then 120 minutes:
  - The wait applies to the code of a new flow and to each resend. It also applies
    to a code as a second factor and to the code of a change of the email address.
  - During the wait, the request gets `400` with the message `error.code_wait` (or
    `error.resend_limit` for a resend), and OathID sends no email. Passkeys stay
    possible.
  - One identifier gets at most 19 codes in 24 hours. With 5 tries for each code, a
    person can guess at most 95 times in 24 hours, from 1,000,000 possible codes.
  - When an identifier gets more than the free number of codes, the risk engine
    records the action `delay` with the new cause code `code_send_velocity`.
- OathID reads `X-Forwarded-For` only from a TCP peer in the new list
  `OATHID_TRUSTED_PROXIES` (default: empty). Before, OathID read it from each peer
  on a loopback, private or link-local address. Thus a client on such an address
  could select its address, for example to escape a block of the risk engine or a
  rate limit. The risk engine, the rate limits and the audit events use the same
  client address. With a trusted peer, the client address is the rightmost address
  of the header that is not in the list. If the header comes from a loopback,
  private or link-local peer that is not in the list, OathID logs one warning.

## [0.6.0] - 2026-12-14

### Added

- The consent step for clients without the first-party flag. After the sign-in, the
  `sign_in` flow of the authorize endpoint shows the step `consent`. The step has one
  text node for each requested scope and the buttons `accept` and `deny`. If the person
  has a session but no consent for each requested scope, the authorize endpoint starts a
  `sign_in` flow at the step `consent`. After `accept`, the client gets the code. After
  `deny`, the client gets the OAuth error `access_denied`. `prompt=consent` shows the
  step also with a consent. `prompt=none` without a consent gives `consent_required`.
- Consent records. OathID keeps one consent for each person and client, with the
  purpose, the version of the policy text, the scopes and the times. A second consent
  for the same client adds the new scopes. The audit events are `consent.granted`,
  `consent.denied` and `consent.revoked`.
- The client field `consent_policy_version` (default `"1"`). After a change of the
  version, the next authorization request shows the consent step again.
- The group `consent` of the `settings` flow lists the consents of the person. The
  button `revoke_consent` revokes a consent, and the refresh tokens and the codes of
  that client for the person. A recent sign-in is not necessary for a revocation. The
  token endpoint and the userinfo endpoint then refuse the tokens of that consent.
- The Flow API, the OAuth endpoints (not discovery and JWKS) and the Admin API have
  rate limits that do not change at runtime. Each response of these endpoints, except
  a 3xx response, has the headers `RateLimit-Policy` and `RateLimit` of the IETF draft
  `draft-ietf-httpapi-ratelimit-headers-12`, for example `"flow";q=300;w=60` and
  `"flow";a=299;w=60`. A request over the quota gets `429` with `Retry-After`, `a=0`
  and the code `rate_limited`. The token, userinfo and revocation endpoints send an
  OAuth error. The other endpoints send a problem. The headers never give the
  thresholds of the risk engine.
- The default window of the rate limits is 60 seconds. For each tenant and client
  address, the default quota is 300 requests for the Flow API and 600 requests for the
  OAuth endpoints. For each API key, the default quota of the Admin API is 1200
  requests. The limits apply after the upgrade. The variables `OATHID_RATE_LIMIT_FLOW`,
  `OATHID_RATE_LIMIT_OAUTH`, `OATHID_RATE_LIMIT_ADMIN` and `OATHID_RATE_LIMIT_WINDOW`
  change them. A quota of 0 removes a limit. Each api process has its own counters.
  The guide `docs/how-to/rate-limits.md` gives the details.

### Changed

- A client without the first-party flag can use the grants `authorization_code` and
  `refresh_token`. The Admin API accepts such a client. The authorize endpoint no longer
  gives it the error `unauthorized_client` with `consent_not_supported`. It shows the
  consent step to the person. Native flows and the session endpoints with an access
  token stay available only to first-party clients.
- A change of a client without the first-party flag keeps its refresh tokens. A client
  that loses the first-party flag loses its refresh tokens.
- The userinfo endpoint refuses the access token of a deleted client.

### Fixed

- An image that you build with `deploy/oathid.Dockerfile` or with the Compose stack
  shows its version, commit and build date. Set them with the build arguments
  `VERSION`, `COMMIT` and `DATE`, or with `OATHID_VERSION`, `OATHID_COMMIT` and
  `OATHID_DATE` in Compose. `oathid version` shows them, and the OCI labels have the
  same values. Without these values, the version is `dev`, also in a binary that
  `go build` makes without `-ldflags`.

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

[Unreleased]: https://github.com/oathid/oathid/compare/v0.38.0...HEAD
[0.38.0]: https://github.com/oathid/oathid/compare/v0.37.2...v0.38.0
[0.37.2]: https://github.com/oathid/oathid/compare/v0.37.1...v0.37.2
[0.37.1]: https://github.com/oathid/oathid/compare/v0.37.0...v0.37.1
[0.37.0]: https://github.com/oathid/oathid/compare/v0.36.0...v0.37.0
[0.36.0]: https://github.com/oathid/oathid/compare/v0.35.0...v0.36.0
[0.35.0]: https://github.com/oathid/oathid/compare/v0.34.1...v0.35.0
[0.34.1]: https://github.com/oathid/oathid/compare/v0.34.0...v0.34.1
[0.34.0]: https://github.com/oathid/oathid/compare/v0.33.13...v0.34.0
[0.33.13]: https://github.com/oathid/oathid/compare/v0.33.12...v0.33.13
[0.33.12]: https://github.com/oathid/oathid/compare/v0.33.11...v0.33.12
[0.33.11]: https://github.com/oathid/oathid/compare/v0.33.10...v0.33.11
[0.33.10]: https://github.com/oathid/oathid/compare/v0.33.9...v0.33.10
[0.33.9]: https://github.com/oathid/oathid/compare/v0.33.8...v0.33.9
[0.33.8]: https://github.com/oathid/oathid/compare/v0.33.7...v0.33.8
[0.33.7]: https://github.com/oathid/oathid/compare/v0.33.6...v0.33.7
[0.33.6]: https://github.com/oathid/oathid/compare/v0.33.5...v0.33.6
[0.33.5]: https://github.com/oathid/oathid/compare/v0.33.4...v0.33.5
[0.33.4]: https://github.com/oathid/oathid/compare/v0.33.3...v0.33.4
[0.33.3]: https://github.com/oathid/oathid/compare/v0.33.2...v0.33.3
[0.33.2]: https://github.com/oathid/oathid/compare/v0.33.1...v0.33.2
[0.33.1]: https://github.com/oathid/oathid/compare/v0.33.0...v0.33.1
[0.33.0]: https://github.com/oathid/oathid/compare/v0.32.1...v0.33.0
[0.32.1]: https://github.com/oathid/oathid/compare/v0.32.0...v0.32.1
[0.32.0]: https://github.com/oathid/oathid/compare/v0.31.1...v0.32.0
[0.31.1]: https://github.com/oathid/oathid/compare/v0.31.0...v0.31.1
[0.31.0]: https://github.com/oathid/oathid/compare/v0.30.0...v0.31.0
[0.30.0]: https://github.com/oathid/oathid/compare/v0.29.0...v0.30.0
[0.29.0]: https://github.com/oathid/oathid/compare/v0.28.0...v0.29.0
[0.28.0]: https://github.com/oathid/oathid/compare/v0.27.1...v0.28.0
[0.27.1]: https://github.com/oathid/oathid/compare/v0.27.0...v0.27.1
[0.27.0]: https://github.com/oathid/oathid/compare/v0.26.0...v0.27.0
[0.26.0]: https://github.com/oathid/oathid/compare/v0.25.0...v0.26.0
[0.25.0]: https://github.com/oathid/oathid/compare/v0.24.1...v0.25.0
[0.24.1]: https://github.com/oathid/oathid/compare/v0.24.0...v0.24.1
[0.24.0]: https://github.com/oathid/oathid/compare/v0.23.0...v0.24.0
[0.23.0]: https://github.com/oathid/oathid/compare/v0.22.0...v0.23.0
[0.22.0]: https://github.com/oathid/oathid/compare/v0.21.0...v0.22.0
[0.21.0]: https://github.com/oathid/oathid/compare/v0.20.0...v0.21.0
[0.20.0]: https://github.com/oathid/oathid/compare/v0.19.0...v0.20.0
[0.19.0]: https://github.com/oathid/oathid/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/oathid/oathid/compare/v0.17.1...v0.18.0
[0.17.1]: https://github.com/oathid/oathid/compare/v0.17.0...v0.17.1
[0.17.0]: https://github.com/oathid/oathid/compare/v0.16.1...v0.17.0
[0.16.1]: https://github.com/oathid/oathid/compare/v0.16.0...v0.16.1
[0.16.0]: https://github.com/oathid/oathid/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/oathid/oathid/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/oathid/oathid/compare/v0.13.1...v0.14.0
[0.13.1]: https://github.com/oathid/oathid/compare/v0.13.0...v0.13.1
[0.13.0]: https://github.com/oathid/oathid/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/oathid/oathid/compare/v0.11.1...v0.12.0
[0.11.1]: https://github.com/oathid/oathid/compare/v0.11.0...v0.11.1
[0.11.0]: https://github.com/oathid/oathid/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/oathid/oathid/compare/v0.9.2...v0.10.0
[0.9.2]: https://github.com/oathid/oathid/compare/v0.9.1...v0.9.2
[0.9.1]: https://github.com/oathid/oathid/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/oathid/oathid/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/oathid/oathid/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/oathid/oathid/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/oathid/oathid/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/oathid/oathid/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/oathid/oathid/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/oathid/oathid/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/oathid/oathid/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/oathid/oathid/releases/tag/v0.1.0
