# Add social sign-in

A connection signs in a person through a different identity provider, for example
Google. OathID has a generic OpenID Connect connector, a generic OAuth 2.0 connector,
and presets for Google, Apple, Microsoft, Facebook and GitHub.

Each enabled connection gives a button in the `sign_in` and `registration` flows of
the tenant. The button is a `redirect` node with the label "Continue with {name}". A
native flow has the button only if it has `return_to`. For the native mode, the email
domains and the step-up, read
[Add an enterprise provider through OpenID Connect](enterprise-sign-in.md).

## Make a connection

1. At the provider, make an OAuth client (a "web application"). Keep the client ID
   and the client secret.
2. Make the connection with the Admin API:

   ```bash
   curl -X POST "$ADMIN/admin/v1/tenants/$TENANT/connections" \
     -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
     -d '{"type": "oidc", "preset": "google", "name": "Google", "enabled": true,
          "client_id": "<client ID>", "client_secret": "<client secret>"}'
   ```

3. Copy `callback_url` from the response. At the provider, add it as the redirect URI
   of the client. The value is `{issuer}/v1/connections/{connection_id}/callback`.

A read of a connection never gives the client secret or the private key. It gives
`client_secret_set` and, for the preset `apple`, `apple.private_key_set`. OathID keeps
the two values encrypted with the master key.

A connection with accounts keeps its provider. An update cannot change `issuer`, or
the scheme and the host of `token_endpoint` and `userinfo_endpoint`. The update gets
`400 validation_failed` with the field error code `not_permitted`. Cause: the subject
of an account is unique only at one provider. For a different provider, make a new
connection.

## Email trust

Some providers give an email address that the account holder did not prove, or
that the account holder can change. An example is a multi-tenant application of
Microsoft Entra ID. Thus the connection member `trust_email_verified` tells if
OathID trusts the email claim of the provider. The default is `true` for the presets
`google` and `apple`, and `false` for each other connection.

The email address of a new identity becomes a verified identifier only if these two
conditions are true:

- `trust_email_verified` is `true`.
- The provider marks the address as verified.

Else the address becomes an unverified identifier with the source `connection`. Such
an identifier:

- Does not give a sign-in with an email code or a password. Only the connection
  signs in to the identity.
- Does not stop a registration of the same address. When a person proves the
  address with a code, OathID removes the identifier from the identity of the
  connection, and writes the audit event `identifier.removed`. Cause: an attacker
  can make an account at a provider with the email address of a different person
  (account pre-hijacking).

Set `trust_email_verified` to `true` only for a provider that proves each email
address. The account holder must not be able to change the address without a new
proof.

## Presets

| Preset | `type` | Values that the preset gives | Values that you give |
|---|---|---|---|
| `google` | `oidc` | `issuer`, `scopes` | `client_id`, `client_secret` |
| `apple` | `oidc` | `issuer`, `scopes`, the form POST response | `client_id` (the Services ID), `apple.team_id`, `apple.key_id`, `apple.private_key` |
| `microsoft` | `oidc` | `issuer` for all Microsoft Entra ID tenants and personal accounts, `scopes` | `client_id`, `client_secret` |
| `facebook` | `oauth2` | The endpoints, `scopes` | `client_id`, `client_secret` |
| `github` | `oauth2` | The endpoints, `scopes` | `client_id`, `client_secret` |

- **Apple:** OathID makes the client secret JWT from the private key (the `.p8` file),
  the team ID and the key ID. Apple sends the response with a form POST to the
  callback URL.
- **Microsoft:** the claim `email` of Microsoft Entra ID can have an address that the
  account holder did not prove. OathID marks the address as verified only if the ID
  token has the optional claim `xms_edov` with the value `true`. Add this optional
  claim to the app registration. For one tenant of Microsoft Entra ID, set `issuer` to
  `https://login.microsoftonline.com/<tenant ID>/v2.0`.
- **GitHub:** OathID uses the primary email address of the account and its
  verification from the GitHub API.

A value of the request replaces the value of the preset, for example a different
version of the Graph API of Facebook in the endpoints.

## Generic connections

- `oidc`: give `issuer`. OathID reads the discovery document of the issuer. For a
  provider without a discovery document, also give `authorization_endpoint` and
  `token_endpoint`.
- `oauth2`: give `authorization_endpoint`, `token_endpoint` and `userinfo_endpoint`.
  The userinfo response must have the member `sub` or `id`.

`mapping` gives a trait of the identity for a claim of the provider. The default is
`{"email": "email", "name": "name"}`. The identity schema validates the traits.

## The sign-in

1. The UI opens the `url` of the `redirect` node in the same window. OathID sends the
   browser to the provider with `state`, a `nonce` (OpenID Connect) and a PKCE code
   challenge.
2. The provider sends the browser to the callback URL. OathID examines `state` and
   the flow cookie. It sends the code to the token endpoint, and examines the ID
   token.
3. OathID sends the browser to the UI: `{ui_url}/sign-in?flow={flow_id}` or
   `{ui_url}/registration?flow={flow_id}`.

The first sign-in through a connection makes an identity with a credential of the
type `connection`. The next sign-in with the same account at the provider uses the
same identity. A second factor of the identity follows as after each first factor.
The session gets the `amr` values of the provider that RFC 8176 registers, except
`mfa`, and the `acr` value `urn:oathid:aal1`.

If the provider does not give a trait that the identity schema makes necessary, the
flow goes to the step `profile`. OathID makes the identity after that step. An
upstream sign-in of an identity without a necessary trait also gets the step
`profile`, before the session.

If the step `identifier` gets a message after the return to the UI, show it:

| Key | Cause |
|---|---|
| `error.connection_account_exists` | A different identity has the email address. OathID does not link the accounts automatically. See "Link an account". |
| `error.connection_traits_missing` | The provider did not give a necessary trait, and the step `profile` cannot show it. An example is a trait of the type `object` in an earlier schema. |
| `error.connection_failed` | The provider gave an error, or a check of the callback was not correct. |

`error.connection_account_exists` occurs in these conditions:

- The address is a verified identifier of a different identity.
- The address is an unverified identifier of a different identity, and no hook, no
  connection and no step `profile` added it. An example is an identity from the
  Admin API.
- An unverified identifier from a hook, a connection or the step `profile` has the
  address, and the address of the new identity is not verified. In this release,
  two identities cannot have the same unverified address. A verified address of a
  new identity takes such an identifier, as a code does.

## Link an account

OathID never links an account at a provider to an identity automatically, also when
the provider gives a verified email address. Cause: the email claim of a provider can
be incorrect, or it can change. The person must sign in with a method of the identity
first. Then the person can link the account. There are two procedures.

### In the sign-in flow

1. The upstream sign-in gives `error.connection_account_exists`. The `sign_in` flow
   keeps the account at the provider until the flow ends. The step `identifier`
   also has the text node `connection_link_hint`: "Sign in with your other method.
   Then you can link {name}." The context value `name` is the name of the
   connection.
2. The person signs in with a method of the identity, for example an email code. If
   the identity has a second factor, the person must also use it.
3. The step `link_connection` shows the account (the context value `account`) and
   the buttons `action` = `link` and `action` = `skip`.
4. After `link`, the identity gets a credential of the type `connection`, and the
   sign-in continues. A next step, for example `consent`, gets the message
   `success.connection_linked`.

The flow keeps the account only for the identity of its email address. A sign-in to
a different identity does not get the step `link_connection`. The flow removes the
account at the end of the flow, and when a sign-in link moves the flow to a
different browser. The `registration` flow does not keep the account.

### In the settings flow

The `settings` flow has the group `connection`:

- The text node and the button `remove_credential` of each linked account.
- In browser mode, a `redirect` node `link_connection` for each enabled connection
  with `button` = `true` that the identity does not have. The label is "Link
  {name}". A native app links a connection on the account page in a browser.

The UI opens the `url` of the node in the same window. A recent sign-in is
necessary for the link, as for each change of a credential. If the last authentication of the session is
older than `reauthentication_max_age_seconds`, the flow goes to the step `step_up`.
After the step-up, the person selects the link again. After the callback, OathID sends
the browser to `{ui_url}/account?flow={flow_id}`. The step `settings` gets one of these
messages:

| Key | Cause |
|---|---|
| `success.connection_linked` | The identity has the account. |
| `error.connection_linked_other` | A different identity has the account. One account at a provider links to one identity only. |
| `error.connection_failed` | The provider gave an error, or a check of the callback was not correct. |

The button `remove_credential` removes the link. Then the account at the provider
does not sign in to the identity. The next sign-in with that account is an upstream
sign-in without a link: a new registration, or `error.connection_account_exists` if
the address belongs to an identity. The flow refuses the removal of the last sign-in
method with `error.last_method`.

An identity has one account at each connection. The step `link_connection` does not
occur if the identity has a different account at the connection.

OathID writes the audit event `credential.added` for a link, and
`credential.removed` for a removal. The details have `credential_type` =
`connection` and `connection_id`.

## Private networks

OathID calls the discovery document, the token endpoint and the userinfo endpoint of
a connection. It uses `https` only (and `http` in the dev role, see "A local test
stack"). The outbound rule applies to each call. OathID refuses a loopback,
link-local, private or other special address, also after a DNS lookup and after a
redirect. Cause: tenant staff must not make OathID call internal services.

For a provider in a private network, for example at an air-gapped site, set the
networks of the provider in `OATHID_OUTBOUND_ALLOWED_NETWORKS`. Read
[Permit outbound connections to private networks](outbound-networks.md).

## A local test stack

In the dev role only (the command `oathid dev`), a connection can use `http` URLs.
Thus a second tenant of OathID can be the OpenID Connect provider of a connection
of the dev tenant. An example is a Docker Compose stack for the tests of a UI. Also
in the dev role, the dialer refuses a loopback, link-local or private address that
is not in `OATHID_OUTBOUND_ALLOWED_NETWORKS`. Outside the dev role, OathID uses
`https` only.

The browser and OathID must get to the issuer of the upstream tenant at the same URL.
In this example, OathID listens on port 8080, and the stack publishes the same port.
Thus `http://127.0.0.1:8080` is OathID for the browser and in the container. The
upstream calls then go to the loopback address. The upstream tenant uses the host
`127.0.0.1`, not `localhost`. The dev tenant has the domain `localhost:8000`, and a
host of a tenant with a domain serves only that tenant. Browsers do not separate
cookies by port.

1. Add this file as `deploy/compose.social.yaml`. It changes the service `oathid` of
   `deploy/compose.yaml`:

   ```yaml
   # Two tenants: the dev tenant and the tenant "upstream" as its OpenID Connect
   # provider. For a local computer only.
   services:
     oathid:
       command: ["dev"]
       environment:
         OATHID_OUTBOUND_ALLOWED_NETWORKS: 127.0.0.1/32,::1/128
       ports:
         - "127.0.0.1:8080:8080"
   ```

2. Start the stack:

   ```bash
   docker compose -f deploy/compose.yaml -f deploy/compose.social.yaml up --build
   ```

3. Set the values of the Admin API. The admin-ui proxy gives the Admin API, and
   the stack has the dev admin key:

   ```bash
   ADMIN=http://localhost:8001
   KEY=oak_dev_local_only_0000000000000000
   ```

4. Make the upstream tenant without a domain. Its issuer ends with `/t/` and the
   slug. Copy `id` from the response to `UPSTREAM`:

   ```bash
   curl -X POST "$ADMIN/admin/v1/tenants" \
     -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
     -d '{"slug": "upstream", "name": "Upstream",
          "issuer": "http://127.0.0.1:8080/t/upstream",
          "ui_url": "<the UI of the upstream tenant>"}'
   ```

5. Find the ID of the dev tenant (slug `dev`) with `GET $ADMIN/admin/v1/tenants`, and
   copy it to `DEV`. In the dev tenant, make the connection. Use temporary values
   for the client. Copy `id` from the response to `CONNECTION`, and copy
   `callback_url`:

   ```bash
   curl -X POST "$ADMIN/admin/v1/tenants/$DEV/connections" \
     -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
     -d '{"type": "oidc", "name": "Upstream", "enabled": true,
          "client_id": "pending", "client_secret": "pending",
          "issuer": "http://127.0.0.1:8080/t/upstream",
          "trust_email_verified": true}'
   ```

6. In the upstream tenant, make the client of the connection. Copy `id` and
   `client_secret` from the response:

   ```bash
   curl -X POST "$ADMIN/admin/v1/tenants/$UPSTREAM/clients" \
     -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
     -d '{"name": "Dev tenant", "first_party": true,
          "redirect_uris": ["<callback_url>"],
          "grant_types": ["authorization_code"],
          "scopes": ["openid", "email", "profile"],
          "token_endpoint_auth_method": "client_secret_basic"}'
   ```

7. Update the connection with the values of the client:

   ```bash
   curl -X PATCH "$ADMIN/admin/v1/tenants/$DEV/connections/$CONNECTION" \
     -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
     -H 'If-Match: "v1"' \
     -d '{"client_id": "<id of the client>", "client_secret": "<client_secret>"}'
   ```

The sign-in UI of the dev tenant (`http://localhost:8000`) shows the button
"Continue with Upstream". A person who signs in to the upstream tenant with an email
code has a verified email address. The connection trusts the email claim, thus the
first sign-in through the connection makes an identity in the dev tenant with a
verified identifier.

The browser of the tests can also be in the Compose network. Then use the name of
the service in the issuer, for example `http://oathid:8080/t/upstream`, and set the
subnet of the network in `OATHID_OUTBOUND_ALLOWED_NETWORKS`, for example
`172.30.58.0/24`.
