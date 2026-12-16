# Add an enterprise provider through OpenID Connect

An enterprise provider is the OpenID Connect provider of an organization, for example
Microsoft Entra ID, Okta or Keycloak of that organization. A connection of the type
`oidc` signs in the people of the organization through that provider. Read
[Add social sign-in](social-sign-in.md) first: the connection, the email trust and the
callback are the same.

## Make the connection

1. At the provider, make an OpenID Connect client of the type "web application".
   Keep the client ID and the client secret.
2. Make the connection with the Admin API. Give the issuer: OathID reads the
   discovery document of the issuer.

   ```bash
   curl -X POST "$ADMIN/admin/v1/tenants/$TENANT/connections" \
     -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
     -d '{"type": "oidc", "name": "Example Corp", "enabled": true,
          "client_id": "<client ID>", "client_secret": "<client secret>",
          "issuer": "https://login.example.com",
          "button": false, "domains": ["example.com"],
          "mapping": {"email": "email", "name": "name", "department": "department"}}'
   ```

3. At the provider, add `callback_url` of the response as the redirect URI of the
   client.

OathID sends `state`, a `nonce` and a PKCE code challenge (S256) in each
authorization request. The callback refuses an incorrect or used `state`. The ID
token must have the correct signature, issuer, audience, expiry and `nonce`. A
failure gives the step message `error.connection_failed`.

## Map the claims to the traits

`mapping` gives the claim of the provider for each trait of the identity schema. In
the example, the claim `department` becomes the trait `department`. A claim that is
not in `mapping` does not become a trait. The identity schema of the flow definition
validates the traits of a new identity. If the schema refuses a value, the sign-in
stops with `error.connection_failed`, and OathID makes no identity. If the provider
does not give a necessary trait, the flow goes to the step `profile`.

## Send the people of an email domain to the connection

`domains` is a list of email domains. In the step `identifier` of the `sign_in` and
`registration` flows, an email address with one of these domains goes to the
connection, for each method. The flow goes to the step `connection`, with the
`redirect` node of the connection.

- The Admin API stores each domain in lowercase and in the IDNA ASCII form, for
  example `xn--bcher-kva.example` for `bücher.example`. OathID matches the domain
  exactly: `eu.example.com` is not `example.com`.
- One domain belongs to one connection of the tenant only. A domain of a different
  connection gets `409 conflict`.
- `button` = `false` removes the `redirect` node of the connection from the step
  `identifier`. A connection must have a button or one or more domains.
- A disabled connection routes no domain.
- A connection of the type `saml` can also have domains. It is for browser flows
  only: in a native flow, an address of its domain gets
  `error.connection_unavailable`.
- If an identity with the address exists without a link to the connection, the
  upstream sign-in gives `error.connection_account_exists`. After this message, the
  flow does not route the domain. Thus the person can sign in with a method of the
  identity, and then link the connection (see "Link an account" in
  [Add social sign-in](social-sign-in.md)).

## Native apps

A native flow has the `redirect` nodes if its start request has `return_to`: one of
the `redirect_uris` of the client, exactly. Use a claimed `https` URI or a private-use
URI scheme (RFC 8252). A native flow without `return_to` has no `redirect` nodes. In
such a flow, an address of a routed domain gets `error.connection_unavailable`.

1. The app starts the flow with `code_challenge` and `return_to`.
2. The app opens the `url` of a `redirect` node in the system browser, for example
   `ASWebAuthenticationSession` or Custom Tabs. The URL has the one-time query
   parameter `start`. The flow goes to the step `connection_return`.
3. After the provider, OathID sends the browser to `return_to` with the query
   parameters `flow` and `code`. After a failure, the parameters are `flow` and
   `error=connection_failed`.
4. The app submits the step `connection_return` with `code` and `code_verifier`, the
   PKCE verifier of the start of the flow. The code works one time, for 5 minutes.

## Step-up

The step `step_up` (also in the `settings` flow) has the `redirect` nodes of the
OpenID Connect connections of the identity. This applies only if a recent sign-in is
necessary, not a higher `acr` value.

- The authorization request has `max_age=0`: the provider must sign in the person
  again. The ID token must have an `auth_time` after the start of the step-up. Else
  the step gets `error.connection_failed`. Cause: a session at the provider does not
  show that the person is at the device at this time.
- An OAuth 2.0 connection gives no time of the sign-in. Thus it has no node in the
  step `step_up`.
- If the identity has a second factor, the sign-in through the connection is not
  sufficient for a change in the `settings` flow. The person must also use the
  second factor.
