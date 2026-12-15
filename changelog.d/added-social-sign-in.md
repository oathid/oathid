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
