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
