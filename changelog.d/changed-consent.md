- A client without the first-party flag can use the grants `authorization_code` and
  `refresh_token`. The Admin API accepts such a client. The authorize endpoint no longer
  gives it the error `unauthorized_client` with `consent_not_supported`. It shows the
  consent step to the person. Native flows and the session endpoints with an access
  token stay available only to first-party clients.
- A change of a client without the first-party flag keeps its refresh tokens. A client
  that loses the first-party flag loses its refresh tokens.
- The userinfo endpoint refuses the access token of a deleted client.
