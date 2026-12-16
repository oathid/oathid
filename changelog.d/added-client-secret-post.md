- Clients can use the authentication method `client_secret_post` (RFC 6749, section
  2.3.1). The client sends `client_id` and `client_secret` in the form body of the
  token request and of the revocation request. The Admin API accepts
  `client_secret_post` in `token_endpoint_auth_method`. A client with this method
  gets a secret one time in the create response, and the secret rotation works. The
  discovery document lists the method. As for each client, PKCE (S256) is necessary.
