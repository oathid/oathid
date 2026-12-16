- A client must use the authentication method of its registration. A different
  method gets `invalid_client`. A token request or a revocation request with more
  than one method gets `invalid_request` with status 400. An example is an HTTP
  Basic header and a `client_secret` in the form body. Before this change, that
  request got `invalid_client` with status 401. A `client_secret` in the URL gets
  `invalid_request`.
