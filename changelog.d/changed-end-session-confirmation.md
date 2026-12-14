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
