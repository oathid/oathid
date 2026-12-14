- A different site cannot sign a person out (logout CSRF). Before this change, a
  request to the end session endpoint without `id_token_hint` ended the session of the
  browser immediately. With this change, the person must confirm the sign-out in the
  `logout` flow, which uses the CSRF token of the flow. An `id_token_hint` that is not
  an ID token of the tenant gets `400`, and the session stays. Examples are an ID token
  of a different tenant, a changed signature and an access token. A `client_id` that is
  not the audience of the hint also gets `400`.
