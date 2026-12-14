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
