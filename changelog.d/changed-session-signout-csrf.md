- `DELETE /v1/session` with the session cookie (a browser sign-out) must send the
  header `X-OathID-CSRF` with the `csrf_token` of `GET /v1/session`. Without the header,
  the response is `403` with the problem `csrf_invalid`, and the session stays active.
  A request with a bearer token does not send the header. A custom UI must read
  `csrf_token` from `GET /v1/session` and send it with the sign-out. `@oathid/flow`
  0.8.0 and the account UI 0.8.0 do this.
