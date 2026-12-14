- A different site cannot sign a person out through `DELETE /v1/session` with a
  cross-site request. The endpoint refuses a browser request without the CSRF token
  of the session.
