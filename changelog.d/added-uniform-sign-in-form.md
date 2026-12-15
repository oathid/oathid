- The tenant value `sign_in_form` selects the sign-in form: `combined` (the default) or
  `uniform`. With `uniform`, the responses for a known and an unknown identifier have
  the same status, body and time. The `sign_in` flow does not register: an unknown
  identifier gets the same `code` or `password` step, and OathID refuses each code and
  each password. The `registration` flow sends the new email `account_exists` to a
  known address in place of a code, and shows the same `code` step. The rate limits
  and the risk engine apply as with `combined`.
