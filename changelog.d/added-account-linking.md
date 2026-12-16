- A person can link an account at a provider to an identity. OathID never links an
  account automatically. After `error.connection_account_exists`, the `sign_in` flow
  keeps the account. The person signs in with a method of the identity, and with the
  second factor if the identity has one. Then the new step `link_connection` shows
  the link.
- The `settings` flow has the group `connection`. It shows the linked accounts with a
  remove button. In browser mode, it has a `redirect` node `link_connection` for each
  enabled connection that the identity does not have. A recent sign-in is necessary
  for a link. One account at a provider links to one identity only. The removal of
  the last sign-in method gets `error.last_method`.
