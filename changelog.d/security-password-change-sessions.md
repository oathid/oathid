- A password reset in the `recovery` flow revokes all other sessions of the customer
  and their refresh tokens. A change or a removal of the password in the `settings`
  flow does the same. The current session stays. Each revoked session gets the audit
  event and the webhook event of a sign-out. The new audit event
  `identity.password_changed` records the change.
