- A password reset in the `recovery` flow revokes all other sessions of the customer
  and their refresh tokens. A change or a removal of the password in the `settings`
  flow does the same. The current session stays. Each revoked session gets the audit
  event and the webhook event of a sign-out. The new audit event
  `identity.password_changed` records the change.
- A password and an email code together give the `acr` value `urn:oathid:aal1`, and
  the `amr` values have no `mfa`. NIST SP 800-63B-4 does not accept email as an
  out-of-band authenticator. A password with an authenticator app or a security key
  gives `urn:oathid:aal2`.
