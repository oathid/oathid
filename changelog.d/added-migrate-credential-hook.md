- The new hook `migrate_credential` moves the accounts of an earlier store into
  OathID. Add the hook to `settings.hooks.migrate_credential` of the tenant. When a
  person signs in with a password and OathID does not have the identifier, the hook
  gets the identifier and the password. The identifier can be an email address or a
  phone number. If the earlier store accepts the password, OathID makes the identity
  with an Argon2id hash of the password, and the sign-in continues. The
  `after_registration` hook then gets the new identity. If the earlier store does not
  accept the password, OathID gives the same result as for an incorrect password. If
  the hook does not send a response, its failure policy applies. The hook URL must
  use `https`.
- The identifier of the sign-in gets the source `import`. It gets the state
  `verified` only if the hook response gives it that state. Each other identifier of
  the new identity gets the source `hook` and stays unverified. Such an identifier
  gives no sign-in until a person proves the address with a code.
- The read of a tenant gives the warning `migrate_credential_timing` when the tenant
  has the hook `migrate_credential` and the sign-in form `uniform`.
