- The new hook `migrate_credential` moves the accounts of an earlier store into
  OathID. Add the hook to `settings.hooks.migrate_credential` of the tenant. When a
  person signs in with a password and OathID does not have the identifier, the hook
  gets the identifier and the password. The identifier can be an email address or a
  phone number. If the earlier store accepts the password, OathID makes the identity
  with an Argon2id hash of the password, and the sign-in continues. The identifiers
  of the new identity have the source `import`. If the earlier store does not accept
  the password, OathID gives the same result as for an incorrect password. If the
  hook does not send a response, its failure policy applies. The hook URL must use
  `https`.
