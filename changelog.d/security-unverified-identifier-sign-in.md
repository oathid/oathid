- An identity can have an unverified identifier from an import, from the Admin API,
  from the hook `migrate_credential` or of unknown source. A code or a sign-in link to
  such an identifier signs in alone only if the identity has no credential and no
  verified identifier. A link to an account at a provider is also a credential. Else
  the `sign_in` flow shows the step `second_factor` with the first factors of the
  identity, also the password. The code is not a factor. After the factors of the
  identity, the code proves the identifier.
- The email code of the steps `second_factor` and `step_up` goes only to a verified
  email address of the identity. The check of the last sign-in method in the
  `settings` flow (`error.last_method`) has the same rule. There, an email code or an
  SMS code is a sign-in method only with a verified identifier.
- The `verification` flow proves such an identifier only with an active session of the
  identity. The `registration` flow takes such an identifier from an active identity
  with a credential or a verified identifier: the new identity gets it. The sign-in
  link of such a registration works only in the browser of the flow.
- The proof of an unverified identifier gives it the source `person`.
