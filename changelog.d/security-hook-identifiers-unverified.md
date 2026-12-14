- After a registration with an email code, only the email address that the person
  proved is a verified identifier of the new identity. Before this change, OathID
  gave the state "verified" to each identifier of the new identity. This included an
  identifier that a `before_registration` hook added to the traits, for example a
  second email address. Thus a person could get an address of a different person
  as a verified identifier. With this change, an identifier that a hook adds stays
  unverified until the person proves it with a code. The identifiers of the
  identities that exist do not change. If a `before_registration` hook of a tenant
  sets an identifier trait, examine the identities of the earlier registrations.
  The `verified` field of the Admin API identity create does not change: it gives
  the state "verified" to each identifier from the traits.
