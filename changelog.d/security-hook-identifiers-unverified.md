- After a registration with an email code, only the email address that the person
  proved is a verified identifier of the new identity. Before this change, OathID
  gave the state "verified" to each identifier of the new identity. This included an
  identifier that a `before_registration` hook added to the traits, for example a
  second email address. Thus a person could get an address of a different person
  as a verified identifier. With this change:
  - An identifier that a hook adds stays unverified until a person proves it with
    a code.
  - An unverified identifier from a hook gives no sign-in with a code or a
    password, no recovery and no verification. For these flows, the address is
    unknown.
  - It does not stop a registration of the same address. A registration or an
    email change can prove the address with a code. Then OathID removes the
    identifier and its trait from the other identity. The audit event
    `identifier.removed` and the event `oathid.identity.updated` record this.
  - The erasure of an identity keeps the flows, the risk signals and the emails of
    an unverified address from a hook. The unlock of an identity keeps the
    counters of that address.
  - The migration `0009_identifier_origin` adds the column `source` to the table
    `identifiers`: the origin of each new identifier. The rows that exist get
    `NULL` (unknown), and OathID uses them as before. The migration
    `0011_identifier_verified_index` builds the unique index
    `identifiers_verified_key` without a lock for the writes.
  The identifiers of the identities that exist do not change. If a
  `before_registration` hook of a tenant sets an identifier trait, examine the
  identities of the earlier registrations. The `verified` field of the Admin API
  identity create does not change: it gives the state "verified" to each
  identifier from the traits.
