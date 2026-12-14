- The default risk policy has `code_guessing.max_failures` 10 (before: 5). The
  incorrect codes of an authenticator app and the incorrect recovery codes (cause
  codes `totp_guessing` and `recovery_code_guessing`) use the same number. The risk
  policy of a tenant that has a stored policy keeps its value. With the value 5, the
  5th incorrect code from one IP address blocks the email codes of that address:
  set 10.
- The rule `identifier_velocity` of the risk policy never blocks a submit that can
  sign in. From `block_threshold`, its action is `delay`, as from `delay_threshold`.
  A block of an identifier for all sources can stop the sign-ins of its owner. Only
  the request of the `settings` flow that sends a code to a new email address keeps
  the block, because it stops no sign-in.
- OathID does not send the problem `email_code_locked`. The code stays in the
  contract, because UIs of earlier releases know it. A lock of an identity that an
  earlier release set does not stop the email codes. The Admin API shows the lock
  until it ends, and `POST /admin/v1/tenants/{t}/identities/{i}/unlock` removes it.
