- The flow type `recovery` gives a person access to the account again, in browser mode
  and in native mode. The person gets a code to a verified email address, or uses a
  recovery code. After an email code, a person with a second factor must also use the
  second factor or a recovery code. After the recovery, OathID sends a notice to the
  verified address, and the flow offers a new passkey.
- In the `recovery` flow, the rule of the email codes applies to incorrect recovery
  codes. The risk engine blocks the source and adds a delay for the identifier, with
  the cause code `recovery_code_guessing`. It never blocks the identifier.
- The Admin API accepts the flow definition of the type `recovery`. The default methods
  are `email_code` and `recovery_code`.
