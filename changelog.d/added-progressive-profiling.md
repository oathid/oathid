- The `sign_in` and `registration` flows have the new step `profile`. After a sign-in
  or a registration, the step shows an input for each necessary trait of the identity
  schema that the identity does not have. The keyword `required` of the schema marks
  the necessary traits. The identity schema validates the values. After a sign-in,
  the step comes before the session.
- The flow definitions of `sign_in` and `registration` have the new member
  `profile_step`. With `missing_traits` (the default), the step occurs after each
  sign-in and each registration. With `registration`, the step occurs after a
  registration only.
- A registration that does not give a necessary trait gets the step before OathID
  makes the identity. In earlier releases, OathID refused such a registration.
- An identifier from the step stays unverified and gives no sign-in, as an identifier
  from a hook. A registration that proves the address removes it from the identity.
