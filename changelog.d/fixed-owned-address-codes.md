- The email codes and the notices of an identity go only to an address that the
  person proved. An address from an operator or from an import also gets them. For
  an identity without such an email address, the steps `second_factor` and `step_up`
  do not show the method `email_code`.
- An unverified phone number from a hook, a connection or the step `profile` is not a
  sign-in method in the flow `settings`. Thus the flow does not remove the last
  passkey or password of an identity that has no other sign-in method.
