- A tenant can let customers sign in with a password. Passwords are off by default: add
  the method `password` to the `sign_in` or `registration` flow definition. The new
  steps are `password` and `password_create`. A new customer sets a password after the
  code to the new email address. The `recovery` flow shows the step `password_create`
  (the password reset). The `settings` flow sets, changes and removes the password.
- OathID keeps each password as an Argon2id hash in the PHC string format. It
  normalizes each password with Unicode NFKC. The tenant value `password_min_length`
  (8 to 64, default 15) gives the minimum length. The maximum length is 128
  characters. OathID refuses a password that contains the email address of the
  customer.
- The risk engine adds the cause codes `password_guessing` and `password_spraying`.
  Incorrect passwords for one identifier add a delay. Incorrect passwords from one
  source block the password submits of that source with `429 rate_limited`.
