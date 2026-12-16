- The Admin API refuses a `sign_in` or `registration` flow definition if its identity
  schema has a necessary trait of the type `object` or `array`. The response is `400`
  with the problem `validation_failed` and the pointer `/schema_id`.
- In a registration with a password, the `before_registration` hook runs after the
  code, before the step `password_create`. The hook gets one call for each
  registration. The profile step does not show a necessary trait that the hook gives.
