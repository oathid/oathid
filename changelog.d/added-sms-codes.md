- A person can sign in, register and prove a phone number with a one-time code in an
  SMS. Add the method `sms_code` to the `sign_in`, `registration` or `verification`
  flow. The tenant member `settings.sms_countries` gives the regions that can get an
  SMS. It is empty by default. A phone number of a different region gets
  `error.phone_country`.
- A phone number is an identifier in the E.164 format. An identity schema marks a phone
  trait with `"x-oathid": {"identifier": "phone"}`. The flows, the Admin API and the
  identity import use the same check of a phone number. The Admin API refuses
  `sms_code` in a flow definition if the tenant has no SMS region. It also refuses
  `sms_code` if the schema of the flow has no phone trait.
- The SMS has a template for each locale (`en`, `fr` and `de`), with English as the
  fallback. The `dev` role writes each SMS to the console.
- The guesses of SMS codes get the rules of the email codes, with the cause code
  `sms_code_guessing`. An SMS code gives the `amr` value `sms`.
- OathID removes the phone number, the text and the code of an SMS from the outbox
  after the delivery. If the delivery does not occur after the last try, OathID also
  removes them.
