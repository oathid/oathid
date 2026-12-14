- The consent step for clients without the first-party flag. After the sign-in, the
  `sign_in` flow of the authorize endpoint shows the step `consent`. The step has one
  text node for each requested scope and the buttons `accept` and `deny`. If the person
  has a session but no consent for each requested scope, the authorize endpoint starts a
  `sign_in` flow at the step `consent`. After `accept`, the client gets the code. After
  `deny`, the client gets the OAuth error `access_denied`. `prompt=consent` shows the
  step also with a consent. `prompt=none` without a consent gives `consent_required`.
- Consent records. OathID keeps one consent for each person and client, with the
  purpose, the version of the policy text, the scopes and the times. A second consent
  for the same client adds the new scopes. The audit events are `consent.granted`,
  `consent.denied` and `consent.revoked`.
- The client field `consent_policy_version` (default `"1"`). After a change of the
  version, the next authorization request shows the consent step again.
- The group `consent` of the `settings` flow lists the consents of the person. The
  button `revoke_consent` revokes a consent, and the refresh tokens and the codes of
  that client for the person. A recent sign-in is not necessary for a revocation. The
  token endpoint and the userinfo endpoint then refuse the tokens of that consent.
