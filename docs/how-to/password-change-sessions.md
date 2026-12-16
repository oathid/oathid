# Sessions after a password change

This guide gives the effect of a password change on the sessions of a person. It also
gives the steps for a device or a token that is possibly in the hands of a different
person.

## The rule

These changes end the other sessions of the identity:

- A change of the password in the `settings` flow.
- A removal of the password in the `settings` flow.
- A password reset in the `recovery` flow.

Each other session becomes revoked, and its refresh tokens stop. Each revoked session
gets the audit event and the webhook event of a sign-out. The audit event
`identity.password_changed` records the change.

The current session stays. It is the session of the browser or the app that made the
change. Its refresh tokens also stay. Thus the person does not have to sign in again
on the device that made the change.

An access token stays valid until it expires, also after the session ends. The
default lifetime of an access token is 15 minutes (tenant value
`access_token_ttl_seconds`).

## If a device or a token is possibly in the hands of a different person

A password change alone does not end the current session. Do one of these steps:

1. Sign out on the device that the person uses. The sign-out of the app sends the
   browser to the end session endpoint (`GET /oauth2/end_session`). This ends the
   session and stops its refresh tokens.
2. Revoke the session in the sessions list of the `settings` flow
   (`DELETE {issuer}/v1/sessions/{session_id}`).
3. As an operator, revoke all sessions of the identity:

   ```bash
   curl -X DELETE \
     "https://admin.example.com/admin/v1/tenants/$TENANT/identities/$IDENTITY/sessions" \
     -H "Authorization: Bearer $OATHID_API_KEY"
   ```

Then change the password from a device that the person trusts.
