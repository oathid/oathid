- The account deletion in the `settings` flow: the group `delete`, then the step
  `delete_account` with a confirmation. The deletion must have a recent sign-in. It
  removes the identity and its personal data, ends all its sessions, and writes the
  event `oathid.identity.deleted`. The audit events keep only the identity ID, without
  the IP addresses of the person. The result is `signed_out`, and the response
  removes the session cookie.
- The data export. `GET /v1/session/export` gives all data of the current identity as
  a JSON file. The file has the traits, the identifiers, the credentials without
  secrets, the sessions, the consents and the audit events. It must have a recent
  sign-in. Else the response is `403` with the problem `reauthentication_required`
  and the member `max_age`. Staff get the same document with
  `GET /admin/v1/tenants/{tenant_id}/identities/{identity_id}/export` (roles `owner`,
  `tenant_admin` and `support_agent`). Each export writes the audit event
  `identity.exported`.
