- Three SMS connectors for the slot `sms.provider`:
  - `sms.http` sends each SMS to the HTTP API of an SMS gateway, from a request
    template.
  - `sms.smpp` sends each SMS to the SMS center of a network operator with SMPP 3.4,
    also in an air gap.
  - `sms.twilio` sends each SMS through the Messaging API of Twilio.
- The password or the token of an SMS connector is a tenant secret. Each connector
  connects only to the host of its configuration. It refuses loopback, link-local and
  private addresses, unless `OATHID_UPSTREAM_ALLOWED_NETWORKS` lets OathID use the
  network. The HTTP connectors use `https` only (`http` also in the `dev` role).
