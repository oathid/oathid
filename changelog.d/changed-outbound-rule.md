- The variable `OATHID_UPSTREAM_ALLOWED_NETWORKS` is renamed to
  `OATHID_OUTBOUND_ALLOWED_NETWORKS`. The previous name has no effect. Hooks and
  webhooks to loopback, private and other special addresses go out only with this
  variable.
- One outbound rule applies to each connection to a server that tenant staff or a
  module configures. OathID examines the address of each connection after the DNS
  lookup. The rule applies to these connections:
  - Hooks and webhooks
  - Identity provider calls: discovery, JWKS, token, userinfo and SAML metadata
  - The HTTP clients and connections of the modules, for example `sms.http`,
    `sms.twilio`, `sms.smpp` and `directory.ldap`
- By default, the rule refuses loopback, private, shared (`100.64.0.0/10`), unique
  local, link-local, multicast and other special addresses. The variable
  `OATHID_OUTBOUND_ALLOWED_NETWORKS` permits networks. A self-hosted install with
  hooks or webhooks on its private network must set this variable.
- These addresses stay blocked, also in a permitted network: the metadata
  addresses of the clouds (for example `169.254.169.254`, `fd00:ec2::254` and
  `100.100.100.200`), the link-local ranges, `0.0.0.0/8`, `::`, and `64:ff9b::/32`
  except `64:ff9b::/96`. OathID does not support local-use NAT64.
- By default, the rule also refuses an IPv6 address outside `2000::/3`. An IPv6
  address that contains an IPv4 address (NAT64, 6to4, Teredo) must contain a
  permitted IPv4 address.
- `sms.smpp`: the rule for a connection without TLS does not include a link-local
  SMSC. The outbound rule always refuses a link-local address.
