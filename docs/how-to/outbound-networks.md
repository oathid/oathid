# Permit outbound connections to private networks

OathID connects to servers that tenant staff or modules configure. One rule applies
to each of these connections:

- The hooks and the webhooks
- The connections to identity providers: the discovery document, the JWKS, the token
  endpoint, the userinfo endpoint and the SAML metadata
- The HTTP clients and the TCP connections of the modules, for example `sms.http`,
  `sms.twilio`, `sms.smpp` and `directory.ldap`

The rule stops tenant staff from making OathID call internal services (SSRF).

## The rule

OathID examines the address of each connection after the DNS lookup. Thus OathID
refuses a DNS name that resolves to a blocked address, also after a DNS rebinding. A
client that follows a redirect examines the address of the redirect too. The hooks, the webhooks
and the HTTP clients of the modules do not follow redirects.

By default, OathID refuses these addresses (IPv4 and IPv6):

- Loopback addresses, for example `127.0.0.1` and `::1`
- Private addresses (RFC 1918) and unique local addresses (`fc00::/7`)
- The shared address space of carrier-grade NAT (`100.64.0.0/10`)
- Link-local, multicast and unspecified addresses
- The other ranges of the IANA special-purpose address registries that are not
  globally reachable, for example the documentation ranges
- An IPv6 address that contains a blocked IPv4 address, for example NAT64 or 6to4

## The variable

For a server in a private network, set its network:

| Variable | Default | Value |
|---|---|---|
| `OATHID_OUTBOUND_ALLOWED_NETWORKS` | Empty | A list of CIDR prefixes, with commas or spaces between them, for example `10.20.0.0/16,fd00:1::/64`. An address without a prefix length is one host. |

An invalid value stops the start of OathID with an error. The value applies to all
connections of the list above.

A self-hosted install with hooks or webhooks on its private network must set the
variable. In earlier releases, the hooks and the webhooks also went to loopback and
private addresses without the variable. The variable of earlier releases,
`OATHID_UPSTREAM_ALLOWED_NETWORKS`, has no effect: use the new name.

## The metadata addresses of the clouds

The metadata services of the clouds give credentials and configuration of the host.
OathID always refuses these addresses, also if the variable contains their network:

| Address | Service |
|---|---|
| `169.254.169.254` | The metadata service of AWS, Google Cloud, Microsoft Azure, Oracle Cloud Infrastructure, OpenStack, DigitalOcean, IBM Cloud, Hetzner, Huawei Cloud and others |
| `fd00:ec2::254` | AWS EC2 metadata over IPv6 |
| `169.254.170.2` | AWS ECS task metadata and credentials |
| `169.254.170.23`, `fd00:ec2::23` | AWS EKS Pod Identity Agent |
| `fd20:ce::254` | Google Cloud metadata over IPv6 |
| `168.63.129.16` | Microsoft Azure WireServer |
| `100.100.100.200` | Alibaba Cloud metadata |
| `192.0.0.192` | Oracle Cloud Classic metadata |
| `fd00:c1::a9fe:a9fe` | Oracle Cloud Infrastructure metadata over IPv6 |
| `169.254.0.23` | Tencent Cloud metadata |
| `169.254.42.42`, `fd00:42::42` | Scaleway metadata |

An IPv6 address that contains one of these IPv4 addresses is also refused.

## The dev role

The dev role (the command `oathid dev`) accepts `http` URLs for connections, for
`sms.http` and for the hook `migrate_credential`. It also accepts `ldap://` without
StartTLS. The address rule is the same as in the other roles. For a test server on
the local computer, set the loopback networks:

```bash
export OATHID_OUTBOUND_ALLOWED_NETWORKS=127.0.0.1/32,::1/128
oathid dev
```
