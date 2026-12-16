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
client that follows a redirect examines the address of the redirect too. The hooks,
the webhooks and the HTTP clients of the modules do not follow redirects.

By default, OathID refuses these addresses (IPv4 and IPv6):

- Loopback addresses, for example `127.0.0.1` and `::1`
- Private addresses (RFC 1918) and unique local addresses (`fc00::/7`)
- The shared address space of carrier-grade NAT (`100.64.0.0/10`)
- Multicast and unspecified addresses
- The other ranges of the IANA special-purpose address registries that are not
  globally reachable, for example the documentation ranges
- An IPv6 address outside the global unicast range (`2000::/3`), except the IPv6
  forms that contain an IPv4 address (see below)

OathID always refuses these addresses, also if the variable contains their network:

- Link-local addresses (`169.254.0.0/16` and `fe80::/10`). A link-local address is
  never the address of a server that a tenant configures.
- The "this network" range (`0.0.0.0/8`), and `::`. A connection to `0.0.0.0` goes
  to the host itself.
- The metadata addresses of the clouds (see below)

An IPv6 address that contains an IPv4 address must also contain a permitted IPv4
address, also if the variable contains the IPv6 network. These forms contain an IPv4
address: NAT64 (`64:ff9b::/96`), local-use NAT64 (`64:ff9b:1::/48`), 6to4
(`2002::/16`), Teredo (`2001::/32`, the server and the client), IPv4-translated
(`::ffff:0:0:0/96`) and IPv4-compatible (`::/96`, but not `::1`).
A network can use a longer prefix in the local-use NAT64 prefix (RFC 8215). Thus
OathID examines the IPv4 address at each position of RFC 6052 for the prefix lengths
48, 56, 64 and 96. Each of these IPv4 addresses must be permitted. Thus OathID can
refuse an address of a local-use NAT64 prefix, also if the variable contains the
prefix. For example, OathID always refuses each address of the prefix
`64:ff9b:1::/96`. For these addresses, the positions for 48, 56 and 64 give an
address in `0.0.0.0/8`, and no value of the variable permits `0.0.0.0/8`.

## The variable

For a server in a private network, set its network:

| Variable | Default | Value |
|---|---|---|
| `OATHID_OUTBOUND_ALLOWED_NETWORKS` | Empty | A list of CIDR prefixes, with commas or spaces between them, for example `10.20.0.0/16,fd00:1::/64`. An address without a prefix length is one host. |

An invalid value stops the start of OathID with an error, for example a prefix with
bits set after its length (`10.1.2.3/8`). An IPv4-mapped prefix
(`::ffff:10.0.0.0/104`) becomes the IPv4 prefix (`10.0.0.0/8`). An IPv4-mapped prefix
shorter than `/96` stops the start.

OathID writes a warning to the log at the start for a very wide network (an IPv4
prefix shorter than `/8` or an IPv6 prefix shorter than `/16`, for example
`0.0.0.0/0`) and for a network that contains a loopback address.

The variable is one list for all tenants and all kinds of connections. If you add a
network for the LDAP directory of one tenant, the hooks and the webhooks of each
tenant can also call that network. Add only the networks of the servers.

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
| `fd00:a9fe:a9fe::1` | Akamai (Linode) metadata over IPv6 |
| `fe80::a9fe:a9fe` | Akamai and OpenStack metadata over IPv6 link-local |

An IPv6 address that contains one of these IPv4 addresses is also refused. A
metadata service on a public address that is not in this table is not covered by the
rule. Use the network controls of the host for such a service.

## The dev role

The dev role (the command `oathid dev`) accepts `http` URLs for connections, for
`sms.http` and for the hook `migrate_credential`. It also accepts `ldap://` without
StartTLS. The address rule is the same as in the other roles. For a test server on
the local computer, set the loopback networks:

```bash
export OATHID_OUTBOUND_ALLOWED_NETWORKS=127.0.0.1/32,::1/128
oathid dev
```
