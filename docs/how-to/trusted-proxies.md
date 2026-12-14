# Set the trusted proxies

OathID uses the address of the client for the risk engine, the audit events and the
sessions. For example, after too many incorrect email codes from one address, the risk
engine blocks the email codes of that address. Thus a client must not select its own
address.

## The variable

| Variable | Default | Value |
|---|---|---|
| `OATHID_TRUSTED_PROXIES` | Empty | A comma-separated list of CIDR prefixes, for example `10.0.4.0/24,10.0.5.7/32`. An address without a prefix length is one host. |

- **Empty (the default):** OathID ignores the header `X-Forwarded-For`. The client
  address is the address of the TCP peer.
- **With a value:** if the TCP peer is in the list, OathID reads `X-Forwarded-For`
  from the right. The client address is the first address that is not in the list.
  If all the addresses are in the list, the client address is the leftmost address.
  An entry can have a port (`192.0.2.1:443`, `[2001:db8::1]:443`). An entry that is
  not an address stops the search, and the client address is the last trusted
  address on its right.
- **The TCP peer is not in the list:** OathID ignores the header. If the peer has a
  loopback, private or link-local address, such a peer is possibly a proxy that is
  not in the list. Then OathID does these steps:
  - It logs one warning.
  - It counts the request in the metric `oathid_forwarded_header_ignored_total`, with
    the label `listener` (`public` or `admin`).
  - `GET /health/ready` gives `"warnings": ["x_forwarded_for_ignored"]`. The status
    does not change.

A proxy appends the address of its peer on the right of `X-Forwarded-For`. A client
can add false addresses only on the left. Thus OathID gets the correct address when
each proxy in front of it is in the list. An address that is not in the list is the
client, also if it is a private address.

An invalid value stops the start of OathID with an error.

## When to set it

- **OathID behind a reverse proxy or a load balancer:** set the addresses of the
  proxies that connect to OathID. Use the smallest prefixes that are possible. If
  you do not set the variable, all clients have the address of the proxy. Then the
  block of one client after incorrect codes applies to all clients.
- **OathID without a proxy:** keep the variable empty.

Do not put a network in the list where clients can connect to OathID directly. A
client in that network can then select its address.

## The development stack

`deploy/compose.yaml` sets the subnet of the stack (`172.30.58.0/24`). The two UI
proxies `account-ui` and `admin-ui` get the addresses `172.30.58.10` and
`172.30.58.11` in it. `OATHID_TRUSTED_PROXIES` has only these two addresses.
