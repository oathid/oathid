- Each deployment behind a reverse proxy or a load balancer must set the new
  variable `OATHID_TRUSTED_PROXIES` to the addresses of its proxies. Without it,
  OathID ignores `X-Forwarded-For`, and all clients have the address of the proxy.
  Read `docs/how-to/trusted-proxies.md`. The development stack sets the subnet
  `172.30.58.0/24` and trusts only the two UI proxies.
