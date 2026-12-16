- OathID compares the hosts of tenants in a canonical form: lower case, the IDNA
  ASCII form, no dot at the end and no port. Each spelling of an IPv6 address has
  one form. A host that ends in a number must be an IPv4 address in the dotted
  decimal form. The domain and the issuer of a tenant cannot be on a host of a
  different tenant with a domain. Tenants without a domain can share a host. The
  store applies these rules to each write of a tenant: the Admin API, the flag
  `--seed-dev` and all other writers.
- A host of a tenant with a domain serves only that tenant, also on a different
  port. A host of a tenant with a domain is the host of its domain or of its
  issuer. Such a host does not serve the `/t/{slug}` path of a different tenant or
  the fallback tenant of `oathid dev`. A `Host` header that is not a host name
  serves no tenant.
- Each server instance keeps the tenant of a host for up to 10 seconds. After a
  change of a domain or an issuer, a different instance can serve the earlier
  tenant on that host for up to 10 seconds.
