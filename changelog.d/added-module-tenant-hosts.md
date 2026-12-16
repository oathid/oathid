- Core API 1.3 for modules: a member of a configuration schema with
  `"x-oathid-host": true` gives an endpoint of a module for a tenant. An example is
  the URL of a gateway. The methods `TenantHTTPClient` and `Dial` of `module.Context`
  connect only to the declared hosts of the module and to these endpoints of the
  tenant.
- These connections use the rules of the connections to upstream providers:
  - `https` only (`http` also in the `dev` role).
  - No loopback, link-local or private address, unless
    `OATHID_UPSTREAM_ALLOWED_NETWORKS` lets OathID use the network.
- Outside the `dev` role, the Admin API refuses an `http` URL in a member with
  `"x-oathid-host": true`.
