- The readiness endpoint `GET /health/ready` has a constant cost:
  - Concurrent requests on the two listeners make one check. A result stays valid
    for 2 seconds.
  - A check makes one database query. The number of tenants does not change it.
  - The data of one tenant does not change the result.
  - A check has a time limit of 1.5 seconds. A check that does not end 100 ms after
    the limit gives the status 503 at that time. The metric
    `oathid_ready_check_timeouts_total` counts these checks.
- The first start on a new database stores a canary that the master key seals. At
  each start, OathID opens the canary with the master key. The process does not
  start in these cases:
  - The canary does not open.
  - The database has tenants or idempotent responses, but no canary.
- The metric `oathid_key_signer_errors_total` counts the errors of a key driver with
  the signing key of a tenant. The log has a maximum of one warning in a minute for
  each driver and tenant.
