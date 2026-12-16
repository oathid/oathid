- `GET /health/ready` has the checks `database`, `migrations` and `keys`:
  - `migrations`: the database has the last migration of the release.
  - `keys`: each key driver that a tenant of the database selects started, and no
    start of such a driver runs for longer than 10 seconds.
  - At the start, the process starts these drivers, for a maximum of 10 seconds. A
    start that runs at the end of this time makes the process unavailable until the
    start ends.
  - Every 10 seconds, the process starts again each failed driver of a tenant whose
    last start ended 10 seconds or more before. It reads the drivers of the tenants
    again at most every 5 minutes. After a failed start of a driver that no tenant
    selects, it reads them at most one time in a minute. After a read that gives an
    error, it reads them again after one minute. A driver that no tenant selects does
    not count.
  - A panic in the start of a driver is a failed start.
  - An error of a key driver for the key of one tenant does not make the process
    unavailable.
- Each check has the value `ok`, `unavailable`, `pending` or `unknown`. A request
  waits for a maximum of 2 seconds for a check, and then gets the status 503.
- The first migration file has the new table `master_key_canary`. OathID refuses each
  database of an earlier release. Make a new database for this release.
