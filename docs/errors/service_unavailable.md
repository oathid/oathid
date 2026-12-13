# service_unavailable

| Item | Value |
|---|---|
| HTTP status | 503 |
| Title | The service is not available at this time. |
| Type | `https://docs.oathid.dev/errors/service_unavailable` |

## Meaning

OathID cannot do the request at this time, for example because it has no connection to PostgreSQL.

## Causes

- The database is not available.
- The process starts or stops.

## What to do

- Try again after some time.
- Examine `/health/ready`.
