# payload_too_large

| Item | Value |
|---|---|
| HTTP status | 413 |
| Title | The request body is larger than the maximum of the endpoint. |
| Type | `https://docs.oathid.dev/errors/payload_too_large` |

## Meaning

The request body is larger than the maximum size that the endpoint accepts.

## Causes

- The NDJSON body of an identity import (`POST /admin/v1/tenants/{tenant_id}/identity-imports`) is larger than 100 MiB.

## What to do

- Divide the file into two or more files that are each 100 MiB or smaller, and start one import job for each file.
