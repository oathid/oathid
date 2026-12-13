# precondition_failed

| Item | Value |
|---|---|
| HTTP status | 412 |
| Title | The resource changed. Read it again. |
| Type | `https://docs.oathid.dev/errors/precondition_failed` |

## Meaning

The `If-Match` header does not have the current `ETag` of the resource. A different request changed the resource.

## Causes

- Two clients changed the same resource at the same time.

## What to do

- Read the resource again, apply the change again, and send it with the new `ETag` in `If-Match`.
