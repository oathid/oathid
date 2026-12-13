# precondition_required

| Item | Value |
|---|---|
| HTTP status | 428 |
| Title | The request must send the If-Match header. |
| Type | `https://docs.oathid.dev/errors/precondition_required` |

## Meaning

An update of a configuration resource must send the `ETag` of the resource in the `If-Match` header. Thus a change does not overwrite a different change.

## Causes

- The update has no `If-Match` header.

## What to do

- Read the resource, then send its `ETag` in the `If-Match` header of the update.
