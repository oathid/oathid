# validation_failed

| Item | Value |
|---|---|
| HTTP status | 400 |
| Title | One or more fields are not correct. |
| Type | `https://docs.oathid.dev/errors/validation_failed` |

## Meaning

One or more fields of the request do not obey the schema of the API. The `errors` member gives each field.

## Causes

- A necessary field is missing.
- A field has a value that is not permitted, for example a value that is too long.

## What to do

- Read each item of `errors`. The `pointer` member is a JSON Pointer to the field.
- Correct the fields and send the request again.
