# identifier_taken

| Item | Value |
|---|---|
| HTTP status | 409 |
| Title | The identifier is already in use. |
| Type | `https://docs.oathid.dev/errors/identifier_taken` |

## Meaning

An identity of the tenant has this identifier, for example this email address. Each identifier is unique in a tenant.

## Causes

- A different identity has the same email address.
- In an identity import, a line has an identifier of a different identity. The response
  is not this problem: the job adds the line to the count `failed`, and the error of the
  line has the code `identifier_taken`. See [Import identities](../how-to/import-identities.md).

## What to do

- Use a different identifier, or change the identity that has it.
