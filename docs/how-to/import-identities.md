# Import identities with their password hashes

This guide shows how to move the customer accounts of an earlier system into OathID.
The accounts keep their passwords: OathID imports the password hashes. At the next
sign-in of each person, OathID replaces the imported hash with an Argon2id hash.

## 1. Make the file

The file is NDJSON: one JSON object on each line, for one identity. The schema
`IdentityImportLine` of the Admin API gives the members.

```json
{"traits":{"email":"ada@example.com","name":"Ada"},"identifiers":[{"type":"email","value":"ada@example.com","verified":true}],"credentials":[{"type":"password","hash":"$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW"}]}
```

| Member | Content |
|---|---|
| `traits` | The traits of the identity. The default identity schema of the tenant (`sch_default`) validates them. |
| `identifiers` | One or more identifiers, each with `type` (`email` or `phone`), `value` and `verified`. |
| `credentials` | Optional. One password, with `type` = `password` and `hash`. |

Obey these rules:

- Each identifier of the line must be an identifier of the traits. The identity schema
  makes the identifiers from the traits, for example from the trait `email`.
- At this time, an identity schema makes only email identifiers. Thus a `phone`
  identifier gets the error `not_in_traits`.
- `verified` is the verified state of the identifier in OathID. Set `true` only if
  the identifier has the verified state in the earlier system.
- An identifier of the traits that the line does not list gets `verified` = `false`.
- A code or a sign-in link to an unverified identifier signs in alone only if the
  identity has no credential and no verified identifier. Else the person must also
  use a method of the identity, for example the imported password. After that
  method, the code proves the identifier. A person without such a method can register
  with the address. Then the new identity gets the address, and the imported identity
  loses it.
- A line has a maximum of 1 MiB. OathID ignores an empty line, but the empty line has a
  line number.

## 2. Use a supported hash format

| Format | Example of the start | Limits |
|---|---|---|
| Argon2id (PHC) | `$argon2id$v=19$m=19456,t=2,p=1$` | `m` to 262144, `t` to 16, `p` to 64 |
| PBKDF2-SHA256 (passlib or PHC) | `$pbkdf2-sha256$29000$` or `$pbkdf2-sha256$i=29000,l=32$` | 5,000,000 iterations |
| scrypt (passlib PHC) | `$scrypt$ln=16,r=8,p=1$` | `ln` to 20, `r` to 32, `p` to 16, 256 MiB of memory |
| bcrypt | `$2a$`, `$2b$` or `$2y$` | Cost 4 to 15 |

The salt and the key are Base64 without the `=` characters at the end. The PBKDF2 and scrypt hashes also
accept the passlib alphabet, with `.` in place of `+`. The salt has 1 to 1024 bytes,
and the key has 16 to 64 bytes. For Argon2id, the limits of the Argon2id hashes of
OathID apply.

If a hash has a parameter outside the limits, the line gets the error `invalid_hash`.
Cause: one verification of such a hash can use too much time or memory at each
sign-in.

OathID normalizes each password with Unicode NFKC before it makes a hash. Many
earlier systems hashed the password as the person typed it. Thus at the sign-in,
OathID does a check of the NFKC form, and then of the typed form. After a correct
password, the new Argon2id hash is the hash of the NFKC form.

## 3. Start the import job

Send the file to the Admin API with the role `owner` or `tenant_admin`:

```bash
curl -sS -X POST "$OATHID_ADMIN/admin/v1/tenants/$TENANT_ID/identity-imports" \
  -H "Authorization: Bearer $OATHID_API_KEY" \
  -H "Content-Type: application/x-ndjson" \
  -H "Idempotency-Key: import-2026-12-14" \
  --data-binary @accounts.ndjson
```

The body has a maximum of 100 MiB. A larger body gets `413` with the problem
[`payload_too_large`](../errors/payload_too_large.md). Divide a larger file into
two or more files.

The response is `202` with the job in the state `queued`. A process with the role
`worker` (or `all`) runs the job.

## 4. Read the state of the job

```bash
curl -sS "$OATHID_ADMIN/admin/v1/tenants/$TENANT_ID/identity-imports/$IMPORT_ID" \
  -H "Authorization: Bearer $OATHID_API_KEY"
```

| Member | Content |
|---|---|
| `state` | `queued`, `running`, `completed` or `failed` |
| `total` | The number of lines that are not empty |
| `passed` | The lines that made an identity |
| `failed` | The lines with an error |
| `skipped` | The lines whose identifiers all belong to one identity that exists |
| `errors` | The first 100 errors: `line`, `code` and `field` (a JSON Pointer into the line) |
| `errors_truncated` | `true` if the job has more than 100 errors |

An error never contains a value of the file. The logs of OathID also do not contain
the values of the file.

The state `failed` tells that the job stopped for a fault that is not in a line. An
example is an identity schema that is not valid. Read the logs of the worker. The
lines that the job did not process are not in `passed`, `failed` or `skipped`.

## 5. Correct the errors and start the job again

A second run of the same file makes no duplicate identities. A line whose identifiers
all belong to one identity that exists counts as `skipped`. Thus you can correct the
lines with an error and send the full file again.

A skipped line does not change the identity. To change an identity that exists, use
`PATCH /admin/v1/tenants/{tenant_id}/identities/{identity_id}`.

The same rule applies in one file. If two lines have the same identifiers, the first
line makes the identity, and the second line counts as `skipped`. OathID does not use
the traits or the hash of the second line.

### Codes of the line errors

| Code | Cause |
|---|---|
| `line_too_long` | The line is longer than 1 MiB. |
| `invalid_json` | The line is not valid JSON. |
| `invalid_type` | The line or a member has an incorrect JSON type. |
| `unknown_member` | The object of `field` has a member that the schema does not have. |
| `required` | A necessary member is not there, or `identifiers` is empty. |
| `invalid_enum` | The identifier type is not `email` or `phone`, or the credential type is not `password`. |
| `invalid_email` | The value is not an email address. |
| `invalid_phone` | The value is not a phone number in the E.164 format: `+` and 7 to 15 digits. |
| `duplicate` | The line has the same identifier, or a password, two times. |
| `invalid_hash` | The hash does not have a supported format, or a parameter is outside the limits. |
| `not_in_traits` | The identifier is not an identifier of the traits. |
| `identifier_taken` | A different identity has the identifier. |
| `invalid` | The identity schema does not accept the traits. |
| `invalid_data` | The database does not accept a value of the line, for example the character U+0000 in a trait. |

## Import the accounts of a directory

A tenant with a directory module (the slot `directory`) can import the accounts of its
directory without a file. Send the JSON body `{"source": "directory"}` with
`Content-Type: application/json` in place of the NDJSON body. OathID reads the accounts
and makes one line for each account, without a password hash. Then the same job, the
same rules and the same line errors apply. No identifier has the verified state.
[Connect to LDAP and Active Directory](ldap-directory.md) gives the configuration and
the procedure.
