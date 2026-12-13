# pkce_required

| Item | Value |
|---|---|
| HTTP status | 400 |
| Title | The request must contain a PKCE code challenge with the method S256. |
| Type | `https://docs.oathid.dev/errors/pkce_required` |

## Meaning

A native flow must contain a PKCE `code_challenge` with the method `S256`. OathId accepts no other method.

## Causes

- The request has no `code_challenge`.
- The `code_challenge_method` is not `S256`.

## What to do

- Make a random code verifier, then send its SHA-256 hash in Base64url as `code_challenge`.
- Send `code_challenge_method` with the value `S256`.
