# flow_expired

| Item | Value |
|---|---|
| HTTP status | 410 |
| Title | The flow expired. |
| Type | `https://docs.oathid.dev/errors/flow_expired` |

## Meaning

Each flow has a lifetime. After `expires_at`, OathID does not accept the flow.

`POST /v1/links` also gives this problem for a sign-in link that is not valid.

## Causes

- The person did not complete the flow in time.
- The sign-in link expired, or someone used the link or the code of the same email.
- The token of the sign-in link is not known.

## What to do

- Start a new flow.
- For a sign-in link: if the problem has the members `client_id` and `return_to`, use
  them to start the new sign-in. A problem for an unknown token does not have these
  members.
