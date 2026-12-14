# reauthentication_required

| Item | Value |
|---|---|
| HTTP status | 403 |
| Title | The session must have a more recent sign-in for this operation. |
| Type | `https://docs.oathid.dev/errors/reauthentication_required` |

## Meaning

The operation must have a recent sign-in. The time since the last authentication of the session is more than the maximum age of the tenant. The problem has the member `max_age`: the maximum age in seconds.

`GET /v1/session/export` returns this problem. The export gives all personal data of the account in one response. Thus a stolen session cookie or access token must not be sufficient.

## Causes

- The time since the last sign-in of the session is more than the tenant value `reauthentication_max_age_seconds` (default 900 seconds).

## What to do

- Start a `step_up` flow with `max_age` set to the `max_age` of the problem, and with `return_to`.
- After the flow, send the request again.
