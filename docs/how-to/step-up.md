# Ask for a stronger authentication from an API (RFC 9470)

This guide shows how an API tells the app that the authentication level is too low.
It also shows how the app then gets new tokens. OathID is the authorization server. The API is a
resource server that validates the access tokens of OathID (RFC 9068).

## Authentication levels

| `acr` value | Meaning |
|---|---|
| `urn:oathid:aal1` | One factor, for example an email code or a passkey without user verification |
| `urn:oathid:aal2` | A passkey with user verification, or two factors of different methods |

The discovery document gives these values in `acr_values_supported`. The access token
and the ID token contain `acr`, `amr` (RFC 8176) and `auth_time`.

| Method | `amr` values |
|---|---|
| Email code, authenticator app (TOTP), recovery code | `otp` |
| SMS code | `sms` |
| Passkey or security key | `hwk`, and `user` if the authenticator did user verification |
| Two or more methods at `urn:oathid:aal2` | The values of each method, and `mfa` |

## 1. Return the challenge from the API

Compare the `acr` claim of the access token with the necessary level of the
operation. If the level is too low, return `401` with the error code
`insufficient_user_authentication` and the necessary value in `acr_values`:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer error="insufficient_user_authentication",
  error_description="A different authentication level is required",
  acr_values="urn:oathid:aal2"
```

If the operation must have a recent authentication, compare `auth_time` with the
current time. If the time since the authentication is too long, send `max_age` (in seconds) in
the challenge:

```http
WWW-Authenticate: Bearer error="insufficient_user_authentication",
  error_description="More recent authentication is required", max_age="300"
```

## 2. Send the person to the authorize endpoint

Read `acr_values` and `max_age` from the challenge. Send the person to the authorize
endpoint with these values. Also send the parameters of the authorization code grant
with PKCE:

```text
GET {issuer}/oauth2/authorize?response_type=code&client_id=cli_shop
  &redirect_uri=https://shop.example.com/callback&scope=openid
  &state=...&code_challenge=...&code_challenge_method=S256
  &acr_values=urn:oathid:aal2&max_age=300
```

OathID then does one of these steps:

| Session of the person | Result |
|---|---|
| The session satisfies the request | A code immediately, with no screen |
| No session | A `sign_in` flow at `{ui_url}/sign-in?flow={id}`. After the first factor, the step `second_factor` shows the methods that give the requested level. |
| The session does not satisfy the request: `acr` is too low, `auth_time` is older than `max_age`, or the request has `prompt=login` | A `step_up` flow at `{ui_url}/step-up?flow={id}`. The person adds a method to the current session. |

After the flow, the browser goes back to the authorize endpoint, and the client gets
the code. Get the tokens with the code and the PKCE verifier. The new tokens have the
new `acr`, `amr` and `auth_time` values. Send the request to the API again with the
new access token.

`acr_values` is a list in the sequence of preference (OpenID Connect Core 1.0,
section 3.1.2.1). OathID ignores the values that it does not know. If it knows no
requested value, the request has no level requirement. Else the first value that the
person can get applies. For example, with `acr_values=urn:oathid:aal2
urn:oathid:aal1`, a person with only the email code gets `urn:oathid:aal1` and no
error. With `prompt=none`, OathID shows no screen: if the session does not
satisfy the request, the client gets the error `login_required`.

## 3. Handle the errors

The client gets an OAuth error at its redirect URI, with `state` and `iss`:

| Error | Cause |
|---|---|
| `unmet_authentication_requirements` | The person can get no requested level, for example a person with only the email code and a request for `urn:oathid:aal2` only. The step shows the message `error.acr_unavailable` and one cancel button. |
| `access_denied` | The person selected the cancel button. |

For `unmet_authentication_requirements`, tell the person to add a passkey or an
authenticator app on the account page. Then the person can try again.

## A step_up flow without the authorize endpoint

A first-party app can also start a `step_up` flow with `POST /v1/flows`, with the
optional fields `acr_values` and `max_age`. The browser sends the session cookie. A
native app sends the access token of the session in the `Authorization` header, and a
PKCE `code_challenge`.

The person must always complete at least one new factor. The new factors must give
the requested level, and the level of the session if the person can get it. Else
the session gets the lower level of the new factors.

The result in browser mode is `session`. The result in native mode is
`authorization_code`: get the new tokens with that code. After a cancel, the flow
state is `failed`. In browser mode, the result is then `redirect` with the
`return_to` value of the flow.
