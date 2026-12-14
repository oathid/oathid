# Sign in with SMS codes

This guide shows how a tenant lets persons sign in, register and prove a phone number
with a one-time code in an SMS. The method is `sms_code`. It is off by default.

## Before you start

- An API key with the role `owner` or `tenant_admin` for the tenant.
- An SMS module for the slot `sms.provider` (see the
  [interface catalog](../reference/interface-catalog.md#smssenderv1)). The slot has no
  built-in module. Only in the `dev` role, a tenant without a module uses the module
  `sms.console`, which writes each SMS to the standard output.

The examples use `$ADMIN` for `https://oathid.example.com/admin/v1`, `$KEY` for the
API key and `$TENANT` for the tenant ID.

## 1. Select the regions that can get an SMS

Set the tenant member `settings.sms_countries` to the regions of your customers, as ISO
3166-1 alpha-2 codes. The default is an empty list: no region can get an SMS.

```bash
curl -X PATCH "$ADMIN/tenants/$TENANT" \
  -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -H 'If-Match: "v3"' \
  -d '{"settings": {"sms_countries": ["GB", "FR"]}}'
```

OathID finds the region of a phone number from the full number. A calling code is not
sufficient: `+1` has the United States, Canada and the Caribbean countries. A phone
number of a different region gets the node message `error.phone_country`.

> **CAUTION:** Do not add a region that your customers do not use. Attackers send SMS
> codes to premium numbers of some regions to get money (SMS pumping). Each SMS costs
> money.

While a flow definition has the method `sms_code`, the Admin API refuses an empty list
with `400 validation_failed` (pointer `/settings/sms_countries`).

## 2. Add an identity schema with a phone trait

A phone number is an identifier of the type `phone`, as an email address is an
identifier of the type `email`. A trait becomes an identifier when the schema marks it
with `"x-oathid": {"identifier": "phone"}`. The default schema has no phone trait, and
the email address is necessary in it. Thus make a schema:

```bash
curl -X POST "$ADMIN/tenants/$TENANT/schemas" \
  -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{
    "id": "sch_phone",
    "name": "Email or phone",
    "schema": {
      "$schema": "https://json-schema.org/draft/2020-12/schema",
      "type": "object",
      "properties": {
        "email": {"type": "string", "format": "email", "x-oathid": {"identifier": "email", "verifiable": true}},
        "phone": {"type": "string", "x-oathid": {"identifier": "phone", "verifiable": true}},
        "name": {"type": "string", "maxLength": 200}
      },
      "anyOf": [{"required": ["email"]}, {"required": ["phone"]}],
      "additionalProperties": false
    }
  }'
```

OathID keeps each phone number in the E.164 format: `+`, then 7 to 15 digits. It
removes spaces, hyphens, dots and parentheses first. It does not accept a national
format. A phone number is unique in the tenant.

## 3. Add the method to the flow definitions

Add `sms_code` to the methods of the flows `sign_in`, `registration` or
`verification`, with the schema of step 2:

```bash
curl -X PUT "$ADMIN/tenants/$TENANT/flow-definitions/sign_in" \
  -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -H 'If-Match: "v1"' \
  -d '{"enabled": true, "methods": ["passkey", "email_code", "sms_code"],
       "registration_enabled": true, "schema_id": "sch_phone"}'
```

The Admin API refuses `sms_code` with `400 validation_failed` (pointer `/methods`) in
these conditions:

- The tenant member `settings.sms_countries` is empty.
- The identity schema of the flow has no trait with
  `"x-oathid": {"identifier": "phone"}`.

## What the person sees

The methods of the flow give the input `identifier` of the step `identifier`:

| Methods | `input_type` | Label |
|---|---|---|
| Email methods only | `email` | `field.identifier` ("Email address") |
| `sms_code` only | `tel` | `field.identifier_phone` ("Phone number") |
| Email methods and `sms_code` | `text` | `field.identifier_any` ("Email address or phone number") |

The email methods are `email_code` and `password`. With `sms_code`, the input has the
hint `hint.identifier_phone`. The button `method` = `sms_code` has the label
`button.sms_code` ("Text me a code").

After the button, OathID sends the code in an SMS, in the locale of the flow. The step
`code` shows the masked phone number in the message `info.code_sent`, for example
`+44 •••••••• 00`. The code proves the phone number: the identifier gets the flag
`verified`. An SMS code gives the `amr` value `sms`.

## Limits

The rules of the email codes also apply to the SMS codes (record 0027):

- A code stops after 5 incorrect tries.
- From the 3rd incorrect code for a phone number, each code submit gets a delay.
- After 10 incorrect codes from one IP address, OathID blocks the code submits of that
  address: `429 rate_limited`. The cause code of the risk decision is
  `sms_code_guessing`.
- A phone number gets 3 codes in 24 hours without a wait. Then it must wait 2, 4, 8 and
  more minutes before each new code (`error.code_wait`).

## Personal data

- No log line and no metric contains a phone number, a code or the text of an SMS.
- OathID removes the phone number, the text and the code of an SMS from the outbox
  after the delivery. If the delivery does not occur after the last try, OathID also
  removes them.
