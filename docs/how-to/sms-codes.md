# Sign in with SMS codes

This guide shows how a tenant lets persons sign in, register and prove a phone number
with a one-time code in an SMS. The method is `sms_code`. It is off by default.

## Before you start

- An API key with the role `owner` or `tenant_admin` for the tenant.
- An account with an SMS gateway, an SMS center (SMSC) of a network operator, or
  Twilio. The slot `sms.provider` has no built-in module (see the
  [interface catalog](../reference/interface-catalog.md#smssenderv1)). Only in the
  `dev` role, a tenant without a module uses the module `sms.console`, which writes
  each SMS to the standard output.

The examples use `$ADMIN` for `https://oathid.example.com/admin/v1`, `$KEY` for the
API key and `$TENANT` for the tenant ID.

## 1. Select an SMS connector

OathID has three SMS connectors:

| Module | Use |
|---|---|
| `sms.http` | The HTTP API of an SMS gateway, from a request template |
| `sms.smpp` | The SMS center (SMSC) of a network operator with SMPP 3.4, also in an air gap |
| `sms.twilio` | The Messaging API of Twilio |

1. Put the secret of the connector (an API key, a password or a token) as a tenant
   secret. [Keep the secrets of a module](tenant-secrets.md) gives the procedure:

   ```bash
   curl -X PUT "$ADMIN/tenants/$TENANT/secrets/twilio_token" \
     -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
     -d "{\"value\": \"$TWILIO_AUTH_TOKEN\"}"
   ```

2. Select the connector in `settings.modules`, and give its configuration in
   `settings.module_config`. The configuration has the name of the secret, not its
   value:

   ```bash
   curl -X PATCH "$ADMIN/tenants/$TENANT" \
     -H "Authorization: Bearer $KEY" -H 'Content-Type: application/merge-patch+json' \
     -H 'If-Match: "v2"' \
     -d '{"settings": {
           "modules": {"sms.provider": "sms.twilio"},
           "module_config": {"sms.provider": {
             "account_sid": "ACxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
             "auth_token": "twilio_token",
             "from": "+15005550006"}}}}'
   ```

The Admin API examines the configuration with the schema of the connector. An incorrect
configuration gets `400 validation_failed` with a pointer that starts with
`/settings/module_config/sms.provider`. `GET /admin/v1/modules` gives the schemas.

### sms.http

| Member | Content |
|---|---|
| `url` | Necessary. The URL of the API of the gateway. It uses `https`: only the `dev` role accepts `http`. The URL must not contain a password. |
| `method` | `POST` (the default) or `PUT` |
| `content_type` | `application/json` (the default) or `application/x-www-form-urlencoded` |
| `body` | Necessary. The template of the body, a maximum of 8192 characters |
| `headers` | Headers without a secret value, a maximum of 20 |
| `auth_header` | The header that gets the value of the secret, for example `Authorization` or `X-Api-Key` |
| `auth_secret` | The name of the tenant secret with the full value of `auth_header`, for example `Bearer ` and the token. Give `auth_header` and `auth_secret` together. |

The template has these placeholders:

| Placeholder | Value |
|---|---|
| `{{to}}` | The phone number in the E.164 format, for example `+447700900123` |
| `{{text}}` | The text of the message |
| `{{kind}}` | The kind of the message, for example `code` |

The connector escapes each value for the content type. Thus a value cannot change the
structure of the request:

- `application/json`: each placeholder must be in a JSON string of the template. The
  value gets the escapes of a JSON string.
- `application/x-www-form-urlencoded`: the value gets the form encoding.

The connector escapes each value one time. Do not put a placeholder in a JSON document
that is in a JSON string of the template. The gateway decodes the string, and then a
value can change that document.

Before each request, the connector examines the template. These errors stop the
request:

- A placeholder outside a JSON string, or an unknown placeholder.
- A template that is not valid JSON, or not a valid form.

```json
{
  "url": "https://sms.example.com/v1/messages",
  "body": "{\"to\": \"{{to}}\", \"message\": \"{{text}}\", \"sender\": \"Acme\"}",
  "auth_header": "Authorization",
  "auth_secret": "gateway_token"
}
```

A reply with a `2xx` status is a success. A different status is an error.

### sms.smpp

| Member | Content |
|---|---|
| `host` | Necessary. The DNS name or the IP address of the SMSC, without a port |
| `port` | The port of the SMSC. The default is `2775`. |
| `tls` | `true` (the default): the connection uses TLS. `false`: the connection has no TLS (see below). |
| `ca_pem` | The PEM certificates of the certificate authorities for TLS. Without a value, the connector uses the certificates of the system. |
| `system_id` | Necessary. The system ID of the bind, a maximum of 15 characters |
| `password` | Necessary. The name of the tenant secret with the password of the bind |
| `system_type` | The system type of the bind, a maximum of 12 characters |
| `source_addr` | Necessary. The sender: a phone number in the E.164 format, a short code or an alphanumeric sender ID |
| `source_addr_ton`, `source_addr_npi` | The type of number and the numbering plan of the sender. The defaults: `1` and `1` for `+` and digits, `0` and `1` for digits only, `5` and `0` for other text. |
| `encoding` | The encoding of the text: `gsm7` (the default, `data_coding` 0), `latin1` (`data_coding` 3) or `ucs2` (`data_coding` 8) |

For each SMS, the connector connects to the SMSC, binds as a transmitter
(`bind_transmitter`), sends `submit_sm`, reads the response and unbinds. With `gsm7`,
it encodes the text in the GSM 7-bit default alphabet, one septet in each octet. Use
`latin1` if the default alphabet of the SMSC is ISO 8859-1. If the alphabet does not
have a character of the text, the connector uses UCS-2. A text that is longer than one
SMS goes into the TLV `message_payload`, and the SMSC divides it. The connector sets
no request for a delivery receipt (`registered_delivery` 0).

A connection without TLS (`"tls": false`) has these rules (record 0032, item 82):

- The connector sends only to an SMSC at a private, loopback, link-local or unique
  local address. The operator configuration `OATHID_OUTBOUND_ALLOWED_NETWORKS` must
  let OathID use that network. Other addresses are public, for example the shared
  address space `100.64.0.0/10`.
- `ca_pem` is not permitted.
- For an SMSC at a public address, the connector sends no PDU. The delivery stops
  with an error.
- The read of the tenant (`GET /admin/v1/tenants/{tenant_id}`) gives the warning
  `sms_smpp_plaintext` in `warnings`. When the server starts, it writes a warning
  with the tenant ID to its log.

> **CAUTION:** Without TLS, the system ID, the password of the bind and the messages
> go through the link as clear text. Use `"tls": false` only on a private link to the
> SMSC.

SMPP 3.4 permits a password of 8 characters. The connector sends a longer password, and
the SMSC does the check.

### sms.twilio

| Member | Content |
|---|---|
| `account_sid` | Necessary. The account SID (`AC` and 32 hexadecimal digits) |
| `auth_token` | Necessary. The name of the tenant secret with the auth token of the account |
| `from` | The sender: a phone number in the E.164 format, a short code or an alphanumeric sender ID |
| `messaging_service_sid` | The SID of a messaging service (`MG` and 32 hexadecimal digits). The service selects the sender. |

Give `from` or `messaging_service_sid`, not the two. The connector sends each message
to `https://api.twilio.com/2010-04-01/Accounts/{account_sid}/Messages.json`.

### Network rules

Each connector connects only to the host of its configuration (`sms.twilio`: only
`api.twilio.com`). These rules apply to each connection (record 0032, items 19 and 72):

- `sms.http` and `sms.twilio` use `https` only. In the `dev` role only, `sms.http` also
  accepts `http`.
- The connector refuses a loopback, link-local or private address, also after the DNS
  lookup. For a gateway or an SMSC in a private network, for example in an air gap,
  set the networks in the operator configuration `OATHID_OUTBOUND_ALLOWED_NETWORKS`
  (read [Permit outbound connections to private networks](outbound-networks.md)).
- `sms.http` does not follow redirects. The timeout of a request is 10 seconds. The
  timeout of the full SMPP session is 10 seconds.

If the delivery does not occur, the outbox worker sends the SMS again after a wait. Its
log has the cause, for example the HTTP status of the gateway, the SMPP status or the
error code of Twilio.

## 2. Select the regions that can get an SMS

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

## 3. Add an identity schema with a phone trait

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

## 4. Add the method to the flow definitions

Add `sms_code` to the methods of the flows `sign_in`, `registration` or
`verification`, with the schema of step 3:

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

- No log line and no metric contains a phone number, a code or the text of an SMS. An
  error of a connector does not copy the reply of the gateway, because the reply can
  contain the phone number.
- OathID removes the phone number, the text and the code of an SMS from the outbox
  after the delivery. If the delivery does not occur after the last try, OathID also
  removes them.
