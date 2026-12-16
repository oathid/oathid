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
- A color pair of a theme does not have the contrast of WCAG 2.2 level AA. The field
  error has the code `contrast_too_low` and these members: `scheme` (`light` or `dark`),
  `pair` (the foreground token and the background token), `ratio` (the contrast ratio
  of the pair, with two decimals) and `required` (the necessary ratio). Text needs
  4.5. The border of an input and the focus ring need 3.
- A color token of a theme is not in the form `#rgb` or `#rrggbb`. The field error has
  the code `color_format`.
- A module of `settings.modules` of a tenant is not in the binary, or it does not
  implement the interface of its slot. The
  [interface catalog](../reference/interface-catalog.md) gives the codes of the field
  errors.
- A connection has no button and no email domain: `button` is `false` and `domains`
  is empty. The field error has the pointer `/button` and the code `invalid`.
- An item of `domains` of a connection is not a valid domain name (code `invalid`),
  or it occurs two times in the list (code `duplicate`). A connection has a maximum
  of 100 domains (code `max_items`).
- An update of a connection changes a member that does not change. The field error
  has the code `not_permitted`. The type and the preset never change. A connection
  with accounts also keeps its issuer, and the scheme and the host of its token
  endpoint and its userinfo endpoint.
- A configuration of `settings.module_config` of a tenant does not agree with the
  configuration schema of the module of its slot. The pointer of the field error gives
  the location in the configuration, for example
  `/settings/module_config/sms.provider/region`.

## What to do

- Read each item of `errors`. The `pointer` member is a JSON Pointer to the field.
- For `contrast_too_low`, change one of the two colors of the pair until the ratio is
  equal to `required` or more.
- Correct the fields and send the request again.
