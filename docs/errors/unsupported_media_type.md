# unsupported_media_type

| Item | Value |
|---|---|
| HTTP status | 415 |
| Title | The media type of the request is not supported. |
| Type | `https://docs.oathid.dev/errors/unsupported_media_type` |

## Meaning

The `Content-Type` of the request is not a media type that the endpoint accepts.

## Causes

- The request does not use `application/json`.

## What to do

- Send the body as JSON with `Content-Type: application/json`.
