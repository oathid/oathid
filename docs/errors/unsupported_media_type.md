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
- A request to `POST /v1/links` has no `Content-Type`. This endpoint accepts only
  `application/json`, because this content type makes the browser send a CORS
  preflight.

## What to do

- Send the body as JSON with `Content-Type: application/json`.
