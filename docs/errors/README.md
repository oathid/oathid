# Error codes

Each problem (RFC 9457) of OathID has a stable `code`. Each code has a page here. The `type` URL of a problem is `https://docs.oathid.dev/errors/{code}`.

| Code | HTTP status | Title |
|---|---|---|
| [`invalid_request`](invalid_request.md) | 400 | The request is not correct. |
| [`validation_failed`](validation_failed.md) | 400 | One or more fields are not correct. |
| [`invalid_client`](invalid_client.md) | 400 | The client is not known or not permitted. |
| [`invalid_return_to`](invalid_return_to.md) | 400 | The return URL is not permitted for the client. |
| [`pkce_required`](pkce_required.md) | 400 | The request must contain a PKCE code challenge with the method S256. |
| [`unauthenticated`](unauthenticated.md) | 401 | The request has no valid credentials. |
| [`forbidden`](forbidden.md) | 403 | The credentials do not let the client do this operation. |
| [`csrf_invalid`](csrf_invalid.md) | 403 | The CSRF token of the flow is missing or not correct. |
| [`first_party_required`](first_party_required.md) | 403 | Only a first-party client can start a native flow. |
| [`flow_disabled`](flow_disabled.md) | 403 | The tenant does not let clients use this flow type. |
| [`not_found`](not_found.md) | 404 | The resource does not exist. |
| [`method_not_allowed`](method_not_allowed.md) | 405 | The resource does not accept this HTTP method. |
| [`step_mismatch`](step_mismatch.md) | 409 | The step is not the current step of the flow. |
| [`flow_not_active`](flow_not_active.md) | 409 | The flow is completed or failed. |
| [`identifier_taken`](identifier_taken.md) | 409 | The identifier is already in use. |
| [`conflict`](conflict.md) | 409 | The state of the resource does not let the client do this operation. |
| [`flow_expired`](flow_expired.md) | 410 | The flow expired. |
| [`precondition_failed`](precondition_failed.md) | 412 | The resource changed. Read it again. |
| [`payload_too_large`](payload_too_large.md) | 413 | The request body is larger than the maximum of the endpoint. |
| [`unsupported_media_type`](unsupported_media_type.md) | 415 | The media type of the request is not supported. |
| [`idempotency_key_reused`](idempotency_key_reused.md) | 422 | The idempotency key was used with a different request. |
| [`precondition_required`](precondition_required.md) | 428 | The request must send the If-Match header. |
| [`rate_limited`](rate_limited.md) | 429 | Too many requests. Try again after some time. |
| [`internal_error`](internal_error.md) | 500 | An internal error occurred. |
| [`service_unavailable`](service_unavailable.md) | 503 | The service is not available at this time. |
| [`consent_not_supported`](consent_not_supported.md) | 403 | Only a first-party client can get an authorization code, because release 0.1 has no consent screen. |
| [`email_code_locked`](email_code_locked.md) | 429 | Too many incorrect codes for this email address. Sign in with a passkey, or try again after some time. |
| [`reauthentication_required`](reauthentication_required.md) | 403 | The session must have a more recent sign-in for this operation. |
