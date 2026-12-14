# Accepted API changes since the last release

The CI job `openapi` uses oasdiff to compare the OpenAPI documents with the
documents of the last release tag. For a response, oasdiff reports a new enum value or
a new `oneOf` member as an error.

The API design lets these changes occur in one major version. Clients must ignore
unknown values. A new value occurs only when a client uses the feature that has it.

Each line in the list names one accepted change: the method, the path and the text of
the change from oasdiff (`--format singleline`). The job gives this file to oasdiff
with `--err-ignore`. After a release, the lines of that release have no effect. Remove
them in the next change of this file.

Make the lines with this command:

```sh
go run github.com/oasdiff/oasdiff@v1.43.0 breaking --format singleline <base> <new> |
  sed -E 's/^error at [^,]*, in API //; s/ \[[a-z-]+\]\..*$//; s/^/- /'
```

## Preview 2: new flow types, the image node and the result signed_out

- POST /v1/flows added the new `logout` enum value to the `type` response property for the response status `201`
- POST /v1/flows added the new `recovery` enum value to the `type` response property for the response status `201`
- POST /v1/flows added the new `settings` enum value to the `type` response property for the response status `201`
- POST /v1/flows added the new `step_up` enum value to the `type` response property for the response status `201`
- POST /v1/flows added `#/components/schemas/ImageNode` to the `step/anyOf[#/components/schemas/Step]/nodes/items` response property `oneOf` list for the response status `201`
- POST /v1/flows added `#/components/schemas/SignedOutResult` to the `result/anyOf[#/components/schemas/Result]` response property `oneOf` list for the response status `201`
- GET /v1/flows/{flow_id} added the new `logout` enum value to the `type` response property for the response status `200`
- GET /v1/flows/{flow_id} added the new `recovery` enum value to the `type` response property for the response status `200`
- GET /v1/flows/{flow_id} added the new `settings` enum value to the `type` response property for the response status `200`
- GET /v1/flows/{flow_id} added the new `step_up` enum value to the `type` response property for the response status `200`
- GET /v1/flows/{flow_id} added `#/components/schemas/ImageNode` to the `step/anyOf[#/components/schemas/Step]/nodes/items` response property `oneOf` list for the response status `200`
- GET /v1/flows/{flow_id} added `#/components/schemas/SignedOutResult` to the `result/anyOf[#/components/schemas/Result]` response property `oneOf` list for the response status `200`
- POST /v1/flows/{flow_id}/submit added the new `logout` enum value to the `type` response property for the response status `200`
- POST /v1/flows/{flow_id}/submit added the new `logout` enum value to the `type` response property for the response status `400`
- POST /v1/flows/{flow_id}/submit added the new `recovery` enum value to the `type` response property for the response status `200`
- POST /v1/flows/{flow_id}/submit added the new `recovery` enum value to the `type` response property for the response status `400`
- POST /v1/flows/{flow_id}/submit added the new `settings` enum value to the `type` response property for the response status `200`
- POST /v1/flows/{flow_id}/submit added the new `settings` enum value to the `type` response property for the response status `400`
- POST /v1/flows/{flow_id}/submit added the new `step_up` enum value to the `type` response property for the response status `200`
- POST /v1/flows/{flow_id}/submit added the new `step_up` enum value to the `type` response property for the response status `400`
- POST /v1/flows/{flow_id}/submit added `#/components/schemas/ImageNode` to the `step/anyOf[#/components/schemas/Step]/nodes/items` response property `oneOf` list for the response status `200`
- POST /v1/flows/{flow_id}/submit added `#/components/schemas/ImageNode` to the `step/anyOf[#/components/schemas/Step]/nodes/items` response property `oneOf` list for the response status `400`
- POST /v1/flows/{flow_id}/submit added `#/components/schemas/SignedOutResult` to the `result/anyOf[#/components/schemas/Result]` response property `oneOf` list for the response status `200`
- POST /v1/flows/{flow_id}/submit added `#/components/schemas/SignedOutResult` to the `result/anyOf[#/components/schemas/Result]` response property `oneOf` list for the response status `400`

## Preview 2: ES256 for each client

- GET /tenants/{tenant_id}/keys added the new `ES256` enum value to the `data/items/alg` response property for the response status `200`
- POST /tenants/{tenant_id}/keys/rotate added the new `ES256` enum value to the `data/items/alg` response property for the response status `200`

## Preview 2: credential types

- GET /tenants/{tenant_id}/identities/{identity_id}/credentials added the new `recovery_codes` enum value to the `data/items/type` response property for the response status `200`
- GET /tenants/{tenant_id}/identities/{identity_id}/credentials added the new `security_key` enum value to the `data/items/type` response property for the response status `200`
- GET /tenants/{tenant_id}/identities/{identity_id}/credentials added the new `totp` enum value to the `data/items/type` response property for the response status `200`
