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

## Preview 3: contract part A

The `redirect` node and the credential types `password` and `connection`.

- POST /v1/flows added `#/components/schemas/RedirectNode` to the `step/anyOf[#/components/schemas/Step]/nodes/items` response property `oneOf` list for the response status `201`
- GET /v1/flows/{flow_id} added `#/components/schemas/RedirectNode` to the `step/anyOf[#/components/schemas/Step]/nodes/items` response property `oneOf` list for the response status `200`
- POST /v1/flows/{flow_id}/submit added `#/components/schemas/RedirectNode` to the `step/anyOf[#/components/schemas/Step]/nodes/items` response property `oneOf` list for the response status `200`
- POST /v1/flows/{flow_id}/submit added `#/components/schemas/RedirectNode` to the `step/anyOf[#/components/schemas/Step]/nodes/items` response property `oneOf` list for the response status `400`
- GET /tenants/{tenant_id}/identities/{identity_id}/credentials added the new `connection` enum value to the `data/items/type` response property for the response status `200`
- GET /tenants/{tenant_id}/identities/{identity_id}/credentials added the new `password` enum value to the `data/items/type` response property for the response status `200`

## Preview 3: module_config value can be null in a merge patch

A response never gives `null` for the configuration of a slot. Only a merge patch sends it.

- GET /tenants the response property `data/items/settings/module_config/additionalProperties` became nullable for the status `200`
- POST /tenants the response property `settings/module_config/additionalProperties` became nullable for the status `201`
- GET /tenants/{tenant_id} the response property `settings/module_config/additionalProperties` became nullable for the status `200`
- PATCH /tenants/{tenant_id} the response property `settings/module_config/additionalProperties` became nullable for the status `200`
