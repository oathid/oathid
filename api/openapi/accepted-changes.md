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

## Preview 3: the role support_agent reads only a summary of a tenant

An owner ruling decreases the data that the role `support_agent` reads. For this
role, the list of tenants gives a `TenantSummary` for each tenant. The other roles get
a `Tenant` as before. A `TenantSummary` has no member outside its properties. A
`Tenant` has members in `required` that a `TenantSummary` does not have. Thus each
item agrees with exactly one member of `oneOf`.

- GET /tenants added `#/components/schemas/Tenant, #/components/schemas/TenantSummary` to the `data/items` response property `oneOf` list for the response status `200`
