- OathID reads the result of a hook only with the exact member names of its JSON
  Schema in `api/openapi/hooks.yaml`. OathID ignores a member with a different
  letter case, for example `ACTION` or `Message`.
