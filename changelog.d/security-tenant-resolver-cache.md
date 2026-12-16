- The tenant resolver of the public listener keeps only limited data in its cache:
  - A host or a `/t/{slug}` path segment that is not valid for a tenant gets no
    database query and no cache entry. The rules are the rules of the Admin API.
  - A host or a slug without a tenant stays in the cache for 10 seconds, with a
    maximum of 1024 entries.
  - The resolver removes the expired entries.
- The public and admin listeners refuse request headers that are larger than 64 KiB,
  with the status `431`. Before this change, the limit was 1 MiB.
