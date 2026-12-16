- The tenant resolver of the public listener keeps only limited data in its cache:
  - A host or a `/t/{slug}` path segment that is not valid for a tenant gets no
    database query and no cache entry. The rules are the rules of the Admin API.
  - A host or a slug without a tenant stays in the cache for 10 seconds. The cache
    keeps a maximum of 1024 of these entries.
  - The resolver removes the expired entries.
  - Concurrent requests for the same host or slug make one database query.
- At the start, OathID writes a warning for each tenant with a domain that is not a
  valid host in lower case. The tenant resolver does not find such a tenant by its
  host.
