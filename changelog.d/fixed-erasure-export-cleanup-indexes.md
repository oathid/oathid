- The account deletion, the data export and the cleanup of the expired rows use new
  indexes. Thus they stay fast on a tenant with many identities. Migration 0008 builds
  these indexes with `CREATE INDEX CONCURRENTLY`. The build does not lock the tables
  for writes: the queries and the writes continue during the build. On a large table,
  the build can take a long time. If the build stops, the next run of the migrations
  builds the index again.
- A process of the previous release can start during the build of migration 0008.
  Then PostgreSQL can stop the build or that process with a deadlock error (SQLSTATE
  40P01). In this case, apply the migrations again.
