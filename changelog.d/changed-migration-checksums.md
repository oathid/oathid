- OathID records the SHA-256 checksum of each applied migration file in the table
  `schema_migrations`. At each start, and in `oathid migrate up`, it compares the
  checksums with the files of the release. OathID does not start in these cases: a
  file changed, an applied migration has no file, or an applied migration has no
  checksum. The error names each file.
- Each database from an earlier release has no checksums. Make a new database for
  this release. The guide `docs/how-to/database-migrations.md` gives the steps.
