- The changes of the fixes to the database schema are in the migration files that made
  the tables. The release has no migration files 0002, 0003, 0008, 0009, 0011 and
  0015. The schema of a new database does not change, except for two items. The
  constraint `identifiers_source_check` is valid, and the two indexes of the clients
  are new.
- OathID refuses each database of an earlier release. Make a new database for this
  release. The guide `docs/how-to/database-migrations.md` gives the steps.
