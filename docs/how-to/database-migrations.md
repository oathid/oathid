# Apply the database migrations

The files in `migrations/` make the PostgreSQL schema of OathID. OathID applies the
files that are not applied at these times:

- At each start of the server (`oathid serve` and `oathid dev`)
- When you run `oathid migrate up`
- When you run `oathid admin bootstrap`

The table `schema_migrations` records each applied file: its version and the SHA-256
checksum of the file.

## The check of the applied files

Before OathID applies a file, it compares each row of `schema_migrations` with the
files of the release. OathID refuses the database in these cases:

| Cause in the error | Meaning |
|---|---|
| `the file changed` | The checksum of the file is not the recorded checksum. A fix changed the file after OathID applied it, or a newer release made the database. |
| `removed file` | A release removed the file of an applied version. Before release 1.0, a fix puts its change into the file that made the table. |
| `no file` | The release has no file for an applied version. A newer release applied it, or a release renamed the file. |
| `no checksum (applied by an earlier release)` | A release before the checksums applied the file. OathID cannot know if the file changed after that release. |

Then OathID applies no file, and the server does not start. The error names each file
and its cause.

If a newer release made the database (a `no file` or a `the file changed` cause), do not
remove the database. Run that release or a newer one. For each other cause, make a new
database.

## Make a new database

Before release 1.0, OathID has no upgrade path for a changed migration file. A fix
changes the file that made the table or the column, and it does not add a new file.
Thus a database from an earlier release can be incompatible with the new release.

> **Caution:** A new database has no data of the earlier database: no tenants, no
> identities, no API keys and no sessions. Keep a backup of the earlier database
> before you remove it.

1. Stop OathID.
2. Remove the database, or make a new database with a different name.
3. Set `OATHID_DATABASE_URL` to the new database.
4. Run `oathid migrate up`, or start the server.
5. Make the first API key again: `oathid admin bootstrap`.

With the development stack, remove the volumes:

```bash
docker compose -f deploy/compose.yaml down --volumes
```

## Upgrade and roll back

Before release 1.0, a release from 0.34.0 refuses the database of a newer release.
An earlier release stops with an SQL error. OathID gives no rolling upgrade across a
change of the migration files. Stop all replicas, and then start the new release.

For a rollback to an earlier release, use a backup of the database of that release.

> **Caution:** When an earlier release refuses the database of a newer release, do not
> remove that database. It has the data of the newer release. Run the newer release, or
> restore the backup of the earlier release.

## Find the releases that change a migration file

A release that changes an applied migration file is a breaking change. Its changelog
has an entry that tells you to make a new database. Read the changelog before you
upgrade.
