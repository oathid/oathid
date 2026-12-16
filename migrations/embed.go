// Package migrations holds the SQL migrations of OathID. The store applies them in
// the sequence of their file names. The numbers can have gaps. The store applies each
// migration in one transaction, and records its version and the SHA-256 checksum of
// the file in the same transaction.
//
// Before release 1.0, OathID keeps no compatibility with the schema of an earlier
// release:
//
//   - Add a migration file only for a new feature.
//   - A fix changes the migration file that made the table or the column. It adds
//     no new file.
//   - The store refuses a database with a changed or removed applied file, or with an
//     applied file without a checksum. Then the operator makes a new database.
//
// A migration file for a feature runs on the database of an earlier release, in one
// transaction. A new index on a large table of that database blocks the writes to the
// table during the build. Thus such a file does not add an index to a large table of
// an earlier release. If it must, the operator gets a documented step.
package migrations

import "embed"

// FS holds the migration files.
//
//go:embed *.sql
var FS embed.FS
