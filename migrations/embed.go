// Package migrations holds the SQL migrations of OathID. The store applies them in
// the sequence of their file names. Migrations follow the expand-and-contract method.
//
// The store applies each migration in one transaction, and records it in the same
// transaction. A migration that builds an index on a table with data must not lock
// the table for writes. Then it uses CREATE INDEX CONCURRENTLY, and PostgreSQL cannot
// run that statement in a transaction. Such a migration has this first line:
//
//	-- oathid:no-transaction
//
// For a migration with this marker, the store obeys these rules:
//
//   - The migration can contain only CREATE [UNIQUE] INDEX CONCURRENTLY IF NOT
//     EXISTS statements. The index name is a lowercase name without quotes and
//     without a schema. The store refuses a different statement before it runs a
//     statement of the file. Thus each statement can run again.
//   - The store runs one statement at a time, without a transaction. It records the
//     migration only after all statements pass. After a failure, the next run starts
//     again at the first statement, and IF NOT EXISTS skips the indexes that exist.
//   - After a build stops, the index stays, and it is invalid. Before each
//     statement, the store drops an invalid index with the name of the statement.
//     Then the statement builds the index again.
//   - The store finds the statements at each semicolon that is not in a comment, a
//     string constant or a quoted identifier. Do not use dollar quotes or escape
//     string constants (E'...').
package migrations

import "embed"

// FS holds the migration files.
//
//go:embed *.sql
var FS embed.FS
