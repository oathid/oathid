// Package migrations holds the SQL migrations of OathId. The store applies them in
// the sequence of their file names. Migrations follow the expand-and-contract method.
package migrations

import "embed"

// FS holds the migration files.
//
//go:embed *.sql
var FS embed.FS
