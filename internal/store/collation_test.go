package store_test

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestNoSentinelCursor makes sure that no query uses a sentinel string such as
// U+FFFF as a cursor. The order of such a string depends on the collation of the
// database: with the glibc collation of postgres:17 (Debian), each ID sorts after
// U+FFFF, and a newest-first list was empty. The integration tests find the same
// fault only on a database with that collation.
func TestNoSentinelCursor(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.ContainsRune(string(b), '￿') || strings.Contains(string(b), `￿`) {
			if f != "collation_test.go" {
				t.Errorf("%s has a sentinel cursor U+FFFF", f)
			}
		}
	}
}

// collateClause finds a COLLATE clause, for example `COLLATE "C"`.
var collateClause = regexp.MustCompile(`(?i)\bCOLLATE\s+("[^"]*"|[a-z0-9_.]+)`)

// plainColumn finds a column name, with optional qualifiers such as a table alias,
// at the end of the text before a COLLATE clause. A parameter, a quoted name, a cast
// or an expression in parentheses is not a plain column name.
var plainColumn = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_.:"$])(?:[a-z_][a-z0-9_]*\.)*([a-z_][a-z0-9_]*)\s+$`)

// isIDColumn tells if the name is the name of a text ID column. The rule is the rule
// of TestIDColumnsUseCollationC: id, kid, subject, or a name that ends with _id or _ids.
func isIDColumn(name string) bool {
	name = strings.ToLower(name)
	return name == "id" || name == "kid" || name == "subject" || strings.HasSuffix(name, "_id") ||
		strings.HasSuffix(name, "_ids")
}

// idCollations returns each COLLATE clause of src that is not directly after the name
// of a column that is not a text ID column. Each item has the expression before the
// clause and the clause.
func idCollations(src string) []string {
	var out []string
	for _, loc := range collateClause.FindAllStringIndex(src, -1) {
		before := src[max(0, loc[0]-64):loc[0]]
		if m := plainColumn.FindStringSubmatch(before); m != nil && !isIDColumn(m[1]) {
			continue
		}
		expr := ""
		if f := strings.Fields(before); len(f) > 0 {
			expr = f[len(f)-1] + " "
		}
		out = append(out, expr+src[loc[0]:loc[1]])
	}
	return out
}

// TestNoExplicitCollationOnIDColumns makes sure that no query of the store has an
// explicit collation on a text ID column (contract step of issue #8). Since
// migration 0003, each text ID column has the collation "C". The lists use the
// collation of the column: then the primary key index gives the byte order. An
// explicit COLLATE "C" is not necessary. With a different collation, the planner
// cannot use the index. An explicit collation is permitted only directly after the
// name of a column that is not a text ID column, for example identifiers.type.
func TestNoExplicitCollationOnIDColumns(t *testing.T) {
	// The check must find a fault.
	sample := `WHERE id COLLATE "C" > $1 ORDER BY t.id collate "C" DESC, cs.client_id COLLATE "default",
		tenant_ids COLLATE "C", id > $2 COLLATE "C", "id" COLLATE "C", id::text COLLATE "C", (i.id) COLLATE "C",
		type COLLATE "C", max(value COLLATE "C"), d.value COLLATE "C"`
	want := []string{`id COLLATE "C"`, `t.id collate "C"`, `cs.client_id COLLATE "default"`, `tenant_ids COLLATE "C"`,
		`$2 COLLATE "C"`, `"id" COLLATE "C"`, `id::text COLLATE "C"`, `(i.id) COLLATE "C"`}
	if got := idCollations(sample); !slices.Equal(got, want) {
		t.Fatalf("the check finds %q in the sample, want %q", got, want)
	}

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		for _, c := range idCollations(string(b)) {
			t.Errorf("%s: %s: remove the explicit collation, the text ID columns have the collation \"C\"", f, c)
		}
	}
	if checked == 0 {
		t.Fatal("no source file of the store found")
	}
}
