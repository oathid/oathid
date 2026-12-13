package store_test

import (
	"os"
	"path/filepath"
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
