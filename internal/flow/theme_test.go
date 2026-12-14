package flow

import (
	"testing"

	"github.com/oathid/oathid/internal/theme"
)

// TestBuiltinThemeContrast makes sure that the built-in theme passes the contrast
// check of the Admin API.
func TestBuiltinThemeContrast(t *testing.T) {
	doc := builtinTheme()
	if errs := theme.Check(doc.Tokens, doc.TokensDark); len(errs) != 0 {
		t.Fatalf("the built-in theme fails the contrast check: %+v", errs)
	}
}
