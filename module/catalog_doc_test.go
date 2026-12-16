package module_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/oathid/oathid/module"
)

// cells returns the cells of each row of the Markdown tables of the page, by the
// text of the first cell.
func cells(page string) map[string][][]string {
	out := map[string][][]string{}
	for _, line := range strings.Split(page, "\n") {
		if !strings.HasPrefix(line, "| ") {
			continue
		}
		var row []string
		for _, c := range strings.Split(strings.Trim(line, "|"), "|") {
			row = append(row, strings.TrimSpace(c))
		}
		out[row[0]] = append(out[row[0]], row)
	}
	return out
}

func code(s string) string { return "`" + s + "`" }

func orNone(s string) string {
	if s == "" {
		return "None"
	}
	return code(s)
}

// The page docs/reference/interface-catalog.md lists each interface of the catalog
// with its version, its slot and its built-in module.
func TestCatalogPage(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "docs", "reference", "interface-catalog.md"))
	if err != nil {
		t.Fatal(err)
	}
	rows := cells(string(raw))
	pkgs := map[string]string{
		"keys.Driver/v1":            "github.com/oathid/oathid/ext/keys",
		"intelligence.Source/v1":    "github.com/oathid/oathid/ext/intelligence",
		"audit.Sink/v1":             "github.com/oathid/oathid/ext/audit",
		"replication.Replicator/v1": "github.com/oathid/oathid/ext/replication",
		"email.Sender/v1":           "github.com/oathid/oathid/ext/email",
		"sms.Sender/v1":             "github.com/oathid/oathid/ext/sms",
		"social.Provider/v1":        "github.com/oathid/oathid/ext/social",
		"directory.Directory/v1":    "github.com/oathid/oathid/ext/directory",
	}
	for _, i := range module.Interfaces() {
		status := "Current"
		if i.Deprecated != "" {
			status = "Deprecated"
		}
		want := []string{code(i.ID), code(pkgs[i.ID]), i.Since.String(), orNone(i.Slot), orNone(i.Builtin), status}
		found := false
		for _, row := range rows[code(i.ID)] {
			if strings.Join(row, "|") == strings.Join(want, "|") {
				found = true
			}
		}
		if !found {
			t.Errorf("the table of the interfaces has no row %q", strings.Join(want, " | "))
		}
		if !strings.Contains(string(raw), "### "+i.ID+"\n") {
			t.Errorf("the page has no section for %s", i.ID)
		}
	}
	for _, slot := range module.Slots() {
		if len(rows[code(slot)]) == 0 {
			t.Errorf("the table of the slots has no row for %s", slot)
		}
	}
	if len(rows[module.CoreAPI().String()]) == 0 {
		t.Errorf("the table of the core API versions has no row for %s", module.CoreAPI())
	}
}
