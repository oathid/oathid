package server

import (
	"testing"

	"github.com/oathid/oathid/internal/config"
)

// TestOnlyDevPrintsCodes makes sure that only the dev role without SMTP prints
// emails (and thus codes) on stdout. The serve roles never print codes.
func TestOnlyDevPrintsCodes(t *testing.T) {
	cases := []struct {
		name string
		cfg  config.Config
		want bool
	}{
		{"dev without SMTP", config.Config{Role: config.RoleAll, Dev: true, SeedDev: true}, true},
		{"dev with SMTP", config.Config{Role: config.RoleAll, Dev: true, SeedDev: true, SMTPURL: "smtp://mailpit:1025"}, false},
		{"serve all with the dev seed", config.Config{Role: config.RoleAll, SeedDev: true}, false},
		{"serve all", config.Config{Role: config.RoleAll}, false},
		{"serve worker", config.Config{Role: config.RoleWorker}, false},
		{"serve api", config.Config{Role: config.RoleAPI}, false},
	}
	for _, c := range cases {
		if got := consoleEmail(c.cfg); got != c.want {
			t.Errorf("%s: console email %v, want %v", c.name, got, c.want)
		}
	}
}
