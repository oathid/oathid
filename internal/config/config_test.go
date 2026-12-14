package config

import (
	"strings"
	"testing"
)

func TestRateLimitDefaults(t *testing.T) {
	for _, name := range []string{"OATHID_RATE_LIMIT_FLOW", "OATHID_RATE_LIMIT_OAUTH", "OATHID_RATE_LIMIT_ADMIN", "OATHID_RATE_LIMIT_WINDOW"} {
		t.Setenv(name, "")
	}
	cfg, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	want := RateLimits{Flow: 300, OAuth: 600, Admin: 1200, Window: 60}
	if cfg.RateLimits != want {
		t.Fatalf("rate limits %+v, want %+v", cfg.RateLimits, want)
	}
}

func TestRateLimitFromEnv(t *testing.T) {
	t.Setenv("OATHID_RATE_LIMIT_FLOW", "10")
	t.Setenv("OATHID_RATE_LIMIT_OAUTH", "0")
	t.Setenv("OATHID_RATE_LIMIT_ADMIN", " 50 ")
	t.Setenv("OATHID_RATE_LIMIT_WINDOW", "30")
	cfg, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	want := RateLimits{Flow: 10, OAuth: 0, Admin: 50, Window: 30}
	if cfg.RateLimits != want {
		t.Fatalf("rate limits %+v, want %+v", cfg.RateLimits, want)
	}
}

func TestRateLimitInvalid(t *testing.T) {
	for _, c := range []struct{ name, value string }{
		{"OATHID_RATE_LIMIT_FLOW", "-1"},
		{"OATHID_RATE_LIMIT_OAUTH", "many"},
		{"OATHID_RATE_LIMIT_ADMIN", "1.5"},
		{"OATHID_RATE_LIMIT_WINDOW", "0"},
		{"OATHID_RATE_LIMIT_WINDOW", "86401"},
		{"OATHID_RATE_LIMIT_WINDOW", "60s"},
	} {
		t.Run(c.name+"="+c.value, func(t *testing.T) {
			t.Setenv(c.name, c.value)
			_, err := FromEnv()
			if err == nil || !strings.Contains(err.Error(), c.name) {
				t.Fatalf("error %v", err)
			}
		})
	}
}
