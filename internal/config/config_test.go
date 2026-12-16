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

// TestOutboundNetworks: OATHID_OUTBOUND_ALLOWED_NETWORKS gives the permitted
// networks of the outbound rule. The previous name OATHID_UPSTREAM_ALLOWED_NETWORKS
// has no effect.
func TestOutboundNetworks(t *testing.T) {
	t.Setenv("OATHID_OUTBOUND_ALLOWED_NETWORKS", " 10.0.0.0/8 ")
	t.Setenv("OATHID_UPSTREAM_ALLOWED_NETWORKS", "192.168.0.0/16")
	cfg, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OutboundAllowedNetworks != "10.0.0.0/8" {
		t.Fatalf("networks %q", cfg.OutboundAllowedNetworks)
	}
	t.Setenv("OATHID_OUTBOUND_ALLOWED_NETWORKS", "")
	if cfg, err = FromEnv(); err != nil || cfg.OutboundAllowedNetworks != "" {
		t.Fatalf("networks %q, err %v: the previous name must have no effect", cfg.OutboundAllowedNetworks, err)
	}
}
