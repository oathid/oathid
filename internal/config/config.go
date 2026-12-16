// Package config reads the configuration of the oathid process from the environment.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// The roles of a process.
const (
	RoleAll    = "all"
	RoleAPI    = "api"
	RoleWorker = "worker"
)

// Config is the configuration of one process.
type Config struct {
	DatabaseURL   string
	SMTPURL       string
	MasterKeyFile string
	PublicAddr    string
	AdminAddr     string
	DevAdminKey   string
	LogLevel      string
	// TrustedProxies is the comma-separated list of the CIDR prefixes of the
	// proxies that can set X-Forwarded-For. Empty: OathID ignores X-Forwarded-For.
	TrustedProxies string
	// OutboundAllowedNetworks is the list of the CIDR prefixes of the networks that
	// the outbound rule permits, for example the network of a hook server or of an
	// internal identity provider (OATHID_OUTBOUND_ALLOWED_NETWORKS). Empty: OathID
	// calls no loopback, private or other special address. The metadata addresses
	// of the clouds stay blocked (package outbound).
	OutboundAllowedNetworks string

	// IntelDir is the directory of the intelligence bundles. Empty: no bundles.
	IntelDir string
	// IntelPublicKeys is the comma-separated list of the files with the public keys
	// of the bundles.
	IntelPublicKeys string

	// RateLimits are the rate limits of the listeners.
	RateLimits RateLimits

	// Role is all, api or worker.
	Role string
	// SeedDev adds the dev tenant, the sample client and the dev admin key.
	SeedDev bool
	// Dev is the dev role: dev seed, codes on stdout if SMTP is not set, and a fixed
	// master key if no master key file is set.
	Dev bool
}

// RateLimits are the rate limits of the process. Each quota is a number of
// requests in one window. The values do not change at runtime, and the risk engine
// does not use them. A quota of 0 turns that limit off. The zero value has no limits.
type RateLimits struct {
	// Flow is the quota of the Flow API (/v1), for each tenant and client address.
	Flow int
	// OAuth is the quota of the authorize, token, userinfo, revocation and end
	// session endpoints, for each tenant and client address.
	OAuth int
	// Admin is the quota of the Admin API, for each API key.
	Admin int
	// Window is the window of all quotas, in seconds.
	Window int
}

// The default rate limits.
const (
	DefaultRateLimitFlow   = 300
	DefaultRateLimitOAuth  = 600
	DefaultRateLimitAdmin  = 1200
	DefaultRateLimitWindow = 60
	// maxRateLimitWindow is the longest window: one day.
	maxRateLimitWindow = 86400
)

// FromEnv reads the environment. It returns an error if a value is not valid.
func FromEnv() (Config, error) {
	cfg := Config{
		DatabaseURL:    env("OATHID_DATABASE_URL", "postgres://oathid:oathid@localhost:5432/oathid?sslmode=disable"),
		SMTPURL:        env("OATHID_SMTP_URL", ""),
		MasterKeyFile:  env("OATHID_MASTER_KEY_FILE", ""),
		PublicAddr:     env("OATHID_PUBLIC_ADDR", ":8080"),
		AdminAddr:      env("OATHID_ADMIN_ADDR", ":8081"),
		DevAdminKey:    env("OATHID_DEV_ADMIN_KEY", ""),
		LogLevel:       env("OATHID_LOG_LEVEL", "info"),
		TrustedProxies: env("OATHID_TRUSTED_PROXIES", ""),

		OutboundAllowedNetworks: env("OATHID_OUTBOUND_ALLOWED_NETWORKS", ""),
		Role:                    RoleAll,
	}
	var err error
	cfg.IntelDir = env("OATHID_INTEL_DIR", "")
	cfg.IntelPublicKeys = env("OATHID_INTEL_PUBLIC_KEYS", "")
	rl := &cfg.RateLimits
	for _, v := range []struct {
		name        string
		def, lo, hi int
		dst         *int
	}{
		{"OATHID_RATE_LIMIT_FLOW", DefaultRateLimitFlow, 0, 0, &rl.Flow},
		{"OATHID_RATE_LIMIT_OAUTH", DefaultRateLimitOAuth, 0, 0, &rl.OAuth},
		{"OATHID_RATE_LIMIT_ADMIN", DefaultRateLimitAdmin, 0, 0, &rl.Admin},
		{"OATHID_RATE_LIMIT_WINDOW", DefaultRateLimitWindow, 1, maxRateLimitWindow, &rl.Window},
	} {
		if *v.dst, err = envInt(v.name, v.def, v.lo, v.hi); err != nil {
			return Config{}, err
		}
	}
	return cfg, nil
}

func env(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}

// envInt reads an integer from lo to hi. A hi of 0 means no maximum.
func envInt(name string, def, lo, hi int) (int, error) {
	raw := env(name, "")
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < lo || (hi > 0 && n > hi) {
		if hi > 0 {
			return 0, fmt.Errorf("%s: %q is not an integer from %d to %d", name, raw, lo, hi)
		}
		return 0, fmt.Errorf("%s: %q is not an integer of %d or more", name, raw, lo)
	}
	return n, nil
}

// RunsAPI tells if the process serves the listeners.
func (c Config) RunsAPI() bool { return c.Role == RoleAll || c.Role == RoleAPI }

// RunsWorker tells if the process runs the worker.
func (c Config) RunsWorker() bool { return c.Role == RoleAll || c.Role == RoleWorker }
