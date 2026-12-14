// Package config reads the configuration of the oathid process from the environment.
package config

import (
	"os"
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

	// Role is all, api or worker.
	Role string
	// SeedDev adds the dev tenant, the sample client and the dev admin key.
	SeedDev bool
	// Dev is the dev role: dev seed, codes on stdout if SMTP is not set, and a fixed
	// master key if no master key file is set.
	Dev bool
}

// FromEnv reads the environment.
func FromEnv() Config {
	return Config{
		DatabaseURL:    env("OATHID_DATABASE_URL", "postgres://oathid:oathid@localhost:5432/oathid?sslmode=disable"),
		SMTPURL:        env("OATHID_SMTP_URL", ""),
		MasterKeyFile:  env("OATHID_MASTER_KEY_FILE", ""),
		PublicAddr:     env("OATHID_PUBLIC_ADDR", ":8080"),
		AdminAddr:      env("OATHID_ADMIN_ADDR", ":8081"),
		DevAdminKey:    env("OATHID_DEV_ADMIN_KEY", ""),
		LogLevel:       env("OATHID_LOG_LEVEL", "info"),
		TrustedProxies: env("OATHID_TRUSTED_PROXIES", ""),
		Role:           RoleAll,
	}
}

func env(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}

// RunsAPI tells if the process serves the listeners.
func (c Config) RunsAPI() bool { return c.Role == RoleAll || c.Role == RoleAPI }

// RunsWorker tells if the process runs the worker.
func (c Config) RunsWorker() bool { return c.Role == RoleAll || c.Role == RoleWorker }
