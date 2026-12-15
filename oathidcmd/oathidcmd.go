// Package oathidcmd is the command line of the OathID identity server. The command
// cmd/oathid calls Main. A custom binary from "oathid build" also calls Main, and
// imports the packages of its modules (record 0011).
package oathidcmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/oathid/oathid/internal/config"
	"github.com/oathid/oathid/internal/server"
	"github.com/oathid/oathid/internal/telemetry"
)

// CorePath is the Go module path of the OathID core.
const CorePath = "github.com/oathid/oathid"

// BuildInfo identifies the binary. The command cmd/oathid gets the values from
// -ldflags, for example -X main.version=0.1.0 -X main.commit=abc1234
// -X main.date=2026-12-14T00:20:00Z. An empty value gives the default: "dev",
// "none" or "unknown".
type BuildInfo struct {
	Version string
	Commit  string
	Date    string
}

const usage = `oathid is the OathID identity server.

Usage:
  oathid serve [--role=all|api|worker] [--seed-dev]   Run the server.
  oathid dev                                          Run the role "all" with the dev seed.
  oathid migrate up                                   Apply the database migrations.
  oathid admin bootstrap [--name=NAME]                Make the first owner API key and print it.
  oathid build [--oathid=VERSION] [--with=MODULE]... [--output=FILE]
                                                      Make a custom binary with more modules.
  oathid intel keygen --out PREFIX                    Make a key pair for intelligence bundles.
  oathid intel build --type breached_passwords --in FILE --key FILE --out FILE
                                                      Make a signed intelligence bundle.
  oathid version                                      Print the version and the modules.

Environment:
  OATHID_DATABASE_URL     PostgreSQL URL
  OATHID_SMTP_URL         SMTP URL, for example smtp://mailpit:1025
  OATHID_MASTER_KEY_FILE  File with the 32-byte master key
  OATHID_PUBLIC_ADDR      Address of the public listener (default :8080)
  OATHID_ADMIN_ADDR       Address of the admin listener (default :8081)
  OATHID_DEV_ADMIN_KEY    Dev only: a fixed admin API key (oak_...)
  OATHID_LOG_LEVEL        debug, info, warn or error (default info)

Intelligence bundles (serve and dev):
  OATHID_INTEL_DIR          Directory of the bundles. The server examines and loads them
                            in the background at the start.
  OATHID_INTEL_PUBLIC_KEYS  Comma-separated list of the public key files of intel keygen

Rate limits (requests in one window, 0 removes the limit):
  OATHID_RATE_LIMIT_FLOW    Flow API, for each tenant and client address (default 300)
  OATHID_RATE_LIMIT_OAUTH   OAuth endpoints (not discovery and JWKS), the same key (default 600)
  OATHID_RATE_LIMIT_ADMIN   Admin API, for each API key (default 1200)
  OATHID_RATE_LIMIT_WINDOW  The window in seconds, from 1 to 86400 (default 60)

Telemetry (serve and dev):
  The admin listener serves Prometheus metrics at /metrics.
  OTEL_EXPORTER_OTLP_ENDPOINT         Send traces with OTLP over HTTP to this URL
  OTEL_EXPORTER_OTLP_TRACES_ENDPOINT  The same, for traces only
  OTEL_SERVICE_NAME                   Service name of the traces (default oathid)
  OTEL_RESOURCE_ATTRIBUTES            More resource attributes, key=value,...
  OTEL_TRACES_SAMPLER                 Sampler, for example parentbased_traceidratio
`

// Main runs the command line with the arguments of the process, and exits if the
// command fails.
func Main(b BuildInfo) {
	if err := run(b.resolve(), os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "oathid:", err)
		os.Exit(1)
	}
}

// resolve sets the defaults. A binary without -ldflags gets the version of the core
// module from the build information, if it has one (coreVersion).
func (b BuildInfo) resolve() BuildInfo {
	if b.Version == "" || b.Version == "dev" {
		b.Version = "dev"
		if bi, ok := debug.ReadBuildInfo(); ok {
			b.Version = coreVersion(bi)
		}
	}
	if b.Commit == "" {
		b.Commit = "none"
	}
	if b.Date == "" {
		b.Date = "unknown"
	}
	return b
}

// coreVersion returns the version of the core module without the "v", or "dev":
//
//   - A custom binary from "oathid build": the version of the core, a dependency of
//     the main module. A core in a local folder (a replacement) gives "dev".
//   - "go install github.com/oathid/oathid/cmd/oathid@v1.4.0": the version of the
//     main module. This build has no data of a version control system.
//   - A build in a git checkout gives "dev", also at a release tag.
func coreVersion(bi *debug.BuildInfo) string {
	if bi.Main.Path == CorePath {
		for _, s := range bi.Settings {
			if s.Key == "vcs" || strings.HasPrefix(s.Key, "vcs.") {
				return "dev"
			}
		}
		if v := bi.Main.Version; v != "" && v != "(devel)" {
			return strings.TrimPrefix(v, "v")
		}
		return "dev"
	}
	for _, d := range bi.Deps {
		if d.Path == CorePath && d.Replace == nil && d.Version != "" {
			return strings.TrimPrefix(d.Version, "v")
		}
	}
	return "dev"
}

func run(b BuildInfo, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stdout, usage)
		return errors.New("no command")
	}
	// These commands do not use the configuration of the server.
	switch args[0] {
	case "version", "--version":
		return printVersion(stdout, b)
	case "build":
		return runBuild(b, args[1:], stdout, stderr)
	case "intel":
		return runIntel(args[1:], stdout, stderr)
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usage)
		return nil
	}
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	server.SetupLogging(cfg.LogLevel)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch args[0] {
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ContinueOnError)
		role := fs.String("role", config.RoleAll, "all, api or worker")
		seed := fs.Bool("seed-dev", false, "add the dev tenant, the sample client and the dev admin key")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		switch *role {
		case config.RoleAll, config.RoleAPI, config.RoleWorker:
		default:
			return fmt.Errorf("unknown role %q: use all, api or worker", *role)
		}
		cfg.Role, cfg.SeedDev = *role, *seed
		return serve(ctx, cfg, b)
	case "dev":
		cfg.Role, cfg.SeedDev, cfg.Dev = config.RoleAll, true, true
		slog.WarnContext(ctx, "dev role: do not use it in production")
		return serve(ctx, cfg, b)
	case "migrate":
		if len(args) < 2 || args[1] != "up" {
			return errors.New("usage: oathid migrate up")
		}
		return server.MigrateUp(ctx, cfg)
	case "admin":
		if len(args) < 2 || args[1] != "bootstrap" {
			return errors.New("usage: oathid admin bootstrap [--name=NAME]")
		}
		fs := flag.NewFlagSet("bootstrap", flag.ContinueOnError)
		name := fs.String("name", "Bootstrap owner key", "the name of the API key")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		key, err := server.Bootstrap(ctx, cfg, *name)
		if err != nil {
			return err
		}
		fmt.Fprintln(stdout, key)
		return nil
	default:
		fmt.Fprint(stdout, usage)
		return fmt.Errorf("unknown command %q", args[0])
	}
}

// serve starts the telemetry, runs the server until ctx ends and then stops the
// telemetry.
func serve(ctx context.Context, cfg config.Config, b BuildInfo) error {
	shutdown, err := telemetry.Setup(ctx, b.Version)
	if err != nil {
		return fmt.Errorf("telemetry: %w", err)
	}
	err = server.Run(ctx, cfg, server.BuildInfo{Version: b.Version, Commit: b.Commit, Date: b.Date})
	stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if serr := shutdown(stop); serr != nil {
		slog.WarnContext(ctx, "telemetry shutdown", "err", serr)
	}
	return err
}
