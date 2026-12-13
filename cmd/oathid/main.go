// Command oathid is the OathId identity server.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/oathid/oathid/internal/config"
	"github.com/oathid/oathid/internal/server"
)

// The build sets these variables with -ldflags, for example
// -X main.version=0.1.0 -X main.commit=abc1234 -X main.date=2026-12-14T00:20:00Z.
var (
	version = "0.1.0-dev"
	commit  = "none"
	date    = "unknown"
)

const usage = `oathid is the OathId identity server.

Usage:
  oathid serve [--role=all|api|worker] [--seed-dev]   Run the server.
  oathid dev                                          Run the role "all" with the dev seed.
  oathid migrate up                                   Apply the database migrations.
  oathid admin bootstrap [--name=NAME]                Make the first owner API key and print it.
  oathid version                                      Print the version.

Environment:
  OATHID_DATABASE_URL     PostgreSQL URL
  OATHID_SMTP_URL         SMTP URL, for example smtp://mailpit:1025
  OATHID_MASTER_KEY_FILE  File with the 32-byte master key
  OATHID_PUBLIC_ADDR      Address of the public listener (default :8080)
  OATHID_ADMIN_ADDR       Address of the admin listener (default :8081)
  OATHID_DEV_ADMIN_KEY    Dev only: a fixed admin API key (oak_...)
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "oathid:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		fmt.Print(usage)
		return errors.New("no command")
	}
	cfg := config.FromEnv()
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
		return server.Run(ctx, cfg, version)
	case "dev":
		cfg.Role, cfg.SeedDev, cfg.Dev = config.RoleAll, true, true
		slog.Warn("dev role: do not use it in production")
		return server.Run(ctx, cfg, version)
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
		fmt.Println(key)
		return nil
	case "version", "--version":
		fmt.Printf("oathid %s (commit %s, built %s)\n", version, commit, date)
		return nil
	case "help", "--help", "-h":
		fmt.Print(usage)
		return nil
	default:
		fmt.Print(usage)
		return fmt.Errorf("unknown command %q", args[0])
	}
}
