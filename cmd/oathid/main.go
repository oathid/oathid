// Command oathid is the OathID identity server. The package oathidcmd has the
// command line.
package main

import "github.com/oathid/oathid/oathidcmd"

// The build sets these variables with -ldflags, for example
// -X main.version=0.1.0 -X main.commit=abc1234 -X main.date=2026-12-14T00:20:00Z.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	oathidcmd.Main(oathidcmd.BuildInfo{Version: version, Commit: commit, Date: date})
}
