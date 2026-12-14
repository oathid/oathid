// Command driver runs the OpenID conformance suite against oathid without a
// person. It is for CI only. scripts/conformance/run.sh calls it.
//
// Usage:
//
//	driver setup -admin http://127.0.0.1:8081 -issuer https://oathid.test -out config.json
//	driver run -suite https://127.0.0.1:8443 -config config.json -expected expected.txt \
//	    -out results 'oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]'
//
// "setup" makes the tenant of the issuer, the relaxed risk policy and the two
// static clients through the Admin API. It writes the configuration of the test
// plans, with the client secrets and the browser tasks.
//
// "run" makes each plan through the REST API of the suite and runs each test
// module. These results must have a line with a cause in the file of expected
// results:
//   - a finding (a warning or a failure)
//   - a skipped module
//   - a module with the result REVIEW (a person must examine an image)
//
// The driver prints the cause of each one. The driver fails for a different
// finding, for a module that did not finish and for a line of the file that did
// not occur. The driver writes the exports of the suite to the output folder.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: driver setup|run [flags]")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "setup":
		err = setupCommand(ctx, os.Args[2:], os.Stdout)
	case "run":
		err = runCommand(ctx, os.Args[2:], os.Stdout)
	default:
		err = fmt.Errorf("unknown command %q: use setup or run", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "driver:", err)
		os.Exit(1)
	}
}
