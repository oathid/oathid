- `oathid build` makes a custom binary with more modules, as `xcaddy` does for Caddy.
  Give each module with `--with <package>@<version>`, or with `--with <package>=<folder>`
  for a module in a local folder. `--oathid` sets the OathID release, and `--output` sets the file.
  The Go toolchain must be on the computer. The command can operate without access to
  the internet, with `GOPROXY=off` and a local Go module cache. If a module must have a
  core API version that the OathID release does not have, the build stops. The message
  gives the module and the core API versions. The enterprise binary uses the same
  command. Read `docs/how-to/custom-binary.md`.
- `oathid version` also lists the modules of the binary, with their interfaces and
  their core API versions, and shows the warnings of the modules. The first line of the
  output does not change. A binary from
  `go install github.com/oathid/oathid/cmd/oathid@<version>` shows its release, not
  `dev`.
- The new public package `github.com/oathid/oathid/oathidcmd` has the command line of
  the server. A custom binary imports it.
