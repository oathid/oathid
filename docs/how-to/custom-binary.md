# Make a custom binary

OathID does not load code at runtime (record 0011). To add a module, make a custom
binary that contains the module. The command `oathid build` makes the binary, as
`xcaddy` does for Caddy. The enterprise binary uses the same command with the
enterprise modules.

A module is a Go package that implements an interface of the
[interface catalog](../reference/interface-catalog.md). The package registers the
module from an `init` function.

## Prerequisites

- The Go toolchain on the computer that makes the binary. `oathid build` runs the `go`
  command. The Go version must be the version of the `go` line in the `go.mod` file of
  the OathID release, or a newer version.
- An `oathid` binary. By default, the custom binary has the OathID release of this
  binary.
- The package path and the version of each module, for example
  `example.com/acme/keys@v1.2.0`.

## 1. Make the binary

Run `oathid build`. Give each module with `--with`:

```bash
oathid build --with example.com/acme/keys@v1.2.0 --output ./oathid-acme
```

| Flag | Value | Default |
|---|---|---|
| `--with` | A module. Use the flag one time for each module. | No module |
| `--oathid` | The OathID release of the binary, for example `1.4.0` | The release of the `oathid` binary that runs the command |
| `--output` | The file of the new binary. For a folder, the file is `oathid` in the folder. | `oathid` in the current folder |

The command does not write over the `oathid` binary that runs it. If the current folder
has that binary, give a different file with `--output`.

The forms of `--with`:

| Form | Function |
|---|---|
| `<package>@<version>` | The package of the module at the version, for example `example.com/acme/keys@v1.2.0` |
| `<package>` | The newest version of the module. Access to the internet is necessary for this form. |
| `<package>=<folder>` | The package of a module in a local folder. The folder has the `go.mod` file of the module. The package is the module path or a package of the module. |
| `github.com/oathid/oathid=<folder>` | OathID from a local folder, in place of a release. Use this form for a test of a change of OathID. |

The command does these steps:

1. It writes a temporary Go module. The package `main` of this Go module imports the
   package `github.com/oathid/oathid/oathidcmd` and the package of each module.
2. It writes the `go.sum` file of the temporary Go module. This file has the lines of
   the `go.sum` files of the OathID release and of each module in a local folder. Thus
   the go command examines these dependencies with the checksums of the release and of
   the modules.
3. It writes the `go.mod` file of the temporary Go module. This file has the
   requirements of the OathID release and the modules in local folders.
4. For each module that is not in a local folder, it runs `go get`.
5. It runs `go build -trimpath`.
6. It runs `oathid version` with the new binary. The output shows the modules of the
   binary. If the binary does not start, the command stops.
7. It writes the binary to the output file, and deletes the temporary Go module.

If the build stops, the command does not change the output file.

The command uses the environment of the go command. These variables are frequently
necessary:

| Variable | Function |
|---|---|
| `GOOS`, `GOARCH` | They make a binary for a different system, for example `GOOS=linux GOARCH=arm64`. Then the command does not run the binary (step 6). |
| `CGO_ENABLED` | The default is `0`: the binary is static, as the release binaries are. If a module uses cgo, set `CGO_ENABLED=1`. |
| `GOPROXY`, `GOPRIVATE` | They set the module proxy and the private modules, for example the enterprise modules. |

The binary has the OathID release of the build. The command does not change it.

## 2. Examine the binary

Run `oathid version` with the new binary:

```bash
./oathid-acme version
```

```text
oathid 1.4.0 (commit none, built unknown)
core API 1.4
modules:
  ID           INTERFACE        CORE API
  email.smtp   email.Sender/v1  1.2
  keys.acme    keys.Driver/v1   1.1
  keys.local   keys.Driver/v1   1.2
  sms.console  sms.Sender/v1    1.2
```

- The first line gives the OathID release. A custom binary has no commit and no build
  date.
- The line `core API` gives the newest core API version of the binary.
- Each line below `modules:` gives the module ID, the interface and the core API version
  that is necessary for the module.
- If a module implements a deprecated interface, the output has a section `warnings:`.
  The server also writes each warning to its log when it starts. Replace the module
  before the release that removes the interface.

To select a module for a tenant, set its module ID in `settings.modules` of the tenant.
The [slots](../reference/interface-catalog.md#slots) give the permitted values.

## A module that is not compatible

The build stops if a module is not compatible with the OathID release of the build.

A module gives the core API version that is necessary for it. If the OathID release does
not have that version, the build stops with this message:

```text
oathid: build: the module example.com/acme/keys is not compatible with OathID v1.4.0.
  The module must have the core API version 1.5. OathID v1.4.0 has the core API versions 1.0, 1.1, 1.2, 1.3, 1.4.
  Use a release of OathID with the core API version 1.5, or a release of the module for the core API version 1.4.
```

The `go.mod` file of a module gives the oldest OathID release for the module. If that
release is newer than the release of the build, the build stops with this message:

```text
oathid: build: the module example.com/acme/keys@v1.2.0 must have OathID v1.5.0 or newer, and the build has OathID v1.4.0.
  Give --oathid=v1.5.0, or give a release of the module for OathID v1.4.0.
```

Do one of these steps, then make the binary again:

- Give a newer OathID release with `--oathid`.
- Give an older release of the module with `--with`.

## Make a binary without access to the internet

The command can operate without access to the internet, for example at an air-gapped
site. The go command then uses only the local Go module cache.

1. On a computer with access to the internet, set the module cache to an empty folder:

   ```bash
   export GOMODCACHE="$PWD/oathid-modcache"
   ```

2. Make the binary with the same command and the same versions as at the site. Give a
   version for each module. The go command keeps each module and its checksums in the
   module cache.
3. Copy the folder `oathid-modcache` to the computer at the site.
4. On the computer at the site, set the module cache to the folder. Set `GOPROXY=off`
   and `GOTOOLCHAIN=local`. Then make the binary:

   ```bash
   export GOMODCACHE=/opt/oathid-modcache
   export GOPROXY=off GOTOOLCHAIN=local
   oathid build --with example.com/acme/keys@v1.2.0 --output ./oathid-acme
   ```

- The computer at the site must have the Go toolchain. With `GOTOOLCHAIN=local`, the go
  command does not download a different toolchain.
- For a value of `--with` without a version, access to the internet is necessary.
- For a module in a local folder, the module cache must have the dependencies of the
  module. The `go.sum` file of the folder gives their checksums.
- The files in the module cache are read-only. To delete the module cache, set
  `GOMODCACHE` to its folder and run `go clean -modcache`.
- The module cache must have the OathID release and each module at the same versions as
  in step 2. If a module is not in the module cache, the go command stops with the
  message `module lookup disabled by GOPROXY=off`.
