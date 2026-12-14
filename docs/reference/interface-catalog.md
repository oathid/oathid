# Interface catalog

The interface catalog is the list of the extension points of OathID. Each extension
point is a Go interface with a version, for example `keys.Driver/v1`. A module is Go
code that implements one interface. Record 0011 gives the extension system.

OathID does not load code at runtime. To add a module, build a binary that imports the
package of the module.

## Terms

| Term | Meaning |
|---|---|
| Interface ID | The package, the Go interface and the version: `keys.Driver/v1` |
| Module ID | The unique name of a module in a binary, for example `keys.local` |
| Slot | A member of `settings.modules` of a tenant. It selects the module of the tenant for an interface. |
| Built-in module | The module of the core for a slot. A tenant without a value for the slot uses it. |
| Core API version | The version of the package `module`, of `module.Context` and of the interfaces of the catalog |

## Interfaces

| Interface | Go package | Core API | Slot | Built-in module | Status |
|---|---|---|---|---|---|
| `keys.Driver/v1` | `github.com/oathid/oathid/ext/keys` | 1.0 | `keys.driver` | `keys.local` | Current |
| `intelligence.Source/v1` | `github.com/oathid/oathid/ext/intelligence` | 1.0 | None | None | Current |
| `audit.Sink/v1` | `github.com/oathid/oathid/ext/audit` | 1.0 | None | None | Current |
| `replication.Replicator/v1` | `github.com/oathid/oathid/ext/replication` | 1.0 | None | None | Current |

The package `github.com/oathid/oathid/module` has a variable for each interface. Use
it to register a module:

| Interface | Variable |
|---|---|
| `keys.Driver/v1` | `module.KeyDriverV1` |
| `intelligence.Source/v1` | `module.IntelligenceSourceV1` |
| `audit.Sink/v1` | `module.AuditSinkV1` |
| `replication.Replicator/v1` | `module.ReplicatorV1` |

### keys.Driver/v1

A key driver keeps the private signing keys of the tenants, for example in an HSM.
The core keeps the public keys, the state of each key and the rotation in PostgreSQL.

| Method | Function |
|---|---|
| `Generate(ctx, key)` | Makes a private key for the tenant, the key ID and the algorithm (`RS256` or `ES256`). Returns the public key and a handle. |
| `Signer(ctx, key, handle)` | Returns a `crypto.Signer` for the private key of the handle |

- The core keeps the handle in PostgreSQL. The handle must not contain the private key
  without encryption. Its maximum length is 64 KiB.
- The core does a check of each key from a driver. An `RS256` key is an RSA key of 2048
  bits or more. An `ES256` key is an ECDSA key with the curve P-256.
- The public key of the signer must be the public key of the key. If it is different,
  the core does not sign.
- The JWKS and the checks of the signatures use the public keys in PostgreSQL. They do
  not call the driver. The core calls `Signer` when it first signs with a current key.
- If the driver of a tenant does not operate, that tenant cannot sign. The other tenants
  continue.
- The built-in module `keys.local` encrypts each private key with the master key
  (`OATHID_MASTER_KEY_FILE`). The handle is the encrypted private key.
- The key driver of a tenant cannot change after the creation of the tenant. The keys
  of the tenant stay in the driver that made them.

### intelligence.Source/v1

An intelligence source gives data to the risk engine, for example an IP reputation
list. `Lookup(ctx, subject)` returns the entries of the source that apply to the
subject. The core does not call this interface in this release.

### audit.Sink/v1

An audit sink sends the audit events to a different system, for example a SIEM.
`Send(ctx, events)` sends the events. An event has the members of an audit event of
the Admin API, without the IP address. The core does not call this interface in this
release.

### replication.Replicator/v1

A replicator copies the data of an install to its other sites. `Run(ctx)` copies the
data until the context ends. The core does not call this interface in this release.

## Slots

| Slot | Interfaces | Built-in module | Change after the creation of the tenant |
|---|---|---|---|
| `keys.driver` | `keys.Driver/v1` | `keys.local` | Not permitted |

The Admin API sets the slots in the member `settings.modules` of a tenant:

```json
{
  "settings": {
    "modules": {
      "keys.driver": "keys.local"
    }
  }
}
```

A response of the Admin API gives each slot with its module. If the request is not
correct, the response is [`validation_failed`](../errors/validation_failed.md). The
pointer of the field error is `/settings/modules/<slot>`:

| Code | Cause |
|---|---|
| `invalid` | The slot does not exist, or the module does not implement the interface of the slot. |
| `not_found` | The binary does not have a module with the ID. |
| `not_permitted` | The request changes the key driver of a tenant. |

## Register a module

Register the module from an `init` function of its package:

```go
package acme

import (
	"github.com/oathid/oathid/ext/keys"
	"github.com/oathid/oathid/module"
)

func init() {
	module.Register(module.KeyDriverV1, module.Info[keys.Driver]{
		ID:      "keys.acme",
		CoreAPI: module.CoreAPIv1_0,
		New:     newDriver, // func(module.Context) (keys.Driver, error)
	})
}
```

- The module ID has words of lowercase letters, digits and `_`, with a `.` between two
  words. Its maximum length is 100 characters.
- The type parameter of `module.Info` must be the Go interface of the variable. Thus
  the Go compiler finds a module that does not implement the interface.
- `module.Register` stops the start of the binary if the registration is not correct.
  For example, the ID is not unique, or the module gives no core API version.
- The core calls `New` when it first needs the module. All tenants use the same
  instance.
- `module.List` gives the modules of the binary. `module.Get` gives one module.

## Core API versions

| Version | Contents |
|---|---|
| 1.0 | The package `module` and the interfaces `keys.Driver/v1`, `intelligence.Source/v1`, `audit.Sink/v1` and `replication.Replicator/v1` |

A module gives the core API version that is necessary for it. Use the variable of the
version in the package `module`, for example `module.CoreAPIv1_0`. A module cannot
make a version value itself.

The core has a variable for each core API version that it supports. If a newer version
is necessary for the module, the variable does not exist. Then the Go compiler stops
the build of the binary with this message:

```text
undefined: module.CoreAPIv1_1
```

To correct the build, do one of these steps:

- Use a release of OathID that has the core API version.
- Use a release of the module for an older core API version.

## Versions and deprecation

- An interface version does not change in a major release of OathID.
- A new interface version is a new interface in the catalog, for example
  `keys.Driver/v2`. The previous version stays for one minor release. The two versions
  then have the same slot.
- The catalog entry of the previous version has a deprecation text. The Go interface
  has a `Deprecated:` comment. Thus gopls and staticcheck (SA1019) show a warning where
  the code uses the interface.
- `module.Warnings` gives a warning for each module of the binary that implements a
  deprecated interface. The server writes each warning to its log when it starts.
