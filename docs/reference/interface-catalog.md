# Interface catalog

The interface catalog is the list of the extension points of OathID. Each extension
point is a Go interface with a version, for example `keys.Driver/v1`. A module is Go
code that implements one interface. Record 0011 gives the extension system.

OathID does not load code at runtime. To add a module, build a binary that imports the
package of the module. [Make a custom binary](../how-to/custom-binary.md) gives the
procedure with `oathid build`.

## Terms

| Term | Meaning |
|---|---|
| Interface ID | The package, the Go interface and the version: `keys.Driver/v1` |
| Module ID | The unique name of a module in a binary, for example `keys.local` |
| Slot | A member of `settings.modules` of a tenant. It selects the module of the tenant for an interface. |
| Built-in module | The module of the core for a slot. A tenant without a value for the slot uses it. |
| Module configuration | A member of `settings.module_config` of a tenant: the configuration of the module of a slot for the tenant |
| Core API version | The version of the package `module`, of `module.Context` and of the interfaces of the catalog |

## Interfaces

| Interface | Go package | Core API | Slot | Built-in module | Status |
|---|---|---|---|---|---|
| `keys.Driver/v1` | `github.com/oathid/oathid/ext/keys` | 1.0 | `keys.driver` | `keys.local` | Current |
| `intelligence.Source/v1` | `github.com/oathid/oathid/ext/intelligence` | 1.0 | None | None | Current |
| `audit.Sink/v1` | `github.com/oathid/oathid/ext/audit` | 1.0 | None | None | Current |
| `replication.Replicator/v1` | `github.com/oathid/oathid/ext/replication` | 1.0 | None | None | Current |
| `email.Sender/v1` | `github.com/oathid/oathid/ext/email` | 1.1 | `email.sender` | `email.smtp` | Current |
| `sms.Sender/v1` | `github.com/oathid/oathid/ext/sms` | 1.1 | `sms.provider` | None | Current |
| `social.Provider/v1` | `github.com/oathid/oathid/ext/social` | 1.1 | None | None | Current |

The package `github.com/oathid/oathid/module` has a variable for each interface. Use
it to register a module:

| Interface | Variable |
|---|---|
| `keys.Driver/v1` | `module.KeyDriverV1` |
| `intelligence.Source/v1` | `module.IntelligenceSourceV1` |
| `audit.Sink/v1` | `module.AuditSinkV1` |
| `replication.Replicator/v1` | `module.ReplicatorV1` |
| `email.Sender/v1` | `module.EmailSenderV1` |
| `sms.Sender/v1` | `module.SMSSenderV1` |
| `social.Provider/v1` | `module.SocialProviderV1` |

The interfaces `email.Sender/v1`, `sms.Sender/v1` and `social.Provider/v1` are the
connector interfaces. A connector sends messages to a person, or signs in a person
through a different identity provider.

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

### email.Sender/v1

An email sender sends the emails of a tenant, for example the one-time codes.
`Send(ctx, message)` sends one email. The message has these fields:

| Field | Content |
|---|---|
| `TenantID` | The ID of the tenant |
| `Config` | The member `email.sender` of `settings.module_config` of the tenant, or `nil` |
| `From` | The sender (`settings.email_from`), or empty for the default of the module |
| `To` | The address of the recipient |
| `Subject` | The subject |
| `Text` | The body as plain text |
| `HTML` | The body as HTML, or empty |
| `Kind` | The kind of the template, for example `code` |

- The worker sends each email of the outbox through the email sender of the tenant of
  the email. One binary can send the emails of each tenant through a different module.
- If `Send` returns an error, the worker sends the email again after a time, a maximum
  of 8 times.
- The built-in module `email.smtp` sends through the SMTP server of `OATHID_SMTP_URL`.
  In the dev role without `OATHID_SMTP_URL`, it writes each email to the standard
  output. In a different role without `OATHID_SMTP_URL`, the emails of the tenants with
  `email.smtp` stay in the outbox. Then the worker writes a warning to its log when it
  starts. `email.smtp` has no module configuration.

### sms.Sender/v1

An SMS sender sends the text messages of a tenant through an SMS gateway.
`Send(ctx, message)` sends one message. The message has the fields `TenantID`,
`Config` (the member `sms.provider` of `settings.module_config`), `To` (the phone
number in the E.164 format), `Text` and `Kind`.

- The slot `sms.provider` has no built-in module. A tenant must select a module before
  it can send an SMS.
- In the dev role only, a tenant without a module for `sms.provider` uses the module
  `sms.console`. `sms.console` writes each message to the standard output. Outside the
  dev role, the Admin API refuses `sms.console`, and the module does not start.
  `sms.console` has no module configuration.
- The outbox worker calls `Send` for each SMS of the tenant, for example the SMS codes
  (see [Sign in with SMS codes](../how-to/sms-codes.md)). If `Send` returns an error,
  the worker tries again after a wait. Outside the dev role, the worker cannot send
  the SMS of a tenant without a module.

### social.Provider/v1

A provider module signs in a person through a social or upstream identity provider,
with the authorization code flow of OAuth 2.0 or OpenID Connect. The interface has no
slot: the type of a connection of the tenant selects the module.

| Method | Function |
|---|---|
| `AuthorizationURL(ctx, connection, start)` | Returns the URL of the provider that starts the sign-in, from the state, the nonce, the PKCE code challenge (S256) and the redirect URI |
| `Complete(ctx, connection, completion)` | Sends the authorization code and the PKCE code verifier to the provider, examines the tokens, and returns the subject and the claims of the account |

- The connection gives the tenant ID, the connection ID, the configuration of the
  connection and an HTTP client. The module sends each request to the provider with
  this HTTP client. The dialer of the client refuses loopback, link-local and private
  addresses.
- The claims use the names of OpenID Connect Core 1.0, section 5.1, where they exist,
  for example `email` and `email_verified`.
- The core does not call this interface in this release.

### Rules for connectors

- Do not write personal data or a one-time code to a log or a metric. For example, an
  email address, a phone number and the text of a message are personal data.
- The error of a method must not contain personal data, because the core writes it to
  its log. For example, do not copy the reply of a gateway that contains the address
  of the recipient into the error.

## Slots

| Slot | Interfaces | Built-in module | Change after the creation of the tenant |
|---|---|---|---|
| `keys.driver` | `keys.Driver/v1` | `keys.local` | Not permitted |
| `email.sender` | `email.Sender/v1` | `email.smtp` | Permitted |
| `sms.provider` | `sms.Sender/v1` | None (`sms.console` in the dev role) | Permitted |

The Admin API sets the slots in the member `settings.modules` of a tenant:

```json
{
  "settings": {
    "modules": {
      "keys.driver": "keys.local",
      "email.sender": "email.smtp",
      "sms.provider": "sms.acme"
    }
  }
}
```

A response of the Admin API gives each slot that has a module. If the request is not
correct, the response is [`validation_failed`](../errors/validation_failed.md). The
pointer of the field error is `/settings/modules/<slot>`:

| Code | Cause |
|---|---|
| `invalid` | The slot does not exist, or the module does not implement the interface of the slot. |
| `not_found` | The binary does not have a module with the ID. |
| `not_permitted` | The request changes the key driver of a tenant, or it selects a module of the dev role (`sms.console`) outside the dev role. |

## Module configuration

The member `settings.module_config` of a tenant gives the configuration of the module
of a slot. It is an object from a slot to a JSON object:

```json
{
  "settings": {
    "modules": {
      "sms.provider": "sms.acme"
    },
    "module_config": {
      "sms.provider": {
        "region": "eu"
      }
    }
  }
}
```

- Each module gives a JSON Schema (draft 2020-12) for its configuration:
  `module.Info.ConfigSchema`. The Admin API validates the configuration of a slot with
  the schema of the module of the slot. A missing configuration is an empty object.
- A module without a schema has no configuration: the Admin API accepts only an empty
  object.
- The configuration must not contain a secret value, for example a password or an API
  key.
- The Admin API examines the configuration of a slot when the configuration or the
  module of the slot changes. Thus, when you change the module of a slot, also change
  its configuration.
- A merge patch with `null` for a slot removes its configuration.
- The core gives the configuration to the module in each call, for example in the
  field `Config` of an email message. All tenants use the same instance of the module.
- The server compiles the schema of each module when it starts. If a schema is not
  correct, the server does not start.

If the configuration is not correct, the response is
[`validation_failed`](../errors/validation_failed.md). The pointer of the field error
starts with `/settings/module_config/<slot>`:

| Code | Cause |
|---|---|
| `invalid` | The slot does not exist, the slot has no module, or the configuration does not agree with the schema. The pointer gives the location in the configuration. |
| `not_found` | The binary does not have the module of the slot, thus the configuration cannot get a check. |

The built-in modules `keys.local`, `email.smtp` and `sms.console` have no module
configuration.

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

A module with a configuration gives its schema. Core API 1.1 or newer is necessary
for a configuration schema:

```go
func init() {
	module.Register(module.SMSSenderV1, module.Info[sms.Sender]{
		ID:      "sms.acme",
		CoreAPI: module.CoreAPIv1_1,
		New:     newSender, // func(module.Context) (sms.Sender, error)
		ConfigSchema: []byte(`{
			"type": "object",
			"properties": {"region": {"enum": ["eu", "us"]}},
			"required": ["region"],
			"additionalProperties": false
		}`),
	})
}
```

- The module ID has words of lowercase letters, digits and `_`, with a `.` between two
  words. Its maximum length is 100 characters.
- The type parameter of `module.Info` must be the Go interface of the variable. Thus
  the Go compiler finds a module that does not implement the interface.
- `module.Register` stops the start of the binary if the registration is not correct.
  For example, the ID is not unique, the module gives no core API version, or the
  configuration schema is not a JSON object.
- The core calls `New` when it first needs the module. All tenants use the same
  instance.
- `module.List` gives the modules of the binary. `module.Get` gives one module.
  `oathid version` lists the modules of the binary.

## Core API versions

| Version | Contents |
|---|---|
| 1.0 | The package `module` and the interfaces `keys.Driver/v1`, `intelligence.Source/v1`, `audit.Sink/v1` and `replication.Replicator/v1` |
| 1.1 | The configuration schema of a module (`module.Info.ConfigSchema`) and the connector interfaces `email.Sender/v1`, `sms.Sender/v1` and `social.Provider/v1` |

A module gives the core API version that is necessary for it. Use the variable of the
version in the package `module`, for example `module.CoreAPIv1_0`. A module cannot
make a version value itself.

The core has a variable for each core API version that it supports. If a newer version
is necessary for the module, the variable does not exist. Then the Go compiler stops
the build of the binary with this message:

```text
undefined: module.CoreAPIv1_2
```

`oathid build` then shows a message. The message gives the module, the core API version
that is necessary for the module and the core API versions of the OathID release.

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
  `oathid version` and `oathid build` show the warnings.
