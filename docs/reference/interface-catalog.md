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
| Tenant secret | A secret value of a tenant for its modules, for example the API token of an SMS gateway. The Admin API keeps it in `/tenants/{tenant_id}/secrets`. |
| Permissions | The data that a module declares: the tenant secrets, the outbound hosts and the PII fields that it can access |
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
| `directory.Directory/v1` | `github.com/oathid/oathid/ext/directory` | 1.4 | `directory` | None | Current |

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
| `directory.Directory/v1` | `module.DirectoryV1` |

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
- The context of `Send` ends after 30 seconds. Then the worker records a failed
  attempt. Make sure that `Send` stops when its context ends. If `Send` does not
  stop, it blocks the outbox worker. The lease of the entry ends 65 seconds after the
  start of the delivery. Then a different worker can claim the entry and send it
  again.
- The built-in module `email.smtp` sends through the SMTP server of `OATHID_SMTP_URL`.
  In the dev role without `OATHID_SMTP_URL`, it writes each email to the standard
  output. In a different role without `OATHID_SMTP_URL`, the emails of the tenants with
  `email.smtp` stay in the outbox. Then the worker writes a warning to its log when it
  starts, and it examines each kept email again after 10 minutes. `email.smtp` has no
  module configuration.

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
- The context of `Send` ends after 30 seconds. Then the worker records a failed
  attempt. Make sure that `Send` stops when its context ends. If `Send` does not
  stop, it blocks the outbox worker. The lease of the entry ends 65 seconds after the
  start of the delivery. Then a different worker can claim the entry and send it
  again.
- The core has three connectors of this interface for all roles. A tenant selects one
  in `settings.modules`. [Select an SMS connector](../how-to/sms-codes.md#1-select-an-sms-connector)
  gives their configurations.

  | Module | Name | Function |
  |---|---|---|
  | `sms.http` | HTTP gateway | Sends a request to the HTTP API of an SMS gateway, from a request template |
  | `sms.smpp` | SMPP 3.4 | Sends `submit_sm` to the SMS center (SMSC) of a network operator, over TCP or TLS. It operates in an air gap. |
  | `sms.twilio` | Twilio | Sends the message through the Messaging API of Twilio (`api.twilio.com`) |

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
  for example `email` and `email_verified`. `email_verified` is `true` only if the
  account holder proved the email address to the provider.
- The core has two modules of this interface. The type of the connection selects the
  module:

  | Type | Module | Function |
  |---|---|---|
  | `oidc` | `social.oidc` | OpenID Connect: the discovery document, the ID token with its signature, the nonce and PKCE |
  | `oauth2` | `social.oauth2` | OAuth 2.0: PKCE, and the account from the userinfo endpoint |

  The presets `google`, `apple` and `microsoft` are configurations of `social.oidc`.
  The presets `facebook` and `github` are configurations of `social.oauth2`.

### directory.Directory/v1

A directory module reads the accounts of a directory, for example LDAP or Active
Directory, and does a check of the password of an account.

| Method | Function |
|---|---|
| `Accounts(ctx, request, page)` | Reads all the accounts of the directory, page by page. It calls `page` for each page. |
| `Authenticate(ctx, request, login, password)` | Does a check of the password of the account with the login identifier. Returns the account if the password is correct. |

- The request gives the tenant ID and the member `directory` of
  `settings.module_config` of the tenant.
- An account has the traits of an identity: a JSON object. The configuration of the
  module gives the traits and their source in the account.
- `Authenticate` returns `directory.ErrNoAccount` if the directory has no account with
  the login identifier, and `directory.ErrWrongPassword` if the password is not
  correct. An empty password is never correct.
- An error that wraps `directory.ErrConfig` tells that the configuration of the module
  for the tenant is not usable.
- The slot `directory` has no built-in module. The core uses the directory of the
  tenant for two operations:
  - The identity import with the body `{"source": "directory"}` reads all the accounts.
    See [Import identities](../how-to/import-identities.md).
  - The `migrate_credential` hook with `"module": "directory"` does a check of the
    password of an identifier that is not in the store.
- The core has the module `directory.ldap` for LDAP and Active Directory. See
  [Connect to LDAP and Active Directory](../how-to/ldap-directory.md).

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
| `directory` | `directory.Directory/v1` | None | Permitted |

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
  key. A member of the schema with `"x-oathid-secret": true` names a tenant secret. Its
  value in the configuration is the name of the secret. See
  [Permissions of a module](#permissions-of-a-module).
- A member of the schema with `"x-oathid-host": true` gives an endpoint of the module,
  for example the URL of an SMS gateway. The module can call the host of the value for
  that tenant only. See [Hosts of a tenant](#hosts-of-a-tenant).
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
| `invalid` | The slot does not exist, the slot has no module, or the configuration does not agree with the schema. The pointer gives the location in the configuration. A member with `"x-oathid-secret": true` must have a valid secret name. A member with `"x-oathid-host": true` must have a valid host. Outside the dev role, a URL in such a member must use `https`. |
| `not_found` | The binary does not have the module of the slot, thus the configuration cannot get a check. |

The built-in modules `keys.local`, `email.smtp` and `sms.console` have no module
configuration. The configuration of `directory.ldap` is in
[Connect to LDAP and Active Directory](../how-to/ldap-directory.md).

`GET /admin/v1/modules` lists the modules of the binary with the slot, the display name,
the interface and the configuration schema of each module. The admin app makes the form
of a module configuration from the schema. The list has no configuration value and no
secret. `permitted` is `false` for a module that the deployment refuses, for example
`sms.console` outside the dev role.

## Permissions of a module

Each module declares the data that it can access. The core enforces each declaration at
runtime, and writes each read of a secret or a PII field to the audit log of the tenant.
Record 0011 and issue #30 give the rule.

| Data | Declaration | Access |
|---|---|---|
| Tenant secrets | A member of the configuration schema with `"x-oathid-secret": true` | `Context.Secret(ctx, tenantID, name)` |
| Outbound hosts | `module.Info.Hosts` | The HTTP client of `Context.HTTPClient()` |
| Hosts of a tenant | `module.Info.Hosts`, and a member of the configuration schema with `"x-oathid-host": true` | The HTTP client of `Context.TenantHTTPClient(ctx, tenantID)`, and the connections of `Context.Dial(ctx, tenantID, network, address)` |
| PII fields | `module.Info.PII` | `Context.PII(ctx, tenantID, identityID, field)` |

The module gets its `module.Context` from the core in `New`. It keeps the context for
its calls. All tenants use the same instance of a module, thus each method has the
tenant ID.

A module is Go code in the process of OathID. The core cannot stop a module that does
not use these methods, for example a module that uses `http.DefaultClient`. Thus, when
you review a module, make sure that it uses only these methods for secrets, outbound
calls and personal data.

### Tenant secrets

- A tenant keeps its secret values with the Admin API:
  `PUT /admin/v1/tenants/{tenant_id}/secrets/{name}`. See
  [Keep the secrets of a module](../how-to/tenant-secrets.md).
- The configuration schema of the module marks each member that names a secret with
  `"x-oathid-secret": true`. The type of the member must be `"string"`. Only a member of
  the `properties` of the root schema can have the marker.
- The value of the member in the configuration of the tenant is the name of a secret,
  never the secret value.
- `Context.Secret` returns the value of a secret only if the configuration of the module
  for the tenant names the secret in a marked member. For a different secret, it
  returns `module.ErrNotPermitted`. For a named secret that does not exist, it returns
  `module.ErrNotFound`.
- Each read writes the audit event `module.secret_read`. The target is the secret. The
  details have the module ID (`module_id`). The event does not have the value.
- The Admin API refuses to delete a secret that a module configuration names
  ([`conflict`](../errors/conflict.md)).

### Outbound hosts

- `module.Info.Hosts` lists the hosts that the module can call. A host is one of these
  values:
  - A DNS name in lowercase, for example `api.twilio.com`. Its last label is not only
    digits.
  - `*.` and a DNS name with two or more labels, for example `*.twilio.com`. It matches
    each subdomain, but not the DNS name itself. It never matches an IP address.
  - An IP address, for example `192.0.2.10`.
- A host has no port: each port of the host is permitted.
- The client of `Context.HTTPClient()` refuses a request to a different host, or a
  request with a scheme that is not `http` or `https`. The error wraps
  `module.ErrNotPermitted`, and the request does not go to the network. The log of the
  core gets a warning with the module ID and the host.
- The client applies the outbound rule after the DNS lookup, as the client of the
  hooks does (read [Permit outbound connections to private networks](../how-to/outbound-networks.md)).
  It does not follow redirects. Its timeout is 10 seconds.
- A module without hosts can call no host.

### Hosts of a tenant

Some modules have an endpoint in the configuration of the tenant. Examples are the URL
of an SMS gateway and the host of an SMS center. Such a module cannot declare its hosts
in `module.Info.Hosts`. Record 0032 (items 19, 70 and 72) gives the rule.

- The configuration schema marks the member with the endpoint with
  `"x-oathid-host": true`. The type of the member must be `"string"`. Only a member of
  the `properties` of the root schema can have the marker. A member cannot have the two
  markers `x-oathid-host` and `x-oathid-secret`.
- The value is one of these forms:
  - An absolute URL with a host, for example `https://sms.example.com/send`. The URL
    must not contain user information: keep a password in a tenant secret.
  - A host with an optional port, for example `smsc.example.com` or
    `smsc.example.com:2775`. An IPv6 address with a port is in brackets.
- The client of `Context.TenantHTTPClient(ctx, tenantID)` permits the hosts of
  `module.Info.Hosts` and the host of each marked member of the configuration of the
  module for the tenant. The core reads the configuration from `settings.module_config`
  of the tenant, not from the module. A request to a different host gets an error that
  wraps `module.ErrNotPermitted`, and the request does not go to the network.
- Each port of a permitted host is permitted, as for `module.Info.Hosts`.
- The client keeps the hosts of the time of the call. Thus call `TenantHTTPClient` for
  each operation, and do not keep the client: a change of the configuration then
  applies at the next operation.
- For a tenant that does not exist, `TenantHTTPClient` and `Dial` return
  `module.ErrNotPermitted`.
- `Context.Dial(ctx, tenantID, network, address)` connects to `address` (`host:port`)
  on the network `tcp`, `tcp4` or `tcp6`, for a protocol without HTTP, for example
  SMPP. The host must be one of the hosts that the client of `TenantHTTPClient`
  permits for the tenant. For TLS, the module starts the TLS handshake on the
  connection.
- The client and `Dial` use the rules of the server-side calls of the connections:
  - The client uses `https` only. In the dev role only, it also accepts `http`.
  - The dialer applies the outbound rule: it refuses loopback, link-local, private
    and other special addresses (IPv4 and IPv6) for each connection, after the DNS
    lookup. The operator configuration `OATHID_OUTBOUND_ALLOWED_NETWORKS` (a list of
    CIDR prefixes) lets OathID use a private network, for example for an SMS center
    in an air gap. The metadata addresses of the clouds stay blocked. Read
    [Permit outbound connections to private networks](../how-to/outbound-networks.md).
  - The client does not follow redirects. The timeout of a request is 10 seconds.
- A refused host writes a warning with the module ID and the host to the log of the
  core. The warning does not have the path or the query of a URL.

### PII fields

- `module.Info.PII` lists the fields of personal data that the module can read:

  | Field | Value of `Context.PII` |
  |---|---|
  | `traits.<name>` | The top-level member `<name>` of the traits of the identity, or `null` |
  | `identifiers.email` | An array of the email addresses of the identity |
  | `identifiers.phone` | An array of the phone numbers of the identity |

- `Context.PII` returns the value only if the module declares the field and a slot of the
  tenant selects the module. Else it returns `module.ErrNotPermitted`.
- Each read writes the audit event `module.pii_read`. The target is the identity. The
  details have the module ID (`module_id`) and the field (`field`). The event does not
  have the value.
- The recipient of a message (`To` of an email or an SMS) is a part of the message that
  the interface gives to the module. It is not a read of a PII field.

### Audit events of the accesses

| Action | Target | Details |
|---|---|---|
| `module.secret_read` | `secret` and the name of the secret | `module_id` |
| `module.pii_read` | `identity` and the identity ID | `module_id`, `field` |

The actor is the actor of the request, for example the identity of a flow. An access
without an actor, for example in the outbox worker, has the actor `system`. If the core
cannot write the audit event, the module gets an error and no value.

### Errors

| Error | Cause |
|---|---|
| `module.ErrNotPermitted` | The declarations of the module do not include the access, or the tenant does not use the module. For a host of a tenant: the configuration of the module for the tenant does not give the host. |
| `module.ErrNotFound` | The tenant has no secret with the name, or no identity with the ID. |
| `module.ErrNoCore` | The core gave the module no access, for example in a test that calls `module.New` without a core. |

Do not write a secret value or a PII value to a log, to a metric or to an error.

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

A module with permissions gives its name, its hosts, its PII fields and the marked
members of its schema. Core API 1.2 or newer is necessary for these declarations:

```go
func init() {
	module.Register(module.SMSSenderV1, module.Info[sms.Sender]{
		ID:      "sms.acme",
		CoreAPI: module.CoreAPIv1_2,
		New:     newSender, // keeps the module.Context for Send
		Name:    "Acme SMS",
		Hosts:   []string{"api.acme.example"},
		PII:     []string{"traits.name"},
		ConfigSchema: []byte(`{
			"type": "object",
			"properties": {
				"account": {"type": "string"},
				"api_token": {"type": "string", "x-oathid-secret": true}
			},
			"required": ["account", "api_token"],
			"additionalProperties": false
		}`),
	})
}
```

A module with an endpoint in the configuration of the tenant marks the member with
`"x-oathid-host": true`. Core API 1.3 or newer is necessary for the marker and for the
methods `TenantHTTPClient` and `Dial`:

```go
func init() {
	module.Register(module.SMSSenderV1, module.Info[sms.Sender]{
		ID:      "sms.acme",
		CoreAPI: module.CoreAPIv1_3,
		New:     newSender, // keeps the module.Context for Send
		Name:    "Acme SMSC",
		ConfigSchema: []byte(`{
			"type": "object",
			"properties": {
				"url": {"type": "string", "x-oathid-host": true},
				"api_token": {"type": "string", "x-oathid-secret": true}
			},
			"required": ["url", "api_token"],
			"additionalProperties": false
		}`),
	})
}
```

- The module ID has words of lowercase letters, digits and `_`, with a `.` between two
  words. Its maximum length is 100 characters.
- The display name (`Name`) has a maximum of 100 characters. Without a name, the Admin
  API gives the module ID.
- The type parameter of `module.Info` must be the Go interface of the variable. Thus
  the Go compiler finds a module that does not implement the interface.
- `module.Register` stops the start of the binary if the registration is not correct.
  Examples:
  - The ID is not unique.
  - The module gives no core API version.
  - The configuration schema is not a JSON object.
  - A host or a PII field is not valid.
  - A marked member of the schema is not a string.
  - A member of the schema has the two markers.
- The core calls `New` when it first needs the module. All tenants use the same
  instance.
- `module.List` gives the modules of the binary. `module.Get` gives one module.
  `oathid version` lists the modules of the binary.

## Core API versions

| Version | Contents |
|---|---|
| 1.0 | The package `module` and the interfaces `keys.Driver/v1`, `intelligence.Source/v1`, `audit.Sink/v1` and `replication.Replicator/v1` |
| 1.1 | The configuration schema of a module (`module.Info.ConfigSchema`) and the connector interfaces `email.Sender/v1`, `sms.Sender/v1` and `social.Provider/v1` |
| 1.2 | The permissions of a module: `module.Info.Name`, `module.Info.Hosts`, `module.Info.PII`, the marker `x-oathid-secret` of a configuration schema, and the methods `Secret`, `HTTPClient` and `PII` of `module.Context` |
| 1.3 | The hosts of a tenant: the marker `x-oathid-host` of a configuration schema, and the methods `TenantHTTPClient` and `Dial` of `module.Context` |
| 1.4 | The interface `directory.Directory/v1` |

A module gives the core API version that is necessary for it. Use the variable of the
version in the package `module`, for example `module.CoreAPIv1_0`. A module cannot
make a version value itself.

The core has a variable for each core API version that it supports. If a newer version
is necessary for the module, the variable does not exist. Then the Go compiler stops
the build of the binary with this message:

```text
undefined: module.CoreAPIv1_5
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
