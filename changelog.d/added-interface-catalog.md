- The interface catalog gives the extension points of OathID as Go interfaces with a
  version: `keys.Driver/v1`, `intelligence.Source/v1`, `audit.Sink/v1` and
  `replication.Replicator/v1`. A module registers itself in the package
  `github.com/oathid/oathid/module` at compile time. If a newer core API version is
  necessary for a module, the Go compiler stops the build.
- The member `settings.modules` of a tenant selects a module for a slot by its module
  ID, for example `{"keys.driver": "keys.local"}`. The built-in key driver `keys.local`
  keeps the signing keys as before. The Admin API refuses an unknown module, and a
  change of the key driver of a tenant.
