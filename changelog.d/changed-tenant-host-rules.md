- Breaking change of the Admin API: only the role `owner` can change the `domain`
  and the `issuer` of a tenant. For a different role, such a change gives
  `validation_failed` with the code `not_permitted`. A domain cannot have the
  default port of the scheme of the issuer (`443` with `https`, `80` with `http`).
  A `Host` header with that port agrees with the domain without the port.
- Breaking change of the schema: the table `tenants` has the columns `domain_host`
  (unique) and `issuer_host` in `migrations/0001_init.sql`. A check of the schema
  makes sure that only a tenant with a domain has `domain_host`, and that the two
  columns are not empty. OathID stores each domain in the canonical form. The file `0001_init.sql` changed, thus OathID
  refuses a database of an earlier release. Make a new database for this release.
  The guide `docs/how-to/database-migrations.md` gives the steps.
- Breaking change of the cookie names: each tenant without a domain has the slug
  in the names of its cookies. Before, only a tenant with the `/t/{slug}` path had
  it. The sessions of a tenant without a domain and without that path stop at the
  upgrade.
- Each transaction of the store of OathID sets the isolation level `read committed`,
  also if the default of the server is a different level. The migrations and the
  single statements on the pool use the default of the server. The advisory locks of OathID
  operate correctly only at that level. A write of a tenant in a transaction with a
  different level gives an error.
- The audit event `tenant.updated` of a change of the domain or the issuer records
  `previous_domain`, `domain`, `previous_issuer` and `issuer`.
