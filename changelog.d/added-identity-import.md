- The Admin API imports identities with their password hashes from an NDJSON file
  (`/admin/v1/tenants/{tenant_id}/identity-imports`). A worker runs the job. The job
  gives the number of lines with each result (`passed`, `failed` and `skipped`), and the
  line number of each error. A second run of the same file makes no duplicate identities.
- The password sign-in accepts imported Argon2id, PBKDF2-SHA256, scrypt and bcrypt
  (`$2a$`, `$2b$`, `$2y$`) hashes. After a correct password, OathID replaces the
  imported hash with an Argon2id hash.
