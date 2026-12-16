- A change of a client in the Admin API reads only the rows of that client. Two new
  indexes are in the migration file that makes their tables: `refresh_tokens
  (tenant_id, client_id)` for the tokens that are not revoked, and `auth_requests
  (tenant_id, client_id)`. These operations use them:
  - The removal of scopes
  - The revocation of the tokens of a client
  - The removal of the codes of a redirect URI
