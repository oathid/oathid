- The Admin API endpoint `GET /admin/v1/me` gives the API key of the request: its ID,
  name, role and tenants. All roles can use it. An admin UI can use the role to hide
  the operations that the role cannot do. The response has no secret.
- Each operation in the OpenAPI document of the Admin API has the extension
  `x-oathid-roles`: the list of the roles that can use the operation.
