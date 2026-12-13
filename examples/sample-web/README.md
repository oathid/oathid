# Sample web app

This app signs in to OathId with [oidc-client-ts](https://github.com/authts/oidc-client-ts):
the authorization code flow with PKCE. It shows the claims of the ID token, and calls
the userinfo endpoint. It uses only the standard OpenID Connect endpoints.

The Compose stack in `deploy/compose.yaml` starts this app on <http://localhost:3001>.
Read the [quickstart](../../docs/how-to/quickstart.md).

## Run the app without Docker

1. Start the stack without the sample app:

   ```bash
   docker compose -f deploy/compose.yaml up --build --detach --wait proxy mailpit
   ```

2. Start the app:

   ```bash
   pnpm -C examples/sample-web install
   ```

   ```bash
   pnpm -C examples/sample-web dev
   ```

3. Open <http://localhost:3001>.

## Configuration

The app reads `/config.json`:

| Field | Value in the dev stack |
|---|---|
| `issuer` | `http://localhost:8000` |
| `client_id` | `cli_sample` |

The redirect URI is `<origin>/callback`. The client must accept this redirect URI and
the origin of the app (CORS).

In the container image, the environment variables `OATHID_ISSUER` and
`OATHID_CLIENT_ID` give the values of `/config.json`.

## Files

| File | Contents |
|---|---|
| `src/main.js` | The sign-in, the callback, the claims and the userinfo call |
| `public/index.html` | The page |
| `build.mjs` | The build and the dev server, with esbuild |
| `Dockerfile`, `Caddyfile` | The container image |
