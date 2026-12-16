# Quickstart: from a clean clone to the first sign-in

This guide starts OathID on your computer with one command. Then a sample web app signs
in with an email code and with a passkey. The procedure takes approximately 10 minutes.
Most of this time is for the first build of the images.

The stack is for development only. It uses public secrets and plain HTTP on
`localhost`. Do not use it in production.

## Prerequisites

- Git. The repositories `oathid/oathid` and `oathid/sdk-node` are public, thus a GitHub
  account is not necessary.
- Docker Engine 24 or a newer version, with Docker Compose 2.24 or a newer version.
  Docker Desktop also has these tools.
- A browser with passkey support: a recent version of Chrome, Edge, Firefox or Safari
- These ports must be free on `127.0.0.1`: 1025, 3001, 8000, 8001 and 8025

## 1. Get the source

The server is in `oathid/oathid`. The UIs and the sample app are in
`oathid/sdk-node`. Clone the two repositories side by side, in the same folder:

```bash
git clone https://github.com/oathid/oathid.git
```

```bash
git clone https://github.com/oathid/sdk-node.git
```

```bash
cd oathid
```

If `sdk-node` is in a different folder, set `OATHID_SDK_NODE_DIR` to its path before
step 2.

## 2. Start the stack

```bash
docker compose -f deploy/compose.yaml up --build
```

This command builds the server image from `oathid`. It builds the two UI images and the
image of the sample app from `sdk-node`. Then it starts these services:

| Service | Function | URL |
|---|---|---|
| `postgres` | PostgreSQL 17, the only stateful dependency | Not published |
| `mailpit` | Gets the email that OathID sends | <http://localhost:8025> |
| `migrate` | Applies the database migrations, and then stops | Not published |
| `oathid` | The server, with the development data | Through `account-ui` and `admin-ui` |
| `account-ui` | Caddy: the account app and the API paths `/v1`, `/oauth2`, `/.well-known` and `/health` | <http://localhost:8000> |
| `admin-ui` | Caddy: the admin app and the Admin API `/admin/v1` | <http://localhost:8001> |
| `sample` | The sample web app | <http://localhost:3001> |

You can use the stack when the log shows that the `sample` service is healthy. To start
the stack in the background, add `--detach --wait` to the command.

The flag `--seed-dev` of `oathid serve` adds these items:

- The tenant `dev`, with the issuer `http://localhost:8000`
- The public client `cli_sample`, with the redirect URI `http://localhost:3001/callback`
- The WebAuthn relying party ID `localhost`

In production, the two UI images go on different networks. Put
`ghcr.io/oathid/account-ui` on the public edge. Put `ghcr.io/oathid/admin-ui` only on the
private network, because it sends requests to the admin listener. The variables
`OATHID_PUBLIC_UPSTREAM` and `OATHID_ADMIN_UPSTREAM` give the addresses of the two
listeners of `oathid`.

## 3. Sign in with an email code

1. Open the sample app at <http://localhost:3001>.
2. Click **Sign in**. The browser goes to the sign-in screen of OathID at
   `http://localhost:8000`.
3. Type an email address, for example `ada@example.com`. No real mailbox is necessary.
4. Click **Email me a code**.
5. Open Mailpit at <http://localhost:8025>, and open the newest message. Copy the
   6-digit code.
6. Type the code in the sign-in screen, and submit it.
7. If OathID offers to add a passkey, add it. Step 4 uses the passkey.

The browser goes back to the sample app. The sample app shows:

- The claims of the ID token, for example `iss`, `sub`, `aud` and `amr`
- The response of the userinfo endpoint, with your email address

## 4. Sign in with a passkey

1. In the sample app, click **Sign out**.
2. Click **Sign in**.
3. Type the same email address, and select the passkey method. Or select the passkey
   in the autofill list of the email field.
4. Confirm the passkey on your device.

The sample app shows the claims again. The `sub` claim has the same value as in step
3. The `amr` claim shows the passkey method.

## 5. Open the admin app

1. Open the admin app at <http://localhost:8001>.
2. Type the API key of the development stack: `oak_dev_local_only_0000000000000000`.
3. Open the tenant `dev`. The identity of step 3 and its audit events are in the lists.

To use a different key, set `OATHID_DEV_ADMIN_KEY` before you start the stack.

## 6. Stop the stack

To stop the stack and keep the data:

```bash
docker compose -f deploy/compose.yaml down
```

Caution: Do not run the next command if you want to keep the data. The command removes
the database volume and the volume of the master key. All identities, clients and keys
of the development stack are lost. You cannot get them back.

```bash
docker compose -f deploy/compose.yaml down --volumes
```

## Add a tenant on the dev stack

The dev tenant has the domain `localhost:8000`. Thus it holds the host `localhost`,
and a host of a tenant with a domain serves only that tenant, on each port. A second
tenant on `localhost` gets the field error `taken`. The error gives the ID of a
tenant that holds the host. Browsers do not separate cookies by port, thus each
tenant must have its own host.

Give each new tenant its own host. These hosts work on the dev stack without a change
of the stack:

- A name that ends in `.localhost`, for example `acme.localhost`. Browsers resolve each
  `*.localhost` name to the loopback address, and they keep the cookies of each host
  apart.
- The address `127.0.0.1`.

This example makes the tenant `acme` with the Admin API key of the dev stack:

```bash
curl -X POST http://localhost:8001/admin/v1/tenants \
  -H "Authorization: Bearer oak_dev_local_only_0000000000000000" \
  -H "Content-Type: application/json" \
  -d '{"slug": "acme", "name": "Acme",
       "domain": "acme.localhost:8000",
       "issuer": "http://acme.localhost:8000",
       "ui_url": "http://acme.localhost:8000"}'
```

Then open <http://acme.localhost:8000>. To use the address `127.0.0.1`, replace
`acme.localhost` with `127.0.0.1` in the three values.

The sign-in with a passkey is possible on `acme.localhost` with no `webauthn` value.
The host of the issuer is the relying party ID. The issuer and the UI URL are the
origins. A relying party ID cannot be an IP address, thus a passkey is not possible
on `127.0.0.1`. If you set `settings.webauthn.origins`, the list replaces the defaults.
Put each origin in it.

A tenant without a domain can also use a host that no tenant with a domain holds.
Its issuer ends with `/t/` and the slug. Tenants without a domain can share that
host, and each of them has its slug in its cookie names. The dev stack does not
publish the public listener of `oathid`, which is necessary for this form. Publish
it with a local Compose override, for development only. For example, add
`127.0.0.1:8080:8080` to `ports` of the service `oathid`, and use the issuer
`http://127.0.0.1:8080/t/acme`.

## How the sample app signs in

The sample app is in `examples/sample-web` of the repository `oathid/sdk-node`. It uses
only
[oidc-client-ts](https://github.com/authts/oidc-client-ts) and the standard OpenID
Connect endpoints. It does not use an OathID SDK.

1. The app sends the browser to `/oauth2/authorize` with PKCE (S256).
2. OathID starts a `sign_in` flow, and shows the account app.
3. After the sign-in, OathID sends the browser to `/callback` with a code.
4. The app gets the tokens at `/oauth2/token`, and validates the ID token.
5. The app calls `/oauth2/userinfo` with the access token.

## Troubleshooting

| Problem | Cause and action |
|---|---|
| `port is already allocated` | A different program uses a port of the stack. Stop that program, or change the published port in `deploy/compose.yaml`. |
| The sign-in screen shows an error about the passkey | The browser must use `localhost`, not `127.0.0.1`. The relying party ID of the dev tenant is `localhost`. |
| No message in Mailpit | Examine the log of `oathid`: `docker compose -f deploy/compose.yaml logs oathid`. |
| `oathid` stops with the error `the master key does not open the master key canary of the database` | The master key is not the key that made the database. For example, the volume of the master key is new, but the database volume is from an earlier stack. Remove the two volumes (see the caution in step 6). |
| `migrate` stops with an error | Examine its log. The database volume can be from an incompatible earlier build: then the error tells that the database does not agree with the migration files. Remove the volumes (see the caution in step 6). The [migration guide](database-migrations.md) gives the causes. |
| A sign-in stops with HTTP 429 | The risk engine stopped many requests from your IP address. Wait some minutes, or restart the `oathid` service. |

## Next steps

- The end-to-end gates: `test/e2e/README.md` in the repository `oathid/sdk-node`
- The API contract: the OpenAPI documents in [`api/openapi/`](../../api/openapi)
