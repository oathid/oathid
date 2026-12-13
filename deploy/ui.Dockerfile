# syntax=docker/dockerfile:1
#
# Image of the proxy: Caddy serves the account app and the admin app, and
# sends the API paths to oathid. Build it from the root of the repository:
#
#   docker build -f deploy/ui.Dockerfile -t oathid-proxy:dev .

ARG NODE_VERSION=26
ARG CADDY_VERSION=2.11

FROM node:${NODE_VERSION}-alpine AS build
WORKDIR /src
# pnpm changes to the version in the "packageManager" field of
# ui/package.json, if that field exists.
ARG PNPM_VERSION=12.17.0
RUN npm install --global --no-fund --no-audit "pnpm@${PNPM_VERSION}"
COPY ui/ ./ui/
RUN --mount=type=cache,target=/root/.local/share/pnpm/store \
    pnpm -C ui install --frozen-lockfile \
 && pnpm -C ui build

FROM caddy:${CADDY_VERSION}-alpine
COPY deploy/Caddyfile /etc/caddy/Caddyfile
COPY --from=build /src/ui/apps/account/dist /srv/account
COPY --from=build /src/ui/apps/admin/dist /srv/admin
# Caddy does not need root to listen on ports more than 1024.
USER 1000:1000
ENV XDG_DATA_HOME=/tmp/caddy-data XDG_CONFIG_HOME=/tmp/caddy-config
EXPOSE 8000 8001
HEALTHCHECK --interval=5s --timeout=3s --start-period=10s --retries=30 \
  CMD wget -q -O /dev/null http://127.0.0.1:8000/health/ready || exit 1
