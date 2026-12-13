# syntax=docker/dockerfile:1
#
# Image of the sample app. Build it from this folder:
#
#   docker build -t oathid-sample:dev .

ARG NODE_VERSION=26
ARG CADDY_VERSION=2.11

FROM node:${NODE_VERSION}-alpine AS build
WORKDIR /app
ARG PNPM_VERSION=12.17.0
RUN npm install --global --no-fund --no-audit "pnpm@${PNPM_VERSION}"
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY . .
RUN pnpm build

FROM caddy:${CADDY_VERSION}-alpine
COPY Caddyfile /etc/caddy/Caddyfile
COPY --from=build /app/dist /srv
USER 1000:1000
ENV XDG_DATA_HOME=/tmp/caddy-data XDG_CONFIG_HOME=/tmp/caddy-config
EXPOSE 3001
