# syntax=docker/dockerfile:1
#
# Image of the sign-in UI of the conformance job (scripts/conformance/signin).
# It is for CI only. Build it from the root of the repository:
#
#   docker build -f scripts/conformance/signin.Dockerfile -t oathid-conformance-signin .

# The minor line of the go version of go.mod. The image of this line has the
# newest patch release: it must not be older than the go line of go.mod. Use
# "docker build --pull" if a copy of the image in the cache is older.
ARG GO_VERSION=1.27

FROM golang:${GO_VERSION}-trixie AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY scripts/conformance/signin ./scripts/conformance/signin
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" \
      -o /out/signin ./scripts/conformance/signin

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/signin /usr/local/bin/signin
USER nonroot:nonroot
EXPOSE 443
ENTRYPOINT ["/usr/local/bin/signin"]
