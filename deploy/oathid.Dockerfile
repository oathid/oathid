# syntax=docker/dockerfile:1
#
# Image of the oathid server: a static binary on a distroless base, as a
# non-root user. Build it from the root of the repository:
#
#   docker build -f deploy/oathid.Dockerfile -t oathid:dev .

ARG GO_VERSION=1.27

FROM golang:${GO_VERSION}-trixie AS build
WORKDIR /src

# Download the modules first. Thus Docker keeps this layer in its cache
# when only the source changes.
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY . .
ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" \
      -o /out/oathid ./cmd/oathid

FROM gcr.io/distroless/static-debian13:nonroot
ARG VERSION=dev
LABEL org.opencontainers.image.title="oathid" \
      org.opencontainers.image.description="OathId customer identity server" \
      org.opencontainers.image.source="https://github.com/oathid/oathid" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=build /out/oathid /usr/local/bin/oathid
USER nonroot:nonroot
EXPOSE 8080 8081
ENTRYPOINT ["/usr/local/bin/oathid"]
CMD ["serve", "--role=all"]
