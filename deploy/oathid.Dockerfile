# syntax=docker/dockerfile:1
#
# Image of the oathid server: a static binary on a distroless base, as a
# non-root user. Build it from the root of the repository:
#
#   docker build -f deploy/oathid.Dockerfile -t oathid:dev .
#
# The build arguments VERSION, COMMIT and DATE set the output of
# "oathid version" and the OCI labels. Without them, the version is "dev":
#
#   docker build -f deploy/oathid.Dockerfile -t oathid:dev \
#     --build-arg VERSION="$(git describe --tags --always)" \
#     --build-arg COMMIT="$(git rev-parse HEAD)" \
#     --build-arg DATE="$(git log -1 --format=%cI)" .
#
# DATE is an RFC 3339 date. The commit date keeps the Docker cache: a new
# DATE makes Docker build the binary again.
#
# The release image does not use this file. GoReleaser builds it with
# deploy/goreleaser.Dockerfile and sets the same values from the tag.

# The minor line of the go version of go.mod. The image of this line has the
# newest patch release: it must not be older than the go line of go.mod. Use
# "docker build --pull" if a copy of the image in the cache is older.
ARG GO_VERSION=1.27

FROM golang:${GO_VERSION}-trixie AS build
WORKDIR /src

# Download the modules first. Thus Docker keeps this layer in its cache
# when only the source changes.
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY . .
# An empty COMMIT or DATE gives the defaults of cmd/oathid: "none" and
# "unknown".
ARG VERSION=dev
ARG COMMIT=
ARG DATE=
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux go build -trimpath \
      -ldflags="-s -w -X 'main.version=${VERSION:-dev}' -X 'main.commit=${COMMIT:-none}' -X 'main.date=${DATE:-unknown}'" \
      -o /out/oathid ./cmd/oathid

FROM gcr.io/distroless/static-debian13:nonroot
# Without COMMIT and DATE, the labels revision and created are empty.
ARG VERSION=dev
ARG COMMIT=
ARG DATE=
LABEL org.opencontainers.image.title="oathid" \
      org.opencontainers.image.description="OathID customer identity server" \
      org.opencontainers.image.source="https://github.com/oathid/oathid" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION:-dev}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.created="${DATE}"
COPY --from=build /out/oathid /usr/local/bin/oathid
USER nonroot:nonroot
EXPOSE 8080 8081
ENTRYPOINT ["/usr/local/bin/oathid"]
CMD ["serve", "--role=all"]
