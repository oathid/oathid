# OathID

OathID is a customer identity server with a headless-first design. Enterprises run it on
their own infrastructure. Each sign-in flow is an API. The enterprise builds its own
sign-in UI, or uses the white-labelled first-party UI from
[oathid/sdk-node](https://github.com/oathid/sdk-node).

This repository holds the Go server, its OpenAPI documents and the files that build,
test and deploy it.

## Listeners and images

The server has two listeners. The public listener (`:8080`) serves the Flow API, OAuth
2.1 and OpenID Connect. The admin listener (`:8081`) serves the Admin API and the
metrics. Publish only the public listener on the public edge.

Each release pushes the server image `ghcr.io/oathid/oathid` and copies it to Docker Hub
as `docker.io/oathid/oathid`, with the same digest and tags.

The first-party UI comes as two images from `oathid/sdk-node`:

| Image | Network | Sends requests to |
|---|---|---|
| `ghcr.io/oathid/account-ui` | Public edge | The public listener |
| `ghcr.io/oathid/admin-ui` | Private network only | The admin listener |

Docker Hub has the same UI images, `docker.io/oathid/account-ui` and
`docker.io/oathid/admin-ui`.

## Start

Follow the [quickstart](docs/how-to/quickstart.md). It downloads the file `compose.yaml`
of a release. Then one command starts the server, the UIs and a sample app. The sample
app signs in with an email code and with a passkey. A clone and a build are not
necessary. To build the server from the source, read the section "Development stack"
in [CONTRIBUTING.md](CONTRIBUTING.md).

To monitor the server, see the [observability guide](docs/how-to/observability.md).
To set the rate limits, see the [rate limit guide](docs/how-to/rate-limits.md).
To add modules, [make a custom binary](docs/how-to/custom-binary.md).

## Verify a release

A signed release has cosign signatures for the image, the archives and
`checksums.txt`. The public key is [`deploy/cosign.pub`](deploy/cosign.pub). Each
signature also has an entry in Rekor, the public transparency log of Sigstore. To
examine the signatures with the key and with their log entries, or offline at an
air-gapped site, follow
[Examine the signatures of a release](docs/how-to/verify-signatures.md).

## Contribute

Read [CONTRIBUTING.md](CONTRIBUTING.md). Each commit obeys Conventional Commits and has
a DCO sign-off. The git hooks start after `go tool lefthook install`.

## License

OathID is open core. This repository uses the [Apache License 2.0](LICENSE) and obeys the
rules of the Cloud Native Computing Foundation (CNCF).

Status: developer preview (0.x). Do not use a 0.x release in production. The
repositories and the images of OathID are public. The
[releases](https://github.com/oathid/oathid/releases) give the current version.
