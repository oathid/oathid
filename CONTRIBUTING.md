# Contributing to OathId

Thank you for your contribution. This page gives the rules for code, commits,
documentation and pull requests.

All persons in the project obey the [code of conduct](CODE_OF_CONDUCT.md). To report a
security problem, do not open an issue. Read [SECURITY.md](SECURITY.md).

## Before you start

- For a small correction, open a pull request.
- For a new feature or a large change, open an issue first. A maintainer tells you if
  the change agrees with the roadmap and the design of the project.

## Design documents

The design documents of the project are never tracked in git. These documents include
the architecture, the API design, the roadmap and the decision records. The
maintainers keep them outside the repository. Do not add a design document to a
commit. The `.gitignore` file excludes the `.docs/` folder for this purpose.

The repository contains the user documentation in `docs/` and the API contract: the
OpenAPI documents in `api/openapi/`.

## Development environment

1. Install Go (the version in `go.mod`), Node.js 26, pnpm (the version in the
   `packageManager` field of `ui/package.json`) and Docker with Compose.
2. Start the development stack. The [quickstart](docs/how-to/quickstart.md) gives the
   steps.

| Part | Command |
|---|---|
| Server (Go) | `go build ./... && go vet ./... && go test ./...` |
| UIs and SDK | `pnpm -C ui install && pnpm -C ui build && pnpm -C ui test` |
| End-to-end gates | [Run the end-to-end tests](docs/how-to/run-the-e2e-tests.md) |

## Developer Certificate of Origin (DCO)

Each commit must have a DCO sign-off. With the sign-off, you certify that you have the
right to submit the change with the license of the project. The full text is at
[developercertificate.org](https://developercertificate.org/). The project does not use
a contributor license agreement (CLA). This agrees with the intellectual property rules
of the Cloud Native Computing Foundation (CNCF).

To add the sign-off, use the `-s` flag:

```bash
git commit -s -m "feat(flow): add the verification flow"
```

The sign-off line must have your real name and the email address of the commit author:

```text
Signed-off-by: Ada Lovelace <ada@example.com>
```

If you forgot the sign-off, add it to your commits and push them again:

```bash
git rebase --signoff main
```

The CI workflow examines each commit of a pull request. A commit without a sign-off
stops the pull request.

## Commit messages

Commit messages obey [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/):

```text
<type>(<optional scope>): <summary>

<optional body>

Signed-off-by: <name> <email>
```

| Type | Use |
|---|---|
| `feat` | A new feature |
| `fix` | The correction of a bug |
| `docs` | Documentation only |
| `test` | Tests only |
| `refactor` | A change of code that does not change the behavior |
| `perf` | A change that makes the code faster |
| `build` | The build, the Dockerfiles or the dependencies |
| `ci` | The CI workflows |
| `chore` | Other maintenance |

A breaking change has `!` after the type, or a `BREAKING CHANGE:` footer. In one major
version of the API, breaking changes are not permitted. The CI workflow compares the
OpenAPI documents with the previous release (oasdiff).

## Documentation and prose

Write all prose in ASD-STE100 Simplified Technical English (STE). This includes the
documentation, the comments in code, the commit messages and the pull request
descriptions. STE makes the text clear for readers who do not have English as their
first language, and for translation tools.

The most important rules:

- Use short sentences: 20 words or less in an instruction, 25 words or less in a
  description.
- Use the active voice and the imperative: "Run the tests."
- Use one word for one meaning. Use the same term for the same item each time.
- Do not use contractions, phrasal verbs or Latin abbreviations.

The user documentation in `docs/` obeys the [Diátaxis](https://diataxis.fr/)
structure. How-to guides are in `docs/how-to/`. Each error code of the API has a page
in `docs/errors/`.

## Dependencies

The project uses only dependencies with a license on the
[CNCF allowlist](https://github.com/cncf/foundation/blob/main/policies-guidance/allowed-third-party-license-policy.md).
The project rule is stricter: Apache-2.0, MIT, BSD or ISC. The CI workflow scans the
licenses of the Go and npm dependencies against
[`.github/license-policy.json`](.github/license-policy.json). If a dependency has a
different license, a maintainer must approve an exception with a cause.

## Pull requests

1. Make a branch from `main`.
2. Add tests for the change.
3. Make sure that the CI workflow passes. The CI workflow runs the release gates on
   each pull request.
4. A new error code must have a page in `docs/errors/`.
5. A maintainer reviews the pull request. Two maintainers approve a change to the
   governance files.

## License

OathId uses the [Apache License 2.0](LICENSE). Each contribution uses the same license.
