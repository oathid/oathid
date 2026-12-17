# Contributing to OathID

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

## Repositories

This repository holds the Go server only: `cmd/`, `oathidcmd/`, `internal/`, `module/`,
`ext/`, `migrations/`, `api/openapi/`, `docs/`, `deploy/` and `.github/`. It contains no
Node.js tooling. Its hooks and CI scripts use Go or POSIX shell. The packages in
`module/` and `ext/` are public: they are the
[interface catalog](docs/reference/interface-catalog.md) for the modules in other Go
modules. The package `oathidcmd/` is public too: it has the command line, and a
[custom binary](docs/how-to/custom-binary.md) imports it. `cmd/oathid` only calls it.

The TypeScript flow SDK, the web components, the first-party UIs, the sample app and
the end-to-end gates are in the repository `oathid/sdk-node`. A change of the API must have
two commits: the OpenAPI documents here, then the copy and the generated types in
`oathid/sdk-node`.

The contract test vectors in `api/vectors/` change in the same commit as the OpenAPI
documents. Run `go run ./scripts/vectors` to make them again. All SDKs run the vectors
in their unit tests. [`api/vectors/README.md`](api/vectors/README.md) gives the format.

## Development environment

1. Install Go (the version in `go.mod`) and Docker with Compose.
2. Install the git hooks one time:

   ```bash
   go tool lefthook install
   ```

3. Optional: install [gitleaks](https://github.com/gitleaks/gitleaks). The pre-commit
   hook then scans the staged changes for secrets.
4. Start the development stack. The section [Development stack](#development-stack)
   gives the steps.

| Check | Command |
|---|---|
| Build, vet and test | `go build ./... && go vet ./... && go test ./...` |
| Short tests (no PostgreSQL) | `go test -short ./...` |
| OpenAPI lint | `scripts/hooks/openapi-lint.sh` |
| Contract test vectors | `go run ./scripts/vectors -check` |
| License scan | `scripts/hooks/license-scan.sh` |

## Development stack

The [quickstart](docs/how-to/quickstart.md) uses the published images of a release. A
clone and a build are not necessary for it. To try a change of the server, use the development stack
`deploy/compose.yaml`. It builds the server from this repository. It builds the two UI
images and the sample app from a clone of `oathid/sdk-node`.

1. Clone the two repositories side by side, in the same folder:

   ```bash
   git clone https://github.com/oathid/oathid.git
   ```

   ```bash
   git clone https://github.com/oathid/sdk-node.git
   ```

   If `sdk-node` is in a different folder, set `OATHID_SDK_NODE_DIR` to its path before
   step 2.

2. In the folder `oathid`, start the stack:

   ```bash
   docker compose -f deploy/compose.yaml up --build
   ```

   The stack has the services, the URLs and the development data of the quickstart.
   Steps 3 to 6 of the quickstart apply. Add `-f deploy/compose.yaml` to each
   `docker compose` command of the quickstart.

`deploy/quickstart/compose.yaml` is the template of the release asset `compose.yaml`.
The release workflow makes the asset with `scripts/release/compose.sh`. To start the
template with a local build of the server, build the image `oathid:dev` first:

```bash
docker compose -f deploy/compose.yaml build oathid
```

```bash
OATHID_SERVER_IMAGE=oathid:dev docker compose -f deploy/quickstart/compose.yaml up
```

The two stacks use the same project name, the same ports and the same volumes. Do not
start them at the same time.

## Git hooks

lefthook runs these hooks (`lefthook.yml`):

| Hook | Checks |
|---|---|
| `pre-commit` | No design documents, no JavaScript files, gofmt, OpenAPI lint, secret scan |
| `commit-msg` | Conventional Commits and the DCO sign-off |
| `pre-push` | `go vet`, `go test -short`, the license scan and the OpenAPI lint |

CI runs the same checks again, because a person can skip a hook.

## Developer Certificate of Origin (DCO)

Each commit must have a DCO sign-off. With the sign-off, you certify that you have the
right to submit the change with the license of the project. The full text is at
[developercertificate.org](https://developercertificate.org/). The project does not use
a contributor license agreement (CLA). This agrees with the intellectual property rules
of the Cloud Native Computing Foundation (CNCF).

Dependabot signs off its commits as `dependabot[bot] <support@github.com>`, but its
commits have a different author address. The CI check accepts this one pair of
addresses, and only for commits that Dependabot is the author of.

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

## Before release 1.0

Before release 1.0, the project keeps no compatibility paths. A fix can change the API
and the database schema. These rules apply:

- A fix changes the original migration file: the file that made the table or the
  column. It adds no new migration file. Add a migration file only for a new feature.
- The table `schema_migrations` records the SHA-256 checksum of each applied migration
  file. The server does not start in these cases:
  - The file of an applied migration changed.
  - The release has no file for an applied migration.
  - An applied migration has no checksum.

  Then the operator makes a new database. The
  [migration guide](docs/how-to/database-migrations.md) gives the steps.
- Each breaking change has `!` in the commit subject, for example `fix(store)!: ...`.
  It also has a changelog fragment that tells the operators the necessary steps.
- Each intended removal in the OpenAPI documents gets an entry in
  [`api/openapi/accepted-changes.md`](api/openapi/accepted-changes.md) in the same
  pull request. The oasdiff check of the CI stays.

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

## Releases

Each push to `main` starts a release after CI passes. The next version comes from the
Conventional Commits since the last tag:

| Commits | Before 1.0 | From 1.0 |
|---|---|---|
| A breaking change (`!` or `BREAKING CHANGE:`) | Next minor version | Next major version |
| `feat` | Next minor version | Next minor version |
| `fix` or `perf` | Next patch version | Next patch version |
| Other types | No release | No release |

### A release with a summary

A release can close a milestone, for example the last release of a preview. Then a
maintainer adds these items in one pull request:

- A footer `Release-As: X.Y.Z` in the message of a commit. `X.Y.Z` must be the next minor
  version of the last tag: `0.(m+1).0` before 1.0, `X.(m+1).0` from 1.0. The footer makes
  a release also for a commit of the type `docs` or `chore`. A footer with a version that
  is not above the last tag belongs to a release that exists. Such a footer has no effect,
  and the script gives a warning. Each other value stops the release workflow and the CI
  with an error. Examples are a patch version and the minor version after the next one.
  A footer in a commit before the last tag has no effect.
  `scripts/release/next-version.sh` applies these rules.
- The file `docs/releases/vX.Y.Z.md`. Its first line is a level-1 heading, for example
  `# v0.34.0: Preview 3`. This heading is the title of the GitHub release. The text after
  the heading comes before the section of the version in the release notes. Without
  this file, the title is "OathID X.Y.Z". `scripts/release/summary.sh` reads the file.
- At least one fragment in `changelog.d/`. The release workflow does not make a release
  without a fragment.

The CI of the pull request compares the footer with the last tag of `main`. It also makes
sure that the next release has a fragment. A different release can get the version of the
footer before the merge. Then the footer has no effect, and the release of the summary
does not occur. Add a new commit with the next minor version in its footer, and rename
the summary file to that version.

## Changelog

`CHANGELOG.md` obeys [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/). Do
not edit `CHANGELOG.md` for a change. Add a fragment in `changelog.d/`. Write the entries
for the people who use OathID, not as a copy of the commit messages.

- Each `feat`, `fix` or `perf` commit, and each breaking change, must have a fragment in
  `changelog.d/`, in the same push or pull request.
- The name of a fragment is `<section>-<slug>.md`, for example
  `changelog.d/added-totp-second-factor.md`. The section is `added`, `changed`,
  `deprecated`, `removed`, `fixed` or `security`.
- The text of a fragment is one or more Markdown list items. Read
  [`changelog.d/README.md`](changelog.d/README.md).
- The `pre-push` hook and CI run `scripts/release/changelog.sh check`. The check stops
  the push or the build if a fragment is missing or incorrect, or if a change edits a
  released section of `CHANGELOG.md`. It also stops them if the section
  `## [Unreleased]` of `CHANGELOG.md` has an entry. The check examines the result of the
  merge of the change into `main`.

The release workflow moves the fragments to the new version, deletes the fragments,
commits `docs(changelog): release x.y.z`, and tags that commit. It pushes the commit and
the tag together. The GitHub release uses the section of the version as its text. It
builds the binaries and the image `ghcr.io/oathid/oathid`. A 0.x release is a
prerelease. Do not commit version changes yourself: the tag is the version.

If the environment `release` has the secrets `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN`,
the job `docker-hub` of the release workflow copies the image to `docker.io/oathid/oathid`
and signs it. The token is a Docker Hub access token with the permission "Read & Write".
Without the two secrets, the job ends with a notice.

If the release job has the secrets `COSIGN_PRIVATE_KEY` and `COSIGN_PASSWORD`, cosign
signs the image, the archives and `checksums.txt` of each release. These secrets are
in the environment `release`, which only the branch `main` can use. The owner sets up the
key pair one time, as [Set up the signatures of the releases](docs/how-to/release-signing-setup.md)
tells.

## Pull requests

1. Make a branch from `main`.
2. Add tests for the change.
3. Make sure that the CI workflow passes. The CI workflow runs the release gates on
   each pull request.
4. A new error code must have a page in `docs/errors/`.
5. A maintainer reviews the pull request. Two maintainers approve a change to the
   governance files.

## License

OathID uses the [Apache License 2.0](LICENSE). Each contribution uses the same license.
