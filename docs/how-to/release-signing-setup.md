# Set up the signatures of the releases

This guide is for the owner of `oathid/oathid`. It makes the cosign key pair and gives
it to the release workflow. After it, each release has signatures that a site can
examine with the public key, as
[Examine the signatures of a release](verify-signatures.md) tells. Cosign also writes
each signature to Rekor, the public transparency log of Sigstore.

The owner did this procedure on 2026-12-14: the two secrets exist, and the repository
has `deploy/cosign.pub`. Do the procedure again only to replace the key pair.

The public key is the file `deploy/cosign.pub`. Each signed release has a copy of it,
the asset `cosign.pub`.

The section [Deploy key of the release push](#deploy-key-of-the-release-push) sets up
the SSH key that pushes the changelog commit and the release tag.

The secrets are in the environment `release`. Only the branch `main` can use this
environment. The section [Environment release](#environment-release) gives the
details.

## Environment release

The release job ("Tag, build and publish" in `.github/workflows/release.yml`) uses the
environment `release` of the repository. The owner made it on 2026-12-14. To make it
again, open **Settings** > **Environments** > **New environment**, and type the name
`release`. In **Deployment branches and tags**, select **Selected branches and tags**,
and add the branch rule `main`. Do this before a release runs: if the environment does
not exist, GitHub makes it without a branch rule.

- The branch rule of the environment lets only the branch `main` use it. A job on a
  different branch cannot start, and it cannot read the secrets of the environment.
- The environment holds the secrets `RELEASE_DEPLOY_KEY`, `COSIGN_PRIVATE_KEY` and
  `COSIGN_PASSWORD`.
- A secret of the environment has priority over a repository secret with the same
  name. If the environment does not have a name, the job reads the repository secret.

Two paths start the release job. The two paths run on `main`, thus they agree with
the branch rule:

| Path | Ref |
|---|---|
| CI calls `release.yml` after a push to `main` | `refs/heads/main` |
| A maintainer starts `release.yml` with workflow_dispatch on `main` | `refs/heads/main` |

A run by workflow_dispatch has one more check, the step "Dispatch guard". It lets the
release continue only on `main`, and only if the CI run (event push) of the same
commit has the conclusion success. Else it stops the job with an error that names the
cause. A dispatch of the workflow CI does not start a release: its release job runs
only for the event push. The CI run contains its own release job. Thus, to try a
failed release job again, re-run the failed job of the CI run. A dispatch is not
possible for that commit.

When the environment has the three secrets, remove the repository secrets:

1. Make sure that the environment has the three secrets:

   ```bash
   gh secret list --env release --repo oathid/oathid
   ```

2. Remove the repository secrets with the same names:

   ```bash
   gh secret delete RELEASE_DEPLOY_KEY --repo oathid/oathid
   gh secret delete COSIGN_PRIVATE_KEY --repo oathid/oathid
   gh secret delete COSIGN_PASSWORD --repo oathid/oathid
   ```

Do step 2 only after step 1 shows the three secrets. If only one cosign secret
exists, each release job stops at the step "Signing mode". Until step 2, the
repository secrets exist, and a workflow on a different branch can read them. The
limit to `main` applies only after step 2.

## Function of the release workflow

The release workflow (`.github/workflows/release.yml`) examines the two secrets
`COSIGN_PRIVATE_KEY` and `COSIGN_PASSWORD` before it makes the tag:

| Secrets | Result |
|---|---|
| No secret, and no `deploy/cosign.pub` | The release has no signatures. The workflow shows a warning. The release notes end with "This release has no cosign signatures." |
| No secret, but `deploy/cosign.pub` exists | The job stops at the step "Signing mode", before the tag. This occurs in each CI run on `main`, also when there is no release. |
| Only one secret | The job stops at the step "Signing mode", before the tag. This occurs in each CI run on `main`, also when there is no release. |
| The two secrets | See the steps after this table. |

With the two secrets, the workflow does these steps:

1. Before the tag, it makes sure that the password opens the private key. If the file
   `deploy/cosign.pub` exists, it makes sure that this file is the public key of the
   private key. It also makes sure that Rekor and the Sigstore TUF repository are
   available. If one of these checks is not correct, the workflow stops before the
   tag.
2. Cosign signs the image (by its digest), each archive and `checksums.txt`. It writes
   each signature to Rekor. For each archive and for `checksums.txt`, it also writes a
   `.bundle` file with the proof of the log entry.
3. GoReleaser attaches the `.sig` files and the `.bundle` files. The workflow attaches
   `deploy/cosign.pub` to the release as `cosign.pub`.
4. The workflow downloads the published files of the release. It examines their
   signatures and the signature of the published image with the published
   `cosign.pub` and with their log entries (`scripts/release/verify-signatures.sh`).

Without `deploy/cosign.pub`, the release has no public key. Then the workflow shows a
warning, and step 4 uses the public key of the private key.

After the push, a step can stop the job, or a person can cancel the job. Then the
workflow makes the release a draft again. Thus a release that does not pass all its
steps is not public. Find the cause in the log of the job:

- If GoReleaser stopped the job, the draft can lack files or signatures. Do not
  publish it. A Rekor outage after the check of step 1 also stops GoReleaser. The tag
  exists, thus a new run does not make the release again. The workflow has no
  automatic recovery for this case. The maintainers must build and sign the release of
  the tag, or remove the tag and the release.
- Step 3, step 4 or the prerelease step can stop the job for a cause outside the
  release files, for example a network error. Then examine the draft files with the
  procedure in [Examine the signatures of a release](verify-signatures.md). If they
  pass, publish the release again:

  ```bash
  gh release edit vX.Y.Z --draft=false --repo oathid/oathid
  ```

  For a 0.x release, also mark it as a prerelease:

  ```bash
  gh release edit v0.Y.Z --prerelease --repo oathid/oathid
  ```

Cosign writes each signature to Rekor (record 0034). A log entry shows the public key,
the SHA-256 digest of the signed item and the signature. It shows no repository name.
A key signature has no certificate.

## Prerequisites

- A trusted computer
- cosign v2.6.6:

  ```bash
  go install github.com/sigstore/cosign/v2/cmd/cosign@v2.6.6
  ```

- The GitHub CLI `gh`, with the admin role on `oathid/oathid`
- A safe location for the private key and its password, for example a password
  manager

> **CAUTION:** The private key `cosign.key` and its password let a person sign
> releases of OathID. Never put `cosign.key` or the password in the repository or in a
> commit. Never put them in an issue, a pull request, a log or a chat. Do not make the
> key pair in the folder of the repository.

## 1. Make the key pair

1. Make an empty folder outside the repository, and go to it:

   ```bash
   mkdir -m 700 ~/oathid-signing
   cd ~/oathid-signing
   ```

2. Make the key pair:

   ```bash
   cosign generate-key-pair
   ```

   Type a strong password two times. Do not use an empty password: the workflow
   treats an empty `COSIGN_PASSWORD` as a missing secret. The command writes two
   files:

   | File | Content |
   |---|---|
   | `cosign.key` | The private key, encrypted with the password |
   | `cosign.pub` | The public key |

3. Keep a copy of `cosign.key` and of the password in the safe location. If you lose
   them, you must make a new key pair, and each site must get the new public key.

## 2. Add the two secrets

Add the two secrets to the environment `release`, one after the other. If only one
secret exists, the release workflow stops.

1. Add the private key:

   ```bash
   gh secret set COSIGN_PRIVATE_KEY --env release --repo oathid/oathid < cosign.key
   ```

2. Add the password. The command shows a prompt for the value. Type the password:

   ```bash
   gh secret set COSIGN_PASSWORD --env release --repo oathid/oathid
   ```

3. Make sure that the two secrets exist:

   ```bash
   gh secret list --env release --repo oathid/oathid
   ```

## 3. Add the public key to the repository

1. In your clone of `oathid/oathid`, make a branch:

   ```bash
   git fetch origin
   git switch -c ci/cosign-public-key origin/main
   ```

2. Copy the public key to `deploy/cosign.pub`:

   ```bash
   cp ~/oathid-signing/cosign.pub deploy/cosign.pub
   ```

3. Make sure that the file starts with `-----BEGIN PUBLIC KEY-----`:

   ```bash
   head -n 1 deploy/cosign.pub
   ```

4. Commit only `deploy/cosign.pub`, and open a pull request:

   ```bash
   git add deploy/cosign.pub
   git commit -s -m "ci(release): add the public key of the release signatures"
   git show --stat HEAD
   git push -u origin ci/cosign-public-key
   gh pr create --fill
   ```

   `git show --stat HEAD` must show only `deploy/cosign.pub`.

## 4. Examine the next release

After the next release, make sure that:

- These steps of the job "Tag, build and publish" passed: "Examine the signing key",
  "Rekor is available", "Attach the public key to the release" and "Examine the
  signatures of the published release".
- The release has `checksums.txt.sig`, `checksums.txt.bundle`, a `.sig` file and a
  `.bundle` file for each archive, and `cosign.pub`.
- The release notes contain the text "Cosign signed the image, each archive and
  `checksums.txt`, and wrote each signature to the public transparency log Rekor."
- The procedure in [Examine the signatures of a release](verify-signatures.md) passes.

## Deploy key of the release push

The release workflow pushes the changelog commit and the release tag to `main` over
SSH, with a deploy key. `GITHUB_TOKEN` cannot bypass the ruleset of `main`, but a
deploy key can. The workflow has no fallback to `GITHUB_TOKEN`:

- If the secret `RELEASE_DEPLOY_KEY` does not exist, a release stops at the step
  "Branch and deploy key", before the tag. A CI run without a release passes.
- A release on a different branch than `main` stops at the same step.
- The checkout uses HTTPS and keeps no credentials. Only the step "Push the changelog
  commit and the tag" writes the key to a file. That step runs no repository script
  and no third-party action, and its shell does not read `BASH_ENV`. The clone and
  the push do not use the git configuration of the workspace, the user or the system.
  They also run without templates and hooks, and with a minimal environment. The step
  removes the key file directly after the push.
- If `git push` gives an error, but `origin` has the tag of the run and `main`
  contains its commit, the release continues.
- If `main` moved after the commit of the run, and the new tip contains that commit,
  the run ends with success and without a tag. The step summary shows "superseded: a
  newer run on main releases these commits". The newer run releases all the commits
  when its CI passes. If the new tip does not contain the commit, the step stops with
  an error.
- If the tag of the version exists on `origin`, a previous run made it. If the tag
  contains the commit of the run and has a published release (a prerelease for 0.x),
  the run ends with success and without a new release. Else the step "Release the
  changelog and tag (record 0022)" stops with an error, and the message gives the
  state of the release. Examine that tag and its release.
- The checks before the changelog commit read `origin` over HTTPS without
  credentials. Thus the repository must be public.

The push starts CI on `main` for the changelog commit. That run finds no releasable
commit, thus it makes no release.

> **CAUTION:** The branch check and the isolation of the push step stop mistakes. They
> are not a security boundary. The environment `release` limits the secrets to the
> branch `main`. But a change of the workflow on `main` can read them. Thus each
> change of `.github/workflows/` must have a review.

The owner did this procedure on 2026-12-14. Do it again only to replace the deploy
key.

> **CAUTION:** The private deploy key can write to the repository. Never put it in the
> repository or in a commit. Never put it in an issue, a pull request, a log or a chat.
> The bypass of the ruleset applies to all deploy keys with write access. Thus keep the
> release key the only deploy key with write access.

1. Make an SSH key pair without a passphrase, outside the repository:

   ```bash
   ssh-keygen -t ed25519 -N "" -C "oathid release workflow" \
     -f ~/oathid-signing/release-deploy-key
   ```

2. Add the public key as a deploy key with write access:

   ```bash
   gh repo deploy-key add ~/oathid-signing/release-deploy-key.pub \
     --repo oathid/oathid --title "Release workflow" --allow-write
   ```

3. Let the deploy keys bypass the ruleset of `main`. On the page of the repository,
   open **Settings** > **Rules** > **Rulesets**, and then the ruleset of `main`. In the
   **Bypass list**, add **Deploy keys** with the mode **Always**. In the REST API, this
   bypass actor has the type `DeployKey`. Do this step before step 4. Else a release
   between the two steps stops at the push.
4. Add the private key as the secret `RELEASE_DEPLOY_KEY`:

   ```bash
   gh secret set RELEASE_DEPLOY_KEY --env release --repo oathid/oathid \
     < ~/oathid-signing/release-deploy-key
   ```

5. Remove the private key file. The secret is the only copy that is necessary. If you
   lose the secret, make a new key pair:

   ```bash
   rm ~/oathid-signing/release-deploy-key
   ```

6. After the next release, make sure that the steps "Release the changelog and tag
   (record 0022)" and "Push the changelog commit and the tag" passed. Also make sure
   that CI ran on `main` for the changelog commit, and that it made no release.

To replace the deploy key, do steps 1, 2, 4 and 5 again. The bypass of step 3 applies
to all deploy keys, thus it stays. Then remove the previous deploy key:
`gh repo deploy-key list --repo oathid/oathid` gives its ID, and
`gh repo deploy-key delete <ID> --repo oathid/oathid` removes it.

## Replace the key pair

Replace the key pair in these conditions:

- A person without permission has the private key or the password.
- You lost the private key or the password.

Do these steps:

1. If a person without permission has the private key or the password, remove the two
   secrets immediately. Then no release can use the key. While the secrets do not
   exist, each CI run on `main` stops in the job "Release the next version". The
   step "Signing mode" stops it, also when there is no release:

   ```bash
   gh secret delete COSIGN_PRIVATE_KEY --env release --repo oathid/oathid
   gh secret delete COSIGN_PASSWORD --env release --repo oathid/oathid
   ```

2. Do steps 1 to 3 again with a new key pair. `gh secret set` replaces a secret that
   exists. Until the new `deploy/cosign.pub` is on `main`, a release stops at the step
   "Examine the signing key", before the tag. A CI run without a release passes. This
   is correct: no release has a signature that the published public key cannot
   examine.
3. Tell the sites that the public key changed. Give them the new fingerprint through a
   channel that is not GitHub. If a person without permission has the
   previous private key, publish a security advisory as
   [SECURITY.md](../../SECURITY.md) tells.
