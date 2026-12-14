# Set up the signatures of the releases

This guide is for the owner of `oathid/oathid`. It makes the cosign key pair and gives
it to the release workflow. After it, each release has signatures that a site can
examine offline, as [Examine the signatures of a release](verify-signatures.md) tells.

The owner did this procedure on 2026-12-14: the two secrets exist, and the repository
has `deploy/cosign.pub`. Do the procedure again only to replace the key pair.

The public key is the file `deploy/cosign.pub`. Each signed release has a copy of it,
the asset `cosign.pub`.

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
   private key. If one of these checks is not correct, the workflow stops before the
   tag.
2. Cosign signs the image (by its digest), each archive and `checksums.txt`.
3. The workflow attaches `deploy/cosign.pub` to the release as `cosign.pub`.
4. The workflow downloads the published files of the release. It examines their
   signatures and the signature of the published image with the published
   `cosign.pub`, without the transparency log (`scripts/release/verify-signatures.sh`).

Without `deploy/cosign.pub`, the release has no public key. Then the workflow shows a
warning, and step 4 uses the public key of the private key.

If step 3 or step 4 stops the job, the workflow makes the release a draft again. Thus
a release that does not pass its own check is not public. Find the cause in the log
of the job. When the cause is corrected, publish the release again:

```bash
gh release edit vX.Y.Z --draft=false --repo oathid/oathid
```

The signatures do not go into the public transparency log of Sigstore
(`--tlog-upload=false`). A key signature has no certificate.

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

   Type a strong password two times. The command writes two files:

   | File | Content |
   |---|---|
   | `cosign.key` | The private key, encrypted with the password |
   | `cosign.pub` | The public key |

3. Keep a copy of `cosign.key` and of the password in the safe location. If you lose
   them, you must make a new key pair, and each site must get the new public key.

## 2. Add the two secrets

Add the two secrets one after the other. If only one secret exists, the release
workflow stops.

1. Add the private key:

   ```bash
   gh secret set COSIGN_PRIVATE_KEY --repo oathid/oathid < cosign.key
   ```

2. Add the password. The command shows a prompt for the value. Type the password:

   ```bash
   gh secret set COSIGN_PASSWORD --repo oathid/oathid
   ```

3. Make sure that the two secrets exist:

   ```bash
   gh secret list --repo oathid/oathid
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
  "Attach the public key to the release" and "Examine the signatures of the published
  release".
- The release has `checksums.txt.sig`, a `.sig` file for each archive, and
  `cosign.pub`.
- The release notes end with the text "Cosign signed the image, each archive and
  `checksums.txt`."
- The procedure in [Examine the signatures of a release](verify-signatures.md) passes.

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
   gh secret delete COSIGN_PRIVATE_KEY --repo oathid/oathid
   gh secret delete COSIGN_PASSWORD --repo oathid/oathid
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
